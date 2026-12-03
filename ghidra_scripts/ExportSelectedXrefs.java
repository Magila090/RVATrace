// DLL Analyzer v0.9.6: read-only incoming/outgoing function call neighborhood.
// Ghidra 12.1.x Headless: -process <program> -postScript ExportSelectedXrefs.java <out.jsonl> <rvas.txt> -noanalysis -readOnly
// @category DLLAnalyzer
import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.Address;
import ghidra.program.model.listing.Function;
import java.io.BufferedWriter;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Paths;
import java.util.ArrayList;
import java.util.Collections;
import java.util.HashSet;
import java.util.List;
import java.util.Locale;
import java.util.Set;

public class ExportSelectedXrefs extends GhidraScript {
    private static final int SCHEMA = 1;
    private static final int MAX_SELECTION = 4096;
    private static final int MAX_NEIGHBORS = 4096;

    private static String json(String text) {
        if (text == null) return "null";
        StringBuilder b = new StringBuilder("\"");
        for (int i = 0; i < text.length(); ++i) {
            char c = text.charAt(i);
            if (c == '"') b.append("\\\"");
            else if (c == '\\') b.append("\\\\");
            else if (c == '\n') b.append("\\n");
            else if (c == '\r') b.append("\\r");
            else if (c == '\t') b.append("\\t");
            else if (c < 32) b.append(String.format(Locale.ROOT, "\\u%04x", (int)c));
            else b.append(c);
        }
        return b.append('"').toString();
    }
    private static String array(List<String> values) {
        StringBuilder b = new StringBuilder("[");
        for (int i=0;i<values.size();i++) {
            if (i > 0) b.append(',');
            b.append(json(values.get(i)));
        }
        return b.append(']').toString();
    }
    private String rva(Address address) {
        if (address == null || !currentProgram.getMemory().contains(address)) return null;
        long n = address.subtract(currentProgram.getImageBase());
        if (n < 0 || n > 0xFFFFFFFFL) return null;
        return "0x" + Long.toHexString(n).toUpperCase(Locale.ROOT);
    }
    // A complete neighborhood is preferable to a silent truncation. Export only
    // a bounded set and mark the function as TRUNCATED if the limit is exceeded.
    private List<String> internalFunctions(Set<Function> functions) throws Exception {
        List<String> result = new ArrayList<>();
        for (Function function : functions) {
            monitor.checkCancelled();
            if (function == null || function.isExternal()) continue;
            String id = rva(function.getEntryPoint());
            if (id != null) result.add(id);
        }
        Collections.sort(result, (a, b) -> Long.compareUnsigned(
            Long.parseUnsignedLong(a.substring(2), 16),
            Long.parseUnsignedLong(b.substring(2), 16)));
        // API returns a set, but make explicit that no repeated links remain.
        List<String> uniq = new ArrayList<>();
        String prev = null;
        for (String id : result) {
            if (!id.equals(prev)) uniq.add(id);
            prev = id;
        }
        return uniq;
    }
    private String row(String requested) throws Exception {
        Address address;
        try {
            long n = Long.parseUnsignedLong(requested.substring(2),16);
            if (n > 0xFFFFFFFFL) throw new IllegalArgumentException("RVA exceeds 32-bit PE range");
            address = currentProgram.getImageBase().addNoWrap(n);
        }
        catch (Exception e) {
            return "{\"schema\":1,\"rva\":" + json(requested) + ",\"status\":\"BAD_ADDRESS\"}";
        }
        Function function = currentProgram.getFunctionManager().getFunctionAt(address);
        String kind = "FUNCTION_START";
        if (function == null) {
            function = currentProgram.getFunctionManager().getFunctionContaining(address);
            kind = function == null ? "NOT_FOUND" : "INTERIOR_FUNCTION";
        }
        if (function == null) {
            return "{\"schema\":1,\"rva\":" + json(requested) + ",\"status\":\"NOT_FUNCTION\"}";
        }
        List<String> callers = internalFunctions(function.getCallingFunctions(monitor));
        List<String> callees = internalFunctions(function.getCalledFunctions(monitor));
        int allCallers = callers.size();
        int allCallees = callees.size();
        boolean cut = allCallers > MAX_NEIGHBORS || allCallees > MAX_NEIGHBORS;
        String status = cut ? "TRUNCATED" : "OK";
        if (cut) {
            callers = callers.subList(0, Math.min(MAX_NEIGHBORS, callers.size()));
            callees = callees.subList(0, Math.min(MAX_NEIGHBORS, callees.size()));
        }
        return "{\"schema\":" + SCHEMA + ",\"rva\":" + json(requested)
            + ",\"status\":" + json(status)
            + ",\"address_kind\":" + json(kind)
            + ",\"function_entry_rva\":" + json(rva(function.getEntryPoint()))
            + ",\"function_name\":" + json(function.getName())
            + ",\"is_thunk\":" + function.isThunk()
            + ",\"incoming_total\":" + allCallers
            + ",\"outgoing_total\":" + allCallees
            + ",\"incoming\":" + array(callers)
            + ",\"outgoing\":" + array(callees) + "}";
    }
    @Override
    protected void run() throws Exception {
        String[] args = getScriptArgs();
        if (args.length != 2) throw new IllegalArgumentException("Expected <output.jsonl> <rvas.txt>");
        if (currentProgram == null) throw new IllegalStateException("No program opened");
        Set<String> seen = new HashSet<>();
        List<String> requests = new ArrayList<>();
        for (String line : Files.readAllLines(Paths.get(args[1]), StandardCharsets.UTF_8)) {
            String raw = line.trim().toUpperCase(Locale.ROOT);
            if (raw.isEmpty() || raw.startsWith("#")) continue;
            if (!raw.matches("0X[0-9A-F]{1,8}")) throw new IllegalArgumentException("Invalid RVA: " + raw);
            String id = "0x" + Long.toHexString(Long.parseUnsignedLong(raw.substring(2),16)).toUpperCase(Locale.ROOT);
            if (seen.add(id)) requests.add(id);
            if (requests.size() > MAX_SELECTION) throw new IllegalArgumentException("Selection exceeds limit");
        }
        int ok = 0;
        try (BufferedWriter out = Files.newBufferedWriter(Paths.get(args[0]), StandardCharsets.UTF_8)) {
            for (String r : requests) {
                monitor.checkCancelled();
                try {
                    String record = row(r);
                    out.write(record); out.newLine();
                    if (record.contains("\"status\":\"OK\"")) ok++;
                }
                catch (ghidra.util.exception.CancelledException cancelled) { throw cancelled; }
                catch (Exception e) {
                    out.write("{\"schema\":1,\"rva\":" + json(r)
                        + ",\"status\":\"ERROR\",\"error\":"
                        + json(e.getClass().getSimpleName() + ": " + e.getMessage()) + "}");
                    out.newLine();
                }
            }
        }
        println("XREF_EXPORT_OK: requested=" + requests.size() + " complete=" + ok + " output=" + args[0]);
    }
}
