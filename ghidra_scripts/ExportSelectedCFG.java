// DLL Analyzer v0.9.5: read-only, targeted function / basic-block export.
// Run on an already analyzed cached project via -process -noanalysis -readOnly.
// Script args: <output.jsonl> <rvas.txt>.
// @category DLLAnalyzer
import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.Address;
import ghidra.program.model.block.BasicBlockModel;
import ghidra.program.model.block.CodeBlock;
import ghidra.program.model.block.CodeBlockIterator;
import ghidra.program.model.block.CodeBlockReference;
import ghidra.program.model.block.CodeBlockReferenceIterator;
import ghidra.program.model.lang.Register;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.Instruction;
import ghidra.program.model.listing.InstructionIterator;
import ghidra.program.model.scalar.Scalar;
import java.io.BufferedWriter;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Paths;
import java.util.ArrayList;
import java.util.Collections;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;

public class ExportSelectedCFG extends GhidraScript {
    private static final int SCHEMA = 1;
    private static final int MAX_BLOCKS = 256;
    private static final int MAX_INSTRUCTIONS = 4096;
    private static final int MAX_SELECTION = 4096;

    private static String q(String text) {
        if (text == null) return "null";
        StringBuilder s = new StringBuilder("\"");
        for (int i = 0; i < text.length(); i++) {
            char c = text.charAt(i);
            if (c == '\\') s.append("\\\\");
            else if (c == '"') s.append("\\\"");
            else if (c == '\n') s.append("\\n");
            else if (c == '\r') s.append("\\r");
            else if (c == '\t') s.append("\\t");
            else if (c < 32) s.append(String.format(Locale.ROOT, "\\u%04x", (int)c));
            else s.append(c);
        }
        return s.append('"').toString();
    }
    private static String arr(List<String> values) {
        StringBuilder b = new StringBuilder("[");
        for (int i = 0; i < values.size(); i++) {
            if (i > 0) b.append(',');
            b.append(q(values.get(i)));
        }
        return b.append(']').toString();
    }
    private String rva(Address a) {
        return "0x" + Long.toHexString(a.subtract(currentProgram.getImageBase())).toUpperCase(Locale.ROOT);
    }
    // Registers and relocatable address values are deliberately normalized.
    // Small constants survive, but long immediates and displacements become shape tokens.
    private String token(Instruction ins) {
        StringBuilder b = new StringBuilder(ins.getMnemonicString().toUpperCase(Locale.ROOT));
        for (int i = 0; i < ins.getNumOperands(); i++) {
            b.append(':');
            Object[] objects = ins.getOpObjects(i);
            if (objects.length == 0) b.append("EMPTY");
            for (Object o : objects) {
                if (o instanceof Register) b.append("R");
                else if (o instanceof Scalar) {
                    long value = ((Scalar) o).getSignedValue();
                    // Displacements can move across versions; flag value only when small.
                    if (value >= -16 && value <= 255) b.append("I").append(value);
                    else b.append("I_LARGE");
                }
                else if (o instanceof Address) b.append("ADDR");
                else b.append("OTHER");
                b.append('.');
            }
        }
        return b.toString();
    }
    private String export(String requested, BasicBlockModel model) throws Exception {
        long offset = Long.parseUnsignedLong(requested.substring(2), 16);
        Address address;
        try { address = currentProgram.getImageBase().addNoWrap(offset); }
        catch (Exception e) {
            return "{\"schema\":1,\"rva\":" + q(requested) + ",\"status\":\"BAD_ADDRESS\"}";
        }
        Function f = currentProgram.getFunctionManager().getFunctionAt(address);
        String kind = "FUNCTION_START";
        if (f == null) {
            f = currentProgram.getFunctionManager().getFunctionContaining(address);
            kind = f == null ? "NOT_FOUND" : "INTERIOR_FUNCTION";
        }
        if (f == null) {
            return "{\"schema\":1,\"rva\":" + q(requested) + ",\"status\":\"NOT_FUNCTION\"}";
        }
        List<CodeBlock> blocks = new ArrayList<>();
        Set<String> unique = new HashSet<>();
        CodeBlockIterator it = model.getCodeBlocksContaining(f.getBody(), monitor);
        boolean truncated = false;
        while (it.hasNext()) {
            monitor.checkCancelled();
            CodeBlock block = it.next();
            Address a = block.getFirstStartAddress();
            if (!f.getBody().contains(a)) continue;
            if (unique.add(a.toString())) {
                if (blocks.size() >= MAX_BLOCKS) { truncated = true; break; }
                blocks.add(block);
            }
        }
        Collections.sort(blocks, (a,b) -> a.getFirstStartAddress().compareTo(b.getFirstStartAddress()));
        Map<String,Integer> index = new HashMap<>();
        for (int i=0;i<blocks.size();i++) index.put(blocks.get(i).getFirstStartAddress().toString(), i);
        int count = 0;
        List<String> blockJson = new ArrayList<>();
        List<String> edges = new ArrayList<>();
        for (int i=0;i<blocks.size();i++) {
            monitor.checkCancelled();
            CodeBlock b = blocks.get(i);
            List<String> mn = new ArrayList<>();
            List<String> tokens = new ArrayList<>();
            InstructionIterator instructions = currentProgram.getListing().getInstructions(b, true);
            while (instructions.hasNext()) {
                monitor.checkCancelled();
                Instruction ins = instructions.next();
                if (!f.getBody().contains(ins.getAddress())) continue;
                count++;
                if (count > MAX_INSTRUCTIONS) { truncated = true; break; }
                mn.add(ins.getMnemonicString().toUpperCase(Locale.ROOT));
                tokens.add(token(ins));
            }
            List<Integer> dst = new ArrayList<>();
            CodeBlockReferenceIterator dit = b.getDestinations(monitor);
            while (dit.hasNext()) {
                CodeBlockReference ref = dit.next();
                Address a = ref.getDestinationAddress();
                CodeBlock to = model.getFirstCodeBlockContaining(a, monitor);
                if (to == null) continue;
                Integer j = index.get(to.getFirstStartAddress().toString());
                if (j != null && !dst.contains(j)) dst.add(j);
            }
            Collections.sort(dst);
            for (Integer j : dst) edges.add("[" + i + "," + j + "]");
            StringBuilder row = new StringBuilder();
            row.append("{\"id\":").append(i)
               .append(",\"rva\":").append(q(rva(b.getFirstStartAddress())))
               .append(",\"mnemonics\":").append(arr(mn))
               .append(",\"tokens\":").append(arr(tokens))
               .append(",\"successors\":[");
            for (int j=0;j<dst.size();j++) { if (j>0) row.append(','); row.append(dst.get(j)); }
            row.append("]}");
            blockJson.add(row.toString());
            if (truncated) break;
        }
        String status = truncated ? "TRUNCATED" : "OK";
        return "{\"schema\":" + SCHEMA + ",\"rva\":" + q(requested)
            + ",\"function_entry_rva\":" + q(rva(f.getEntryPoint()))
            + ",\"address_kind\":" + q(kind)
            + ",\"function_name\":" + q(f.getName())
            + ",\"status\":" + q(status)
            + ",\"instruction_count\":" + count
            + ",\"block_count\":" + blocks.size()
            + ",\"blocks\":[" + String.join(",", blockJson)
            + "],\"edges\":[" + String.join(",", edges) + "]}";
    }
    @Override
    protected void run() throws Exception {
        String[] args = getScriptArgs();
        if (args.length != 2) throw new IllegalArgumentException("Expected <output.jsonl> <rvas.txt>");
        if (currentProgram == null) throw new IllegalStateException("No program opened");
        List<String> requests = new ArrayList<>();
        Set<String> seen = new HashSet<>();
        for (String line : Files.readAllLines(Paths.get(args[1]), StandardCharsets.UTF_8)) {
            String s = line.trim().toUpperCase(Locale.ROOT);
            if (s.isEmpty() || s.startsWith("#")) continue;
            if (!s.matches("0X[0-9A-F]{1,16}")) throw new IllegalArgumentException("Invalid RVA: " + s);
            String canonical = "0x" + Long.toHexString(Long.parseUnsignedLong(s.substring(2), 16)).toUpperCase(Locale.ROOT);
            if (seen.add(canonical)) requests.add(canonical);
            if (requests.size() > MAX_SELECTION) throw new IllegalArgumentException("Too many selected RVAs");
        }
        BasicBlockModel model = new BasicBlockModel(currentProgram);
        int ok=0;
        try (BufferedWriter out = Files.newBufferedWriter(Paths.get(args[0]), StandardCharsets.UTF_8)) {
            for (String r : requests) {
                monitor.checkCancelled();
                try {
                    String row = export(r, model);
                    out.write(row); out.newLine();
                    if (row.contains("\"status\":\"OK\"")) ok++;
                }
                catch (ghidra.util.exception.CancelledException cancelled) { throw cancelled; }
                catch (Exception e) {
                    out.write("{\"schema\":1,\"rva\":" + q(r) + ",\"status\":\"ERROR\",\"error\":" + q(e.getClass().getSimpleName() + ": " + e.getMessage()) + "}");
                    out.newLine();
                }
            }
        }
        println("DEEP_CFG_OK: requested=" + requests.size() + " complete=" + ok + " output=" + args[0]);
    }
}
