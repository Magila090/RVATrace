// DLL Analyzer v0.10.4: instruction windows and conservative split-boundary inspection.
// -postScript ExportInstructionWindows.java <output.jsonl> <selected_rvas.txt>
// @category DLLAnalyzer
import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.Address;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.Instruction;
import ghidra.program.model.listing.Listing;
import ghidra.program.model.lang.Register;
import ghidra.program.model.scalar.Scalar;
import java.io.BufferedWriter;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Paths;
import java.util.ArrayList;
import java.util.HashSet;
import java.util.List;
import java.util.Locale;
import java.util.Set;

public class ExportInstructionWindows extends GhidraScript {
    private static final int SCHEMA = 1;
    private static final int MAX_REQUESTS = 2048;
    private static final int SIDE_INSTRUCTIONS = 48;
    private static final long MAX_SIDE_BYTES = 0x200;

    private static String q(String str) {
        if (str == null) return "null";
        StringBuilder sb = new StringBuilder("\"");
        for (int i = 0; i < str.length(); i++) {
            char c = str.charAt(i);
            if (c == '\\') sb.append("\\\\");
            else if (c == '"') sb.append("\\\"");
            else if (c == '\n') sb.append("\\n");
            else if (c == '\r') sb.append("\\r");
            else if (c == '\t') sb.append("\\t");
            else if (c < 32) sb.append(String.format(Locale.ROOT,"\\u%04x",(int)c));
            else sb.append(c);
        }
        return sb.append('"').toString();
    }
    private String rva(Address a) {
        return "0x" + Long.toHexString(a.subtract(currentProgram.getImageBase())).toUpperCase(Locale.ROOT);
    }
    private String token(Instruction ins) {
        StringBuilder b = new StringBuilder(ins.getMnemonicString().toUpperCase(Locale.ROOT));
        for (int i = 0; i < ins.getNumOperands(); i++) {
            b.append(':');
            Object[] objects = ins.getOpObjects(i);
            if (objects.length == 0) b.append("EMPTY");
            for (Object o : objects) {
                if (o instanceof Register) {
                    Register r = (Register)o;
                    b.append("R").append(r.getBitLength());
                } else if (o instanceof Scalar) {
                    long value = ((Scalar)o).getSignedValue();
                    if (value >= -16 && value <= 255) b.append("I").append(value);
                    else b.append("I_LARGE");
                } else if (o instanceof Address) b.append("ADDR");
                else b.append("OTHER");
                b.append('.');
            }
        }
        return b.toString();
    }
    private String row(Instruction ins) {
        return "{\"rva\":" + q(rva(ins.getAddress()))
             + ",\"token\":" + q(token(ins))
             + ",\"mnemonic\":" + q(ins.getMnemonicString().toUpperCase(Locale.ROOT))
             + ",\"length\":" + ins.getLength() + "}";
    }
    private boolean sameFunction(Function f, Instruction candidate) {
        if (f == null || candidate == null) return false;
        return f.getBody().contains(candidate.getAddress());
    }
    private String exportOne(String requested, Listing listing) throws Exception {
        Address address;
        try {
            address = currentProgram.getImageBase().addNoWrap(
                Long.parseUnsignedLong(requested.substring(2), 16));
        } catch (Exception e) {
            return "{\"schema\":1,\"rva\":"+q(requested)+",\"status\":\"BAD_ADDRESS\"}";
        }
        Instruction exact = listing.getInstructionAt(address);
        Instruction center = exact;
        boolean snapped = false;
        if (center == null) {
            center = listing.getInstructionContaining(address);
            if (center == null) center = listing.getInstructionAfter(address);
            if (center != null && Math.abs(center.getAddress().subtract(address)) <= 0x40) snapped = true;
            else center = null;
        }
        if (center == null) {
            return "{\"schema\":1,\"rva\":"+q(requested)+",\"status\":\"NOT_INSTRUCTION\"}";
        }
        Function function = currentProgram.getFunctionManager().getFunctionContaining(center.getAddress());
        if (function == null) {
            return "{\"schema\":1,\"rva\":"+q(requested)+",\"status\":\"NO_FUNCTION\"}";
        }
        List<Instruction> left = new ArrayList<>();
        List<Instruction> right = new ArrayList<>();
        Instruction cursor = center;
        int leftOutside = 0;
        int rightOutside = 0;
        while (left.size() < SIDE_INSTRUCTIONS) {
            monitor.checkCancelled();
            Instruction prior = listing.getInstructionBefore(cursor.getAddress());
            if (prior == null) break;
            if (!sameFunction(function, prior) && leftOutside >= 12) break;
            if (prior.getMaxAddress().getOffset()+1 != cursor.getMinAddress().getOffset()) break;
            if (center.getAddress().subtract(prior.getAddress()) > MAX_SIDE_BYTES) break;
            left.add(0, prior);
            if (!sameFunction(function, prior)) leftOutside++;
            cursor = prior;
        }
        cursor = center;
        while (right.size() < SIDE_INSTRUCTIONS) {
            monitor.checkCancelled();
            Instruction next = listing.getInstructionAfter(cursor.getAddress());
            if (next == null) break;
            if (!sameFunction(function, next) && rightOutside >= 12) break;
            if (cursor.getMaxAddress().getOffset()+1 != next.getMinAddress().getOffset()) break;
            if (next.getAddress().subtract(center.getAddress()) > MAX_SIDE_BYTES) break;
            right.add(next);
            if (!sameFunction(function, next)) rightOutside++;
            cursor = next;
        }
        List<Instruction> all = new ArrayList<>();
        all.addAll(left); all.add(center); all.addAll(right);
        // Separate evidence for a likely Ghidra split: the immediately
        // preceding instruction *falls through* into the exact entry, while
        // belonging to a different Ghidra function. Mere adjacency is weak.
        Instruction predecessor = listing.getInstructionBefore(center.getAddress());
        Function predecessorOwner = predecessor == null ? null :
            currentProgram.getFunctionManager().getFunctionContaining(predecessor.getAddress());
        boolean contiguousPredecessor = predecessor != null &&
            predecessor.getMaxAddress().getOffset() + 1 == center.getMinAddress().getOffset();
        boolean crossOwner = predecessorOwner != null &&
            !predecessorOwner.getBody().contains(center.getAddress());
        Address fallthrough = predecessor == null ? null : predecessor.getFallThrough();
        boolean predecessorFallthrough = contiguousPredecessor &&
            fallthrough != null && fallthrough.equals(center.getAddress());
        StringBuilder b = new StringBuilder();
        b.append("{\"schema\":").append(SCHEMA)
         .append(",\"rva\":").append(q(requested))
         .append(",\"status\":").append(q(snapped ? "SNAPPED" : "OK"))
         .append(",\"actual_center_rva\":").append(q(rva(center.getAddress())))
         .append(",\"exact_instruction_start\":").append(!snapped)
         .append(",\"function_entry_rva\":").append(q(rva(function.getEntryPoint())))
         .append(",\"predecessor_rva\":").append(q(predecessor == null ? null : rva(predecessor.getAddress())))
         .append(",\"predecessor_function_rva\":").append(q(predecessorOwner == null ? null : rva(predecessorOwner.getEntryPoint())))
         .append(",\"predecessor_owned_by_other_function\":").append(crossOwner)
         .append(",\"cross_function_fallthrough\":").append(predecessorFallthrough && crossOwner)
         .append(",\"center_index\":").append(left.size())
         .append(",\"before_count\":").append(left.size())
         .append(",\"after_count\":").append(right.size())
         .append(",\"cross_function_before\":").append(leftOutside)
         .append(",\"cross_function_after\":").append(rightOutside)
         .append(",\"left_limit_hit\":").append(left.size()==SIDE_INSTRUCTIONS)
         .append(",\"right_limit_hit\":").append(right.size()==SIDE_INSTRUCTIONS)
         .append(",\"instructions\":[");
        for (int i = 0; i < all.size(); i++) {
            if (i > 0) b.append(',');
            b.append(row(all.get(i)));
        }
        return b.append("]}").toString();
    }
    @Override protected void run() throws Exception {
        String[] args = getScriptArgs();
        if (args.length != 2) throw new IllegalArgumentException("Expected output.jsonl selected_rvas.txt");
        if (currentProgram == null) throw new IllegalStateException("No current program");
        List<String> selected = new ArrayList<>();
        Set<String> seen = new HashSet<>();
        for (String line : Files.readAllLines(Paths.get(args[1]), StandardCharsets.UTF_8)) {
            String s = line.trim().toUpperCase(Locale.ROOT);
            if (s.isEmpty() || s.startsWith("#")) continue;
            if (!s.matches("0X[0-9A-F]{1,16}")) throw new IllegalArgumentException("Bad RVA "+s);
            String normalized = "0x" + Long.toHexString(
                Long.parseUnsignedLong(s.substring(2), 16)).toUpperCase(Locale.ROOT);
            if (seen.add(normalized)) selected.add(normalized);
            if (selected.size() > MAX_REQUESTS) throw new IllegalArgumentException("Too many RVAs");
        }
        Listing listing = currentProgram.getListing();
        int ok = 0;
        try (BufferedWriter out = Files.newBufferedWriter(Paths.get(args[0]), StandardCharsets.UTF_8)) {
            for (String request : selected) {
                monitor.checkCancelled();
                try {
                    String result = exportOne(request, listing);
                    out.write(result); out.newLine();
                    if (result.contains("\"status\":\"OK\"")) ok++;
                } catch (ghidra.util.exception.CancelledException e) { throw e; }
                catch (Exception e) {
                    out.write("{\"schema\":1,\"rva\":"+q(request)+",\"status\":\"ERROR\",\"error\":"+
                        q(e.getClass().getSimpleName()+": "+e.getMessage())+"}");
                    out.newLine();
                }
            }
        }
        println("INTERIOR_WINDOWS_OK: requested="+selected.size()+" exact="+ok+" output="+args[0]);
    }
}
