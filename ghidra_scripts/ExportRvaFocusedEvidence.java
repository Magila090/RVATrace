// DLL Analyzer v0.8.1 — read-only inventory; reference features appended to schema 2.
// Script output is JSONL; fields from v0.6 are retained for backwards compatibility.
// @category DLLAnalyzer
import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressRange;
import ghidra.program.model.block.BasicBlockModel;
import ghidra.program.model.block.CodeBlock;
import ghidra.program.model.block.CodeBlockIterator;
import ghidra.program.model.block.CodeBlockReference;
import ghidra.program.model.block.CodeBlockReferenceIterator;
import ghidra.program.model.lang.Register;
import ghidra.program.model.listing.Data;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.FunctionIterator;
import ghidra.program.model.listing.Instruction;
import ghidra.program.model.listing.InstructionIterator;
import ghidra.program.model.scalar.Scalar;
import ghidra.program.model.symbol.Reference;
import java.io.BufferedWriter;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Paths;
import java.security.MessageDigest;
import java.util.ArrayList;
import java.util.Collections;
import java.util.HashSet;
import java.util.List;
import java.util.Locale;
import java.util.Set;

public class ExportRvaFocusedEvidence extends GhidraScript {
    private static final int SCHEMA_VERSION = 2;
    private static final int MAX_CALL_TARGETS = 8192;
    private static final int MAX_REFERENCE_TOKENS = 8192;
    private static final int MAX_REFERENCES_PER_FUNCTION = 100000;

    private static String hex(byte[] bytes) {
        StringBuilder sb = new StringBuilder(bytes.length * 2);
        for (byte b : bytes) sb.append(String.format(Locale.ROOT, "%02x", b & 0xff));
        return sb.toString();
    }
    private static String quote(String text) {
        if (text == null) return "null";
        StringBuilder sb = new StringBuilder("\"");
        for (int i = 0; i < text.length(); i++) {
            char c = text.charAt(i);
            if (c == '"') sb.append("\\\"");
            else if (c == '\\') sb.append("\\\\");
            else if (c == '\n') sb.append("\\n");
            else if (c == '\r') sb.append("\\r");
            else if (c == '\t') sb.append("\\t");
            else if (c < 32) sb.append(String.format(Locale.ROOT, "\\u%04x", (int)c));
            else sb.append(c);
        }
        return sb.append('"').toString();
    }
    private String rva(Address address) {
        return "0x" + Long.toHexString(address.subtract(currentProgram.getImageBase())).toUpperCase(Locale.ROOT);
    }
    private static void update(MessageDigest d, String text) {
        d.update(text.getBytes(StandardCharsets.UTF_8));
        d.update((byte) 0);
    }
    private static MessageDigest digest() throws Exception {
        return MessageDigest.getInstance("SHA-256");
    }
    private String operandShape(Instruction ins) {
        StringBuilder sb = new StringBuilder();
        for (int i = 0; i < ins.getNumOperands(); i++) {
            if (i != 0) sb.append('|');
            Object[] objects = ins.getOpObjects(i);
            if (objects.length == 0) sb.append("EMPTY");
            for (Object obj : objects) {
                if (obj instanceof Register) sb.append("REG:").append(((Register)obj).getName());
                else if (obj instanceof Scalar) sb.append("IMM:").append(((Scalar)obj).bitLength());
                else if (obj instanceof Address) sb.append("ADDR");
                else sb.append("OTHER");
                sb.append(';');
            }
        }
        return sb.toString();
    }
    // More selective operand fingerprint than v0.7: preserve small immediates.
    // This remains a heuristic; displacement/relocation changes may cause misses.
    private String semanticOperandShape(Instruction ins) {
        StringBuilder sb = new StringBuilder();
        for (int i = 0; i < ins.getNumOperands(); i++) {
            if (i != 0) sb.append('|');
            Object[] objs = ins.getOpObjects(i);
            if (objs.length == 0) sb.append("EMPTY");
            for (Object obj : objs) {
                if (obj instanceof Register) sb.append("REG:").append(((Register)obj).getName());
                else if (obj instanceof Scalar) {
                    Scalar value = (Scalar)obj;
                    long v = value.getSignedValue();
                    if (v >= -32 && v <= 255) sb.append("IMM:").append(v);
                    else sb.append("IMM_BITS:").append(value.bitLength());
                }
                else if (obj instanceof Address) sb.append("RELOCATABLE_ADDR");
                else sb.append("OTHER");
                sb.append(';');
            }
        }
        return sb.toString();
    }
    private static String digestText(String text) throws Exception {
        MessageDigest d = digest();
        d.update(text.getBytes(StandardCharsets.UTF_8));
        return hex(d.digest());
    }
    private static String sortedJsonArray(Set<String> values) {
        List<String> sorted = new ArrayList<>(values);
        Collections.sort(sorted);
        StringBuilder sb = new StringBuilder("[");
        for (int i = 0; i < sorted.size(); i++) {
            if (i != 0) sb.append(',');
            sb.append(quote(sorted.get(i)));
        }
        return sb.append(']').toString();
    }
    // Stable reference tokens deliberately exclude raw addresses and pointer bytes.
    // Literal strings are hashed, so logs do not expose their contents.
    private String referenceToken(Data data) throws Exception {
        if (data.hasStringValue()) {
            Object value = data.getValue();
            if (value instanceof String) {
                String str = (String)value;
                if (str.length() >= 3 && str.length() <= 2048) {
                    return "S:" + digestText(str);
                }
            }
            return null;
        }
        String kind = data.getDataType().getName();
        if (kind == null || kind.isEmpty()) return null;
        kind = kind.length() > 96 ? kind.substring(0, 96) : kind;
        // Data type is a weak clue, *not* a global-object identity.
        return "D:" + digestText(kind + ":" + Math.min(data.getLength(), 256));
    }
    private String bodyRanges(Function f) {
        StringBuilder sb = new StringBuilder("[");
        java.util.Iterator<AddressRange> it = f.getBody().getAddressRanges();
        boolean first = true;
        while (it.hasNext()) {
            AddressRange range = it.next();
            if (!first) sb.append(',');
            first = false;
            sb.append("[\"").append(rva(range.getMinAddress())).append("\",\"")
              .append(rva(range.getMaxAddress())).append("\"]");
        }
        return sb.append(']').toString();
    }
    private String cfgJson(Function f, BasicBlockModel model) throws Exception {
        CodeBlockIterator it = model.getCodeBlocksContaining(f.getBody(), monitor);
        int blocks = 0;
        int edges = 0;
        int exits = 0;
        int backwardEdges = 0;  // heuristic only; not an exact loop count
        Set<String> uniqueBlocks = new HashSet<>();
        List<CodeBlock> blockList = new ArrayList<>();
        while (it.hasNext()) {
            monitor.checkCancelled();
            CodeBlock block = it.next();
            String id = block.getFirstStartAddress().toString();
            if (uniqueBlocks.add(id)) {
                blockList.add(block);
                blocks++;
            }
        }
        for (CodeBlock block : blockList) {
            monitor.checkCancelled();
            boolean internalOut = false;
            CodeBlockReferenceIterator dests = block.getDestinations(monitor);
            while (dests.hasNext()) {
                CodeBlockReference ref = dests.next();
                Address target = ref.getDestinationAddress();
                if (f.getBody().contains(target)) {
                    internalOut = true;
                    edges++;
                    if (target.compareTo(block.getFirstStartAddress()) <= 0) backwardEdges++;
                }
            }
            if (!internalOut) exits++;
        }
        return "\"cfg_status\":\"OK\",\"cfg_blocks\":" + blocks +
               ",\"cfg_edges\":" + edges + ",\"cfg_terminal_blocks\":" + exits +
               ",\"cfg_backward_edges\":" + backwardEdges;
    }
    @Override
    protected void run() throws Exception {
        String[] args = getScriptArgs();
        if (args.length != 2) throw new IllegalArgumentException("Expected output JSONL and selected RVA file paths");
        if (currentProgram == null) throw new IllegalStateException("No current program");
        BasicBlockModel blocks = new BasicBlockModel(currentProgram);
        int count = 0;
        int degraded = 0;
        try (BufferedWriter out = Files.newBufferedWriter(Paths.get(args[0]), StandardCharsets.UTF_8)) {
            java.util.List<Function> selected = new java.util.ArrayList<>();
            java.util.Set<String> seen = new java.util.HashSet<>();
            for (String requested : Files.readAllLines(Paths.get(args[1]), StandardCharsets.UTF_8)) {
                monitor.checkCancelled();
                String text = requested.trim();
                if (text.isEmpty()) continue;
                if (!(text.startsWith("0x") || text.startsWith("0X")))
                    throw new IllegalArgumentException("Selected RVA not hexadecimal: " + text);
                long displacement = Long.parseUnsignedLong(text.substring(2), 16);
                Address where = currentProgram.getImageBase().add(displacement);
                Function function = currentProgram.getFunctionManager().getFunctionAt(where);
                if (function == null) throw new IllegalArgumentException("No function at " + text);
                if (!seen.add(text.toUpperCase(Locale.ROOT)))
                    throw new IllegalArgumentException("Duplicate requested RVA: " + text);
                selected.add(function);
            }
            if (selected.isEmpty()) throw new IllegalArgumentException("No selected RVA entries");
            for (Function f : selected) {
                monitor.checkCancelled();
                MessageDigest bytesHash = digest();
                MessageDigest mnemonicHash = digest();
                MessageDigest normalizedHash = digest();
                MessageDigest semanticHash = digest();
                InstructionIterator instrs = currentProgram.getListing().getInstructions(f.getBody(), true);
                int instructions = 0, calls = 0, branches = 0, returns = 0;
                boolean readable = true, normalizedComplete = true, semanticComplete = true;
                Set<String> directCalls = new HashSet<>();
                Set<String> stringRefs = new HashSet<>();
                Set<String> dataRefs = new HashSet<>();
                int referenceCount = 0;
                int referenceErrorCount = 0;
                boolean referenceComplete = true;
                boolean referenceTruncated = false;
                while (instrs.hasNext()) {
                    monitor.checkCancelled();
                    Instruction ins = instrs.next();
                    instructions++;
                    try { bytesHash.update(ins.getBytes()); }
                    catch (Exception e) { readable = false; }
                    String mnemonic = ins.getMnemonicString().toUpperCase(Locale.ROOT);
                    update(mnemonicHash, mnemonic);
                    try { update(normalizedHash, mnemonic + ":" + operandShape(ins)); }
                    catch (Exception e) { normalizedComplete = false; }
                    try { update(semanticHash, mnemonic + ":" + semanticOperandShape(ins)); }
                    catch (Exception e) { semanticComplete = false; }
                    if (ins.getFlowType().isCall()) {
                        calls++;
                        for (Address dest : ins.getFlows()) {
                            try { directCalls.add(rva(dest)); } catch (Exception ignored) { }
                        }
                    }
                    try {
                        for (Reference ref : ins.getReferencesFrom()) {
                            if (referenceCount >= MAX_REFERENCES_PER_FUNCTION) {
                                referenceTruncated = true;
                                break;
                            }
                            if (!ref.getToAddress().isMemoryAddress()) continue;
                            Data data = currentProgram.getListing().getDefinedDataContaining(ref.getToAddress());
                            if (data == null || !data.isDefined()) continue;
                            referenceCount++;
                            String token = referenceToken(data);
                            if (token == null) continue;
                            if (token.startsWith("S:")) {
                                if (stringRefs.size() < MAX_REFERENCE_TOKENS) stringRefs.add(token);
                                else if (!stringRefs.contains(token)) referenceTruncated = true;
                            }
                            else {
                                if (dataRefs.size() < MAX_REFERENCE_TOKENS) dataRefs.add(token);
                                else if (!dataRefs.contains(token)) referenceTruncated = true;
                            }
                        }
                    }
                    catch (ghidra.util.exception.CancelledException cancelled) { throw cancelled; }
                    catch (Exception e) { referenceComplete = false; referenceErrorCount++; }
                    if (ins.getFlowType().isJump()) branches++;
                    if (ins.getFlowType().isTerminal()) returns++;
                }
                String cfg;
                try { cfg = cfgJson(f, blocks); }
                catch (ghidra.util.exception.CancelledException cancelled) { throw cancelled; }
                catch (Exception e) {
                    cfg = "\"cfg_status\":\"ERROR\",\"cfg_blocks\":null,\"cfg_edges\":null,"
                        + "\"cfg_terminal_blocks\":null,\"cfg_backward_edges\":null";
                    degraded++;
                }
                List<String> sortedCalls = new ArrayList<>(directCalls);
                Collections.sort(sortedCalls);
                boolean callsTruncated = sortedCalls.size() > MAX_CALL_TARGETS;
                StringBuilder callArray = new StringBuilder("[");
                for (int i = 0; i < sortedCalls.size() && i < MAX_CALL_TARGETS; i++) {
                    if (i > 0) callArray.append(',');
                    callArray.append(quote(sortedCalls.get(i)));
                }
                callArray.append(']');
                if (!readable || !normalizedComplete || !semanticComplete || instructions == 0 || !referenceComplete) degraded++;
                out.write("{\"inventory_schema\":" + SCHEMA_VERSION + ",\"rva\":" + quote(rva(f.getEntryPoint())) + ",");
                out.write("\"name\":" + quote(f.getName()) + ",");
                out.write("\"body_ranges\":" + bodyRanges(f) + ",");
                out.write("\"body_bytes\":" + f.getBody().getNumAddresses() + ",");
                out.write("\"instruction_count\":" + instructions + ",");
                out.write("\"call_instructions\":" + calls + ",\"branch_instructions\":" + branches + ",");
                out.write("\"terminal_instructions\":" + returns + ",");
                out.write("\"bytes_readable\":" + readable + ",");
                out.write("\"byte_sha256\":" + quote(readable && instructions > 0 ? hex(bytesHash.digest()) : "") + ",");
                out.write("\"mnemonic_sha256\":" + quote(instructions > 0 ? hex(mnemonicHash.digest()) : "") + ",");
                out.write("\"normalized_sha256\":" + quote(normalizedComplete && instructions > 0 ? hex(normalizedHash.digest()) : "") + ",");
                out.write("\"normalized_status\":" + quote(normalizedComplete && instructions > 0 ? "OK" : "INCOMPLETE") + ",");
                out.write("\"semantic_sha256\":" + quote(semanticComplete && instructions > 0 ? hex(semanticHash.digest()) : "") + ",");
                out.write("\"semantic_status\":" + quote(semanticComplete && instructions > 0 ? "OK" : "INCOMPLETE") + ",");
                out.write("\"body_status\":\"OK\",\"is_thunk\":" + f.isThunk() + ",");
                // These are analyzer hypotheses rather than verified ABI declarations.
                out.write("\"abi_hypothesis\":{\"parameter_count\":" + f.getParameterCount() +
                          ",\"calling_convention\":" + quote(f.getCallingConventionName()) + "},");
                out.write("\"direct_call_targets\":" + callArray + ",\"direct_call_targets_truncated\":" + callsTruncated + ",");
                out.write("\"reference_features_status\":" + quote(referenceComplete ? "OK" : "ERROR") + ",");
                out.write("\"reference_features_truncated\":" + referenceTruncated + ",");
                out.write("\"reference_count\":" + referenceCount + ",");
                out.write("\"reference_error_count\":" + referenceErrorCount + ",");
                out.write("\"string_reference_tokens\":" + sortedJsonArray(stringRefs) + ",");
                out.write("\"data_reference_tokens\":" + sortedJsonArray(dataRefs) + ",");
                out.write(cfg + "}");
                out.newLine();
                count++;
                if (count % 10000 == 0) println("INVENTORY_PROGRESS: " + count);
            }
        }
        println("FOCUSED_INVENTORY_OK: " + count + " functions, degraded_features=" + degraded + "; output=" + args[0]);
    }
}
