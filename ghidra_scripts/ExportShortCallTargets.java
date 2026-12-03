// v0.12.2 — read-only, targeted CALL-site investigation in short functions.
// This is descriptive only: Ghidra's no-return and function boundaries are hints.
// @category DLLAnalyzer
import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.Address;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.Instruction;
import ghidra.program.model.listing.InstructionIterator;
import java.io.BufferedWriter;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Paths;
import java.util.ArrayList;
import java.util.HashSet;
import java.util.List;
import java.util.Locale;
import java.util.Set;

public class ExportShortCallTargets extends GhidraScript {
    private static final String SCHEMA="dll_analyzer_short_call_target_v122_v1";
    private String q(String value) {
        if (value==null) return "null";
        StringBuilder b=new StringBuilder("\"");
        for (char c:value.toCharArray()) {
            if (c=='\\' || c=='\"') b.append('\\').append(c);
            else if (c=='\n') b.append("\\n");
            else if (c=='\r') b.append("\\r");
            else if (c<32) b.append(' ');
            else b.append(c);
        }
        return b.append('"').toString();
    }
    private String rva(Address a) {
        if (a==null || !a.isMemoryAddress()) return null;
        long delta=a.subtract(currentProgram.getImageBase());
        return delta<0?null:"0x"+Long.toHexString(delta).toUpperCase(Locale.ROOT);
    }
    private String fnRva(Function f) {return f==null?null:rva(f.getEntryPoint());}
    private String callJson(Instruction ins) {
        Address[] flows=ins.getFlows();
        Address dest=flows!=null && flows.length==1?flows[0]:null;
        Function exact=dest==null?null:currentProgram.getFunctionManager().getFunctionAt(dest);
        Function containing=dest==null?null:currentProgram.getFunctionManager().getFunctionContaining(dest);
        Function resolved=exact!=null?exact:containing;
        boolean isDirect=dest!=null && !ins.getFlowType().isComputed();
        StringBuilder out=new StringBuilder("{");
        out.append("\"site_rva\":").append(q(rva(ins.getAddress())));
        out.append(",\"mnemonic\":").append(q(ins.getMnemonicString()));
        out.append(",\"flow_is_computed\":").append(ins.getFlowType().isComputed());
        out.append(",\"direct_target_rva\":").append(q(isDirect?rva(dest):null));
        out.append(",\"target_function_entry_rva\":").append(q(fnRva(resolved)));
        out.append(",\"target_is_function_entry\":").append(exact!=null);
        out.append(",\"target_is_thunk\":").append(resolved==null?"null":Boolean.toString(resolved.isThunk()));
        out.append(",\"target_has_no_return\":").append(resolved==null?"null":Boolean.toString(resolved.hasNoReturn()));
        out.append(",\"target_name_hint\":").append(q(resolved==null?null:resolved.getName()));
        out.append(",\"instruction_fallthrough_rva\":").append(q(rva(ins.getFallThrough())));
        out.append(",\"target_resolution\":").append(q(!isDirect?"INDIRECT_OR_UNKNOWN":
                      exact!=null?"DIRECT_FUNCTION_ENTRY":containing!=null?"INSIDE_FUNCTION":"NO_FUNCTION_AT_TARGET"));
        return out.append('}').toString();
    }
    private String inspect(Function function) throws Exception {
        int count=0;
        boolean hasRet=false;
        boolean hasJump=false;
        List<String> calls=new ArrayList<>();
        List<String> instructions=new ArrayList<>();
        InstructionIterator it=currentProgram.getListing().getInstructions(function.getBody(),true);
        while (it.hasNext()) {
            monitor.checkCancelled();
            Instruction ins=it.next();count++;
            if (count>64) throw new IllegalStateException("Function too large for targeted call analysis: "+fnRva(function));
            String mnemonic=ins.getMnemonicString().toUpperCase(Locale.ROOT);
            if (mnemonic.startsWith("RET") || mnemonic.equals("IRET")) hasRet=true;
            if (mnemonic.equals("JMP") || mnemonic.equals("JMPQ") || mnemonic.equals("LJMP") || ins.getFlowType().isJump())hasJump=true;
            if (mnemonic.startsWith("CALL") || mnemonic.equals("LCALL"))calls.add(callJson(ins));
            instructions.add("{\"rva\":"+q(rva(ins.getAddress()))+
                ",\"mnemonic\":"+q(mnemonic)+
                ",\"flow_kind\":"+q(ins.getFlowType().toString())+"}");
        }
        StringBuilder out=new StringBuilder("{");
        out.append("\"schema\":").append(q(SCHEMA));
        out.append(",\"rva\":").append(q(fnRva(function)));
        out.append(",\"instruction_count\":").append(count);
        out.append(",\"has_return_instruction\":").append(hasRet);
        out.append(",\"has_jump_instruction\":").append(hasJump);
        out.append(",\"calls\":[").append(String.join(",",calls)).append("]");
        out.append(",\"instructions\":[").append(String.join(",",instructions)).append("]");
        out.append(",\"complete\":true}");
        return out.toString();
    }
    @Override
    protected void run() throws Exception {
        String[] args=getScriptArgs();
        if (args.length!=2 || currentProgram==null)
            throw new IllegalArgumentException("Expected output JSONL and list of RVA");
        int count=0;
        Set<String> seen=new HashSet<>();
        try (BufferedWriter out=Files.newBufferedWriter(Paths.get(args[0]),StandardCharsets.UTF_8)) {
            for (String raw:Files.readAllLines(Paths.get(args[1]),StandardCharsets.UTF_8)) {
                monitor.checkCancelled();String s=raw.trim();
                if (s.isEmpty())continue;
                if (!s.matches("(?i)0x[0-9a-f]+"))throw new IllegalArgumentException("Invalid RVA "+s);
                Address a=currentProgram.getImageBase().add(Long.parseUnsignedLong(s.substring(2),16));
                Function f=currentProgram.getFunctionManager().getFunctionAt(a);
                if (f==null || !seen.add(fnRva(f)))
                    throw new IllegalArgumentException("Missing/duplicate function entry "+s);
                out.write(inspect(f));out.newLine();count++;
            }
        }
        if (count==0)throw new IllegalArgumentException("No call targets requested");
        println("SHORT_CALL_TARGET_OK:"+count);
    }
}
