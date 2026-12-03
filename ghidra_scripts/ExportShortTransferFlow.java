// v0.12.3 — read-only selected x86/x64 tail-transfer/operand evidence.
// Instruction mnemonic takes precedence over Ghidra CALL_TERMINATOR for JMP.
// @category DLLAnalyzer
import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.Address;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.Instruction;
import ghidra.program.model.listing.InstructionIterator;
import ghidra.program.model.lang.Register;
import ghidra.program.model.pcode.PcodeOp;
import ghidra.program.model.pcode.Varnode;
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
import java.util.TreeSet;

public class ExportShortTransferFlow extends GhidraScript {
    private static final String SCHEMA="dll_analyzer_short_transfer_v123_v1";
    private String quote(String v) {
        if (v==null)return "null";
        StringBuilder b=new StringBuilder("\"");
        for (char c:v.toCharArray()){
            if(c=='\\'||c=='\"') b.append('\\').append(c);
            else if(c=='\n') b.append("\\n");
            else if(c=='\r') b.append("\\r");
            else if(c=='\t') b.append("\\t");
            else if(c<32) b.append(' ');
            else b.append(c);
        }
        return b.append('"').toString();
    }
    private String addr(Address a){
        if(a==null||!a.isMemoryAddress())return null;
        long diff=a.subtract(currentProgram.getImageBase());
        if(diff<0)return null;
        return "0x"+Long.toHexString(diff).toUpperCase(Locale.ROOT);
    }
    private String array(Iterable<String> data){
        StringBuilder b=new StringBuilder("[");
        for(String v:data){if(b.length()>1)b.append(',');b.append(quote(v));}
        return b.append(']').toString();
    }
    private boolean jmp(String m){return m.equals("JMP")||m.equals("JMPQ")||m.equals("LJMP");}
    private boolean call(String m){return m.startsWith("CALL")||m.equals("LCALL");}
    private String clazz(String mn,boolean computed){
        if(jmp(mn))return computed?"INDIRECT_JUMP":"DIRECT_JUMP";
        if(call(mn))return computed?"INDIRECT_CALL":"DIRECT_CALL";
        if(mn.startsWith("RET")||mn.equals("IRET")||mn.equals("IRETQ"))return "RETURN";
        if(mn.startsWith("J"))return "CONDITIONAL_BRANCH";
        return "OTHER";
    }
    private String regName(Varnode node){
        if(node==null||!node.isRegister())return null;
        Register reg=currentProgram.getRegister(node.getAddress(),node.getSize());
        return reg==null?"REG_"+node.getAddress().toString():reg.getName();
    }
    private String operandJson(Instruction ins,int index){
        Set<String> registers=new TreeSet<>();
        List<String> scalars=new ArrayList<>();
        Object[] objs=ins.getOpObjects(index);
        if(objs!=null)for(Object o:objs){
            if(o instanceof Register)registers.add(((Register)o).getName());
            if(o instanceof Scalar)scalars.add(((Scalar)o).toString());
        }
        // Operand text is a Ghidra representation, not proof of dataflow.
        String text=ins.getDefaultOperandRepresentation(index);
        return "{\"text\":"+quote(text)+",\"registers\":"+array(registers)+
            ",\"scalars\":"+array(scalars)+"}";
    }
    private String instructionJson(Instruction ins,List<String> transfers){
        String mn=ins.getMnemonicString().toUpperCase(Locale.ROOT);
        boolean computed=ins.getFlowType().isComputed();
        String flow=clazz(mn,computed);
        Address[] flows=ins.getFlows();
        Address destination=flows!=null&&flows.length==1&&!computed?flows[0]:null;
        String target=(flow.equals("DIRECT_JUMP")||flow.equals("DIRECT_CALL"))?addr(destination):null;
        if(target==null&&flow.equals("DIRECT_JUMP")){
            // A JMP without recoverable destination is not a proven direct JMP.
            flow="UNKNOWN_JUMP";
        }
        if(target==null&&flow.equals("DIRECT_CALL"))flow="INDIRECT_CALL";
        List<String> ops=new ArrayList<>();
        for(int i=0;i<ins.getNumOperands();i++)ops.add(operandJson(ins,i));
        Set<String> written=new TreeSet<>();
        List<String> pcode=new ArrayList<>();
        for(PcodeOp op:ins.getPcode()){
            pcode.add(op.getMnemonic());
            String reg=regName(op.getOutput());
            if(reg!=null)written.add(reg);
        }
        String site=addr(ins.getAddress());
        StringBuilder b=new StringBuilder("{");
        b.append("\"site_rva\":").append(quote(site));
        b.append(",\"mnemonic\":").append(quote(mn));
        b.append(",\"ghidra_flow\":").append(quote(ins.getFlowType().toString()));
        b.append(",\"computed\":").append(computed);
        b.append(",\"flow_class\":").append(quote(flow));
        b.append(",\"target_rva\":").append(quote(target));
        b.append(",\"operands\":[").append(String.join(",",ops)).append(']');
        b.append(",\"written_registers\":").append(array(written));
        b.append(",\"pcode_operations\":").append(array(pcode));
        if(flow.endsWith("_JUMP")||flow.endsWith("_CALL")){
            Function resolved=destination==null?null:currentProgram.getFunctionManager().getFunctionContaining(destination);
            Function exact=destination==null?null:currentProgram.getFunctionManager().getFunctionAt(destination);
            transfers.add("{\"site_rva\":"+quote(site)+",\"flow_class\":"+quote(flow)+
                ",\"target_rva\":"+quote(target)+",\"target_function_rva\":"+
                quote(resolved==null?null:addr(resolved.getEntryPoint()))+
                ",\"target_is_function_entry\":"+(exact!=null)+"}");
        }
        return b.append('}').toString();
    }
    private String inspect(Function f) throws Exception{
        List<String> ins=new ArrayList<>(),transfers=new ArrayList<>();
        InstructionIterator it=currentProgram.getListing().getInstructions(f.getBody(),true);
        while(it.hasNext()){
            monitor.checkCancelled();
            if(ins.size()>=8)throw new IllegalArgumentException("Expected fewer than eight instructions: "+f.getName());
            ins.add(instructionJson(it.next(),transfers));
        }
        if(ins.isEmpty())throw new IllegalArgumentException("Empty function");
        // Only label a direct JMP with setup when the sole transfer is final.
        // Other control paths remain undecided, including indirect branches.
        String last=ins.get(ins.size()-1);
        boolean lastDirect=last.contains("\"flow_class\":\"DIRECT_JUMP\"");
        boolean noOtherControlFlow=true;
        for(int i=0;i<ins.size()-1;i++){
            String head=ins.get(i);
            if(head.contains("\"flow_class\":\"RETURN\"") ||
               head.contains("\"flow_class\":\"CONDITIONAL_BRANCH\"") ||
               head.contains("\"flow_class\":\"UNKNOWN_JUMP\"")){
                noOtherControlFlow=false;break;
            }
        }
        String kind=transfers.size()==1&&lastDirect&&noOtherControlFlow?(ins.size()==1?"PURE_DIRECT_JUMP":"DIRECT_JUMP_WITH_SETUP"):
            "COMPLEX_SHORT";
        StringBuilder b=new StringBuilder("{\"schema\":").append(quote(SCHEMA));
        b.append(",\"rva\":").append(quote(addr(f.getEntryPoint())));
        b.append(",\"instruction_count\":").append(ins.size());
        b.append(",\"complete\":true,\"classification\":").append(quote(kind));
        b.append(",\"instructions\":[").append(String.join(",",ins)).append(']');
        b.append(",\"transfers\":[").append(String.join(",",transfers)).append("]}");
        return b.toString();
    }
    @Override protected void run() throws Exception{
        String[] args=getScriptArgs();
        if(args.length!=2||currentProgram==null)throw new IllegalArgumentException("Expected output path and RVA list");
        int count=0; Set<String> seen=new HashSet<>();
        try(BufferedWriter out=Files.newBufferedWriter(Paths.get(args[0]),StandardCharsets.UTF_8)){
            for(String raw:Files.readAllLines(Paths.get(args[1]),StandardCharsets.UTF_8)){
                monitor.checkCancelled();String s=raw.trim();if(s.isEmpty())continue;
                if(!s.matches("(?i)0x[0-9a-f]+"))throw new IllegalArgumentException("Bad RVA "+s);
                Address a=currentProgram.getImageBase().add(Long.parseUnsignedLong(s.substring(2),16));
                Function f=currentProgram.getFunctionManager().getFunctionAt(a);
                if(f==null||!seen.add(addr(f.getEntryPoint())))throw new IllegalArgumentException("Missing/duplicate RVA "+s);
                out.write(inspect(f));out.newLine();count++;
            }
        }
        if(count==0)throw new IllegalArgumentException("No short-transfer RVAs");
        println("SHORT_TRANSFER_OK:"+count);
    }
}
