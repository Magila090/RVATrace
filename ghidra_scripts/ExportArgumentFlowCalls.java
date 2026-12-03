// DLL Analyzer v0.12.5: read-only bounded P-code taint and direct-call-site observations.
// Not interprocedural equivalence. Indirect calls and paths beyond first transfer are unknown.
// @category DLLAnalyzer
import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.Address;
import ghidra.program.model.lang.Register;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.Instruction;
import ghidra.program.model.listing.InstructionIterator;
import ghidra.program.model.pcode.PcodeOp;
import ghidra.program.model.pcode.Varnode;
import ghidra.program.model.symbol.Reference;
import ghidra.program.model.symbol.ReferenceIterator;
import java.io.BufferedWriter;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Paths;
import java.util.*;

public class ExportArgumentFlowCalls extends GhidraScript {
    private static final String SCHEMA="dll_analyzer_argflow_call_v125_v1";
    private static final int MAX_PREFIX=128, MAX_CALLS=48, MAX_BACK=24;
    private String q(String s){
        if(s==null)return "null";
        StringBuilder b=new StringBuilder("\"");
        for(char c:s.toCharArray()){
            if(c=='\\'||c=='\"')b.append('\\').append(c);
            else if(c=='\n')b.append("\\n");else if(c=='\r')b.append("\\r");
            else if(c=='\t')b.append("\\t");else if(c<32)b.append(' ');else b.append(c);
        }
        return b.append('"').toString();
    }
    private String rva(Address a){
        if(a==null||!a.isMemoryAddress())return null;
        long d=a.subtract(currentProgram.getImageBase());
        return d<0?null:"0x"+Long.toHexString(d).toUpperCase(Locale.ROOT);
    }
    private String arr(Collection<String> xs){
        StringBuilder b=new StringBuilder("[");boolean first=true;
        for(String v:xs){if(!first)b.append(',');first=false;b.append(q(v));}
        return b.append(']').toString();
    }
    private String canonical(String s){
        if(s==null)return null;
        String n=s.trim().toUpperCase(Locale.ROOT);
        if(n.equals("R8")||n.equals("R8D")||n.equals("R8W")||n.equals("R8B"))return "R8";
        if(n.equals("R9")||n.equals("R9D")||n.equals("R9W")||n.equals("R9B"))return "R9";
        return null;
    }
    private String vkey(Varnode v){
        if(v==null||v.isConstant())return null;
        if(v.isRegister()){
            Register reg=currentProgram.getRegister(v.getAddress(),v.getSize());
            if(reg!=null){
                Register base=reg.getBaseRegister();
                String n=base==null?reg.getName():base.getName();
                String arg=canonical(n);
                return "REG:"+(arg!=null?arg:n.toUpperCase(Locale.ROOT));
            }
        }
        return "VAR:"+v.getAddress().toString()+":"+v.getSize();
    }
    private Set<String> tags(Map<String,Set<String>> state,Varnode v){
        String key=vkey(v);if(key==null)return Collections.emptySet();
        if(state.containsKey(key))return state.get(key);
        if(key.equals("REG:R8"))return Collections.singleton("R8");
        if(key.equals("REG:R9"))return Collections.singleton("R9");
        return Collections.emptySet();
    }
    private boolean isZero(PcodeOp op){
        if(op.getOpcode()!=PcodeOp.INT_XOR&&op.getOpcode()!=PcodeOp.INT_SUB)return false;
        if(op.getNumInputs()!=2)return false;
        Varnode a=op.getInput(0),b=op.getInput(1);
        return a!=null&&a.equals(b);
    }
    private void add(Map<String,TreeSet<String>> sinks,Collection<String> sources,String sink){
        for(String s:sources){if(sinks.containsKey(s))sinks.get(s).add(sink);}
    }
    private String flowPrefix(Function f) throws ghidra.util.exception.CancelledException {
        Map<String,Set<String>> state=new HashMap<>();
        Map<String,TreeSet<String>> sinks=new LinkedHashMap<>();
        sinks.put("R8",new TreeSet<>());sinks.put("R9",new TreeSet<>());
        InstructionIterator it=currentProgram.getListing().getInstructions(f.getBody(),true);
        int count=0;String stop="END_OF_FUNCTION_BODY";Address first=null;
        List<String> sites=new ArrayList<>();
        while(it.hasNext()&&count<MAX_PREFIX){
            monitor.checkCancelled();
            Instruction ins=it.next();if(first==null)first=ins.getAddress();count++;
            String mn=ins.getMnemonicString().toUpperCase(Locale.ROOT);
            for(PcodeOp op:ins.getPcode()){
                int opcode=op.getOpcode();
                Set<String> union=new HashSet<>();
                for(int k=0;k<op.getNumInputs();k++)union.addAll(tags(state,op.getInput(k)));
                if(opcode==PcodeOp.STORE&&op.getNumInputs()>=3){
                    add(sinks,tags(state,op.getInput(1)),"MEMORY_ADDRESS");
                    add(sinks,tags(state,op.getInput(2)),"MEMORY_STORE_DATA");
                }else if(opcode==PcodeOp.CBRANCH){
                    add(sinks,union,"BRANCH_CONDITION");
                }else if(opcode==PcodeOp.RETURN){
                    add(sinks,union,"RETURN_OPERAND");
                }else if(opcode==PcodeOp.CALL||opcode==PcodeOp.CALLIND){
                    // Raw P-code CALL often omits ABI parameter registers.  This
                    // is only a possible live-in argument, not a proven use.
                    for(String arg:Arrays.asList("R8","R9"))
                        add(sinks,state.containsKey("REG:"+arg)?state.get("REG:"+arg):
                             Collections.singleton(arg),"CALL_ARG_POSSIBLE");
                }
                if(op.getOutput()!=null){
                    String key=vkey(op.getOutput());
                    if(key!=null){
                        if(isZero(op))state.put(key,Collections.emptySet());
                        else state.put(key,union);
                    }
                }
            }
            sites.add("{\"site_rva\":"+q(rva(ins.getAddress()))+",\"mnemonic\":"+q(mn)+"}");
            if(transfer(mn)) {stop="FIRST_CONTROL_TRANSFER";break;}
        }
        if(count==MAX_PREFIX&&stop.equals("END_OF_FUNCTION_BODY"))stop="PREFIX_LIMIT_REACHED";
        if(first==null||!first.equals(f.getEntryPoint()))throw new IllegalArgumentException("Missing entry instruction");
        return "{\"scanned_instructions\":"+count+",\"stop_reason\":"+q(stop)+
            ",\"sinks\":{\"R8\":"+arr(sinks.get("R8"))+
            ",\"R9\":"+arr(sinks.get("R9"))+"},\"sites\":["+String.join(",",sites)+"]}";
    }
    private boolean transfer(String m){
        return m.startsWith("J")||m.startsWith("CALL")||m.startsWith("RET")||
            m.startsWith("LOOP")||m.equals("INT")||m.equals("SYSCALL")||
            m.equals("UD2")||m.equals("HLT")||m.equals("IRET");
    }
    private boolean writes(Instruction ins,String arg){
        for(PcodeOp op:ins.getPcode()){
            String dest=vkey(op.getOutput());
            if(("REG:"+arg).equals(dest))return true;
        }
        return false;
    }
    private String localSetup(Instruction call,Function caller,String reg){
        Instruction previous=currentProgram.getListing().getInstructionBefore(call.getAddress());
        int n=0;
        while(previous!=null&&n++<MAX_BACK&&caller.getBody().contains(previous.getAddress())){
            String mn=previous.getMnemonicString().toUpperCase(Locale.ROOT);
            if(transfer(mn))return "UNKNOWN_CONTROL_BOUNDARY";
            if(writes(previous,reg)){
                String a=previous.getNumOperands()>0?previous.getDefaultOperandRepresentation(0):"";
                String b=previous.getNumOperands()>1?previous.getDefaultOperandRepresentation(1):"";
                String r=canonical(a);
                if(reg.equals(r)&&a!=null&&b!=null){
                    if((mn.equals("XOR")||mn.equals("SUB"))&&a.equalsIgnoreCase(b))return "EXPLICIT_ZERO";
                    if(mn.equals("MOV")){
                        String imm=b.trim().toLowerCase(Locale.ROOT);
                        try{
                            long val;
                            if(imm.endsWith("h")&&imm.matches("[0-9a-f]+h"))
                                val=Long.parseUnsignedLong(imm.substring(0,imm.length()-1),16);
                            else if(imm.startsWith("0x"))val=Long.parseUnsignedLong(imm.substring(2),16);
                            else if(imm.matches("[0-9]+"))val=Long.parseLong(imm);
                            else return "WRITTEN_VALUE_UNKNOWN";
                            return val==0?"EXPLICIT_ZERO":"EXPLICIT_NONZERO_CONSTANT";
                        }catch(Exception ignored){return "WRITTEN_VALUE_UNKNOWN";}
                    }
                }
                return "WRITTEN_VALUE_UNKNOWN";
            }
            previous=currentProgram.getListing().getInstructionBefore(previous.getAddress());
        }
        return "NO_LOCAL_WRITE_OBSERVED";
    }
    private String callSites(Function f) throws ghidra.util.exception.CancelledException {
        // Only explicit incoming instruction CALL references are enumerated.
        // Indirect calls through registers and vtables are inherently missing.
        ReferenceIterator refs=currentProgram.getReferenceManager().getReferencesTo(f.getEntryPoint());
        List<String> sites=new ArrayList<>();Set<String> seen=new HashSet<>();
        int total=0;
        while(refs.hasNext()){
            monitor.checkCancelled();Reference ref=refs.next();
            if(!ref.getReferenceType().isCall())continue;
            Address a=ref.getFromAddress();
            Instruction ins=currentProgram.getListing().getInstructionAt(a);
            Function caller=currentProgram.getFunctionManager().getFunctionContaining(a);
            if(ins==null||caller==null||!ins.getMnemonicString().toUpperCase(Locale.ROOT).startsWith("CALL"))continue;
            String site=rva(a);if(site==null||!seen.add(site))continue;
            total++;
            if(sites.size()>=MAX_CALLS)continue;
            sites.add("{\"site_rva\":"+q(site)+",\"caller_rva\":"+q(rva(caller.getEntryPoint()))+
                ",\"r8_setup\":"+q(localSetup(ins,caller,"R8"))+
                ",\"r9_setup\":"+q(localSetup(ins,caller,"R9"))+"}");
        }
        return "{\"direct_callsite_count\":"+total+",\"truncated\":"+(total>MAX_CALLS)+
            ",\"sites\":["+String.join(",",sites)+"]}";
    }
    private int instructionCount(Function f){
        int n=0;InstructionIterator it=currentProgram.getListing().getInstructions(f.getBody(),true);
        while(it.hasNext()){it.next();n++;}return n;
    }
    private String inspect(Function f) throws ghidra.util.exception.CancelledException {
        return "{\"schema\":"+q(SCHEMA)+",\"rva\":"+q(rva(f.getEntryPoint()))+
            ",\"full_instruction_count\":"+instructionCount(f)+
            ",\"complete\":true,\"entry_flow\":"+flowPrefix(f)+
            ",\"callers\":"+callSites(f)+"}";
    }
    @Override protected void run() throws Exception {
        String[] args=getScriptArgs();
        if(args.length!=2||currentProgram==null)throw new IllegalArgumentException("Expected output JSONL and request list");
        Set<String> seen=new HashSet<>();int count=0;
        try(BufferedWriter out=Files.newBufferedWriter(Paths.get(args[0]),StandardCharsets.UTF_8)){
            for(String raw:Files.readAllLines(Paths.get(args[1]),StandardCharsets.UTF_8)){
                monitor.checkCancelled();String s=raw.trim();if(s.isEmpty())continue;
                if(!s.matches("(?i)0x[0-9a-f]+"))throw new IllegalArgumentException("Invalid RVA: "+s);
                Address a=currentProgram.getImageBase().add(Long.parseUnsignedLong(s.substring(2),16));
                Function f=currentProgram.getFunctionManager().getFunctionAt(a);
                if(f==null||!seen.add(rva(f.getEntryPoint())))throw new IllegalArgumentException("Missing/duplicate function entry: "+s);
                out.write(inspect(f));out.newLine();count++;
            }
        }
        if(count==0)throw new IllegalArgumentException("No functions requested");
        println("ARGFLOW_CALL_OK:"+count);
    }
}
