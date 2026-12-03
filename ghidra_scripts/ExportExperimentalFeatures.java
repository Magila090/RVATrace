// DLL Analyzer v0.15.0 — read-only shared experimental call/P-code evidence.
// @category DLLAnalyzer
import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.Address;
import ghidra.program.model.listing.*;
import ghidra.program.model.lang.Register;
import ghidra.program.model.symbol.Reference;
import ghidra.program.model.symbol.ReferenceIterator;
import ghidra.program.model.pcode.PcodeOp;
import ghidra.program.model.pcode.Varnode;
import java.nio.file.*;
import java.nio.charset.StandardCharsets;
import java.io.BufferedWriter;
import java.util.*;

public class ExportExperimentalFeatures extends GhidraScript {
    static final String SCHEMA="dll_analyzer_experimental_features_v150_v1";
    static final int MAX_INS=50000, MAX_CALLS=4096, MAX_TOKENS=10000;
    String q(String s){
        if(s==null)return "null";
        StringBuilder b=new StringBuilder("\"");
        for(char ch:s.toCharArray()){
            if(ch=='\\'||ch=='\"')b.append('\\').append(ch);
            else if(ch=='\n')b.append("\\n");else if(ch=='\r')b.append("\\r");
            else if(ch=='\t')b.append("\\t");else if(ch<32)b.append(' ');else b.append(ch);
        }
        return b.append('"').toString();
    }
    String hx(Address a){
        if(a==null||!a.isMemoryAddress())return null;
        long delta=a.subtract(currentProgram.getImageBase());
        return delta<0?null:"0x"+Long.toHexString(delta).toUpperCase(Locale.ROOT);
    }
    boolean control(String mnemonic){
        String m=mnemonic.toUpperCase(Locale.ROOT);
        return m.startsWith("J")||m.startsWith("CALL")||m.startsWith("RET")||m.startsWith("LOOP")||m.equals("SYSCALL")||m.equals("INT");
    }
    String vkey(Varnode v){
        if(v==null||v.isConstant())return null;
        if(v.isRegister()){
            Register reg=currentProgram.getRegister(v.getAddress(),v.getSize());
            if(reg!=null){Register base=reg.getBaseRegister();
                return "REG:"+(base!=null?base.getName():reg.getName()).toUpperCase(Locale.ROOT);
            }
        }
        return "VAR:"+v.getAddress().toString()+":"+v.getSize();
    }
    Set<String> tags(Map<String,Set<String>> map,Varnode v){
        String key=vkey(v);if(key==null)return Collections.emptySet();
        Set<String> result=map.get(key);
        if(result!=null)return result;
        if(key.equals("REG:RCX"))return Collections.singleton("RCX");
        if(key.equals("REG:RDX"))return Collections.singleton("RDX");
        if(key.equals("REG:R8"))return Collections.singleton("R8");
        if(key.equals("REG:R9"))return Collections.singleton("R9");
        return Collections.emptySet();
    }
    String inspect(Function f) throws ghidra.util.exception.CancelledException {
        InstructionIterator it=currentProgram.getListing().getInstructions(f.getBody(),true);
        TreeMap<Integer,Integer> opcodes=new TreeMap<>();
        TreeSet<String> constants=new TreeSet<>(),fields=new TreeSet<>();
        Map<String,Set<String>> taint=new HashMap<>();
        Map<String,TreeSet<String>> sinks=new TreeMap<>();
        for(String a:Arrays.asList("RCX","RDX","R8","R9"))sinks.put(a,new TreeSet<String>());
        TreeSet<String> dataRefs=new TreeSet<>();int totalDataRefs=0;
        ReferenceIterator incoming=currentProgram.getReferenceManager().getReferencesTo(f.getEntryPoint());
        while(incoming.hasNext()){
            monitor.checkCancelled();Reference ref=incoming.next();
            Address from=ref.getFromAddress();
            if(from==null||!from.isMemoryAddress())continue;
            if(currentProgram.getFunctionManager().getFunctionContaining(from)==null){
                totalDataRefs++;
                String refRva=hx(from);
                if(refRva!=null&&dataRefs.size()<8192)dataRefs.add(refRva);
            }
        }
        List<String> calls=new ArrayList<>();int total=0,totalCalls=0;
        boolean taintPrefix=true,truncated=false;
        while(it.hasNext()){
            monitor.checkCancelled();
            if(total>=MAX_INS){truncated=true;break;}
            Instruction ins=it.next();total++;
            String mnemonic=ins.getMnemonicString().toUpperCase(Locale.ROOT);
            for(PcodeOp op:ins.getPcode()){
                int code=op.getOpcode();opcodes.put(code,opcodes.getOrDefault(code,0)+1);
                Set<String> used=new HashSet<>();
                for(int k=0;k<op.getNumInputs();k++){
                    Varnode arg=op.getInput(k);
                    if(arg!=null&&arg.isConstant() && code!=PcodeOp.CALL && code!=PcodeOp.BRANCH &&
                         code!=PcodeOp.CBRANCH && code!=PcodeOp.CALLIND){
                        long val=arg.getOffset();
                        if(val<=0xFFFFL && constants.size()<MAX_TOKENS)
                            constants.add(Integer.toString(code)+":"+Long.toHexString(val));
                        if(code==PcodeOp.INT_ADD&&val<=0x400&&val>0&&fields.size()<MAX_TOKENS)
                            fields.add(Long.toHexString(val));
                    }
                    if(taintPrefix)used.addAll(tags(taint,arg));
                }
                if(taintPrefix){
                    if(code==PcodeOp.STORE && op.getNumInputs()>=3){
                        for(String tag:tags(taint,op.getInput(1)))sinks.get(tag).add("MEM_ADDR");
                        for(String tag:tags(taint,op.getInput(2)))sinks.get(tag).add("MEM_DATA");
                    } else if(code==PcodeOp.CBRANCH){
                        for(String tag:used)sinks.get(tag).add("BRANCH");
                    } else if(code==PcodeOp.RETURN){
                        for(String tag:used)sinks.get(tag).add("RETURN");
                    }
                    if(op.getOutput()!=null){
                        String k=vkey(op.getOutput());if(k!=null){
                            boolean selfZero=(code==PcodeOp.INT_XOR||code==PcodeOp.INT_SUB)&&
                                  op.getNumInputs()==2&&op.getInput(0).equals(op.getInput(1));
                            taint.put(k,selfZero?Collections.<String>emptySet():used);
                        }
                    }
                }
            }
            if(mnemonic.startsWith("CALL")){
                totalCalls++;
                if(calls.size()<MAX_CALLS){
                    Address[] flows=ins.getFlows();String callee=null;
                    if(flows!=null&&flows.length==1){
                        Function dest=currentProgram.getFunctionManager().getFunctionAt(flows[0]);
                        if(dest!=null)callee=hx(dest.getEntryPoint());
                    }
                    long offset=ins.getAddress().subtract(f.getEntryPoint());
                    calls.add("{\"site_rva\":"+q(hx(ins.getAddress()))+",\"offset\":"+offset+
                         ",\"callee_rva\":"+q(callee)+"}");
                }
            }
            if(control(mnemonic))taintPrefix=false;
        }
        if(totalCalls>MAX_CALLS)truncated=true;
        List<String> pc=new ArrayList<>();
        for(Map.Entry<Integer,Integer> e:opcodes.entrySet())pc.add(q(Integer.toString(e.getKey()))+":"+e.getValue());
        List<String> si=new ArrayList<>();
        for(Map.Entry<String,TreeSet<String>> e:sinks.entrySet()){
            List<String> list=new ArrayList<>();for(String v:e.getValue())list.add(q(v));
            si.add(q(e.getKey())+":"+"["+String.join(",",list)+"]");
        }
        List<String> con=new ArrayList<>();for(String v:constants)con.add(q(v));
        List<String> data=new ArrayList<>();for(String v:dataRefs)data.add(q(v));
        List<String> offs=new ArrayList<>();for(String v:fields)offs.add(q(v));
        return "{\"schema\":"+q(SCHEMA)+",\"rva\":"+q(hx(f.getEntryPoint()))+
          ",\"instruction_count\":"+total+",\"truncated\":"+truncated+
          ",\"total_calls\":"+totalCalls+",\"calls\":["+String.join(",",calls)+"]"+
          ",\"pcode_hist\":{ "+String.join(",",pc)+"},\"pcode_constants\":["+String.join(",",con)+"]"+
          ",\"field_offsets\":["+String.join(",",offs)+"],\"prefix_taint_sinks\":{ "+String.join(",",si)+"},"+
          "\"incoming_nonfunction_data_refs\":["+String.join(",",data)+"],"+
          "\"incoming_nonfunction_data_ref_total\":"+totalDataRefs+"}";
    }
    @Override protected void run() throws Exception {
        String[] args=getScriptArgs();
        if(args.length!=2||currentProgram==null)throw new IllegalArgumentException("Need outfile.jsonl request_rvas.txt");
        Set<Long> done=new HashSet<>();int count=0;
        try(BufferedWriter writer=Files.newBufferedWriter(Paths.get(args[0]),StandardCharsets.UTF_8)){
            for(String raw:Files.readAllLines(Paths.get(args[1]),StandardCharsets.UTF_8)){
                monitor.checkCancelled();String val=raw.trim();if(val.isEmpty())continue;
                if(!val.matches("(?i)0x[0-9a-f]+"))throw new IllegalArgumentException("Bad RVA: "+val);
                long x=Long.parseUnsignedLong(val.substring(2),16);
                if(!done.add(x))throw new IllegalArgumentException("Duplicate RVA: "+val);
                Function f=currentProgram.getFunctionManager().getFunctionAt(currentProgram.getImageBase().add(x));
                if(f==null)throw new IllegalArgumentException("Missing exact function entry: "+val);
                writer.write(inspect(f));writer.newLine();count++;
            }
        }
        if(count==0)throw new IllegalArgumentException("Empty RVA request");
        println("EXPERIMENTAL_FEATURES_OK:"+count);
    }
}
