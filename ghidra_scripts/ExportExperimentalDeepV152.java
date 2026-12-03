// DLL Analyzer v0.15.2 — read-only whole-CFG register provenance and pointer-slot neighbors.
// @category DLLAnalyzer
import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressOutOfBoundsException;
import ghidra.program.model.lang.Register;
import ghidra.program.model.listing.*;
import ghidra.program.model.symbol.Reference;
import ghidra.program.model.symbol.ReferenceIterator;
import ghidra.program.model.pcode.PcodeOp;
import ghidra.program.model.pcode.Varnode;
import ghidra.program.model.mem.MemoryAccessException;
import java.io.BufferedWriter;
import java.nio.charset.StandardCharsets;
import java.nio.file.*;
import java.util.*;

public class ExportExperimentalDeepV152 extends GhidraScript {
    static final String SCHEMA="dll_analyzer_deep_v152_v1";
    static final int MAX_INS=12000,MAX_ITER=220000,MAX_REFS=48,WINDOW=48,MAX_DEEP_EVENTS=9000;
    // Upper guard for RVA of mapped functions in these x64 PE DLLs. Addresses
    // outside the loaded image must not be passed to Address.add().
    static final long MAX_POINTER_RVA=0x10000000L;
    static boolean inImageRva(long pointer,long imageBase){
        if(Long.compareUnsigned(pointer,imageBase)<0)return false;
        long rva=pointer-imageBase;
        return Long.compareUnsigned(rva,MAX_POINTER_RVA)<=0;
    }
    static final String[] ARGS={"RCX","RDX","R8","R9"};
    String q(String s){
        if(s==null)return "null";StringBuilder b=new StringBuilder("\"");
        for(char c:s.toCharArray()){
            if(c=='\\'||c=='\"')b.append('\\').append(c);
            else if(c=='\n')b.append("\\n");else if(c=='\r')b.append("\\r");
            else if(c=='\t')b.append("\\t");else if(c<32)b.append(' ');else b.append(c);
        }return b.append('"').toString();
    }
    String hx(Address a){
        if(a==null||!a.isMemoryAddress())return null;
        long n=a.subtract(currentProgram.getImageBase());
        return n<0?null:"0x"+Long.toHexString(n).toUpperCase(Locale.ROOT);
    }
    String rkey(Varnode v){
        if(v==null||!v.isRegister())return null;
        Register r=currentProgram.getRegister(v.getAddress(),v.getSize());
        if(r==null)return null;Register base=r.getBaseRegister();
        return "REG:"+(base==null?r.getName():base.getName()).toUpperCase(Locale.ROOT);
    }
    String ukey(Varnode v){return v!=null&&v.isUnique()?"U:"+v.getAddress()+":"+v.getSize():null;}
    Set<String> copy(Set<String> x){return x==null?new TreeSet<String>():new TreeSet<String>(x);}
    Set<String> tags(Map<String,Set<String>> state,Map<String,Set<String>> tmp,Varnode v){
        if(v==null)return Collections.emptySet();
        if(v.isConstant()){
            long n=v.getOffset();
            // Stable small constants only: never turn a relocation into a fake match.
            return n<=0xFFL?Collections.singleton("IMM:"+Long.toHexString(n)):Collections.<String>emptySet();
        }
        String k=rkey(v);if(k!=null)return state.containsKey(k)?state.get(k):Collections.<String>emptySet();
        k=ukey(v);if(k!=null)return tmp.containsKey(k)?tmp.get(k):Collections.<String>emptySet();
        return Collections.emptySet();
    }
    void join(Map<String,Set<String>> dest,Map<String,Set<String>> src){
        for(Map.Entry<String,Set<String>> e:src.entrySet())dest.computeIfAbsent(e.getKey(),k->new TreeSet<String>()).addAll(e.getValue());
    }
    void sink(Map<String,Set<String>> sinks,Set<String> labels,String effect){
        for(String x:labels)if(x.startsWith("ARG_"))sinks.computeIfAbsent(x,k->new TreeSet<String>()).add(effect);
    }
    Map<String,Set<String>> transfer(Instruction ins,Map<String,Set<String>> previous,
            Map<String,Set<String>> sinks,Map<String,Set<String>> callOut) {
        Map<String,Set<String>> state=new HashMap<>();join(state,previous);
        Map<String,Set<String>> temporary=new HashMap<>();
        boolean call=ins.getMnemonicString().toUpperCase(Locale.ROOT).startsWith("CALL");
        if(call){
            for(String arg:ARGS){
                Set<String> t=copy(state.get("REG:"+arg));
                if(!t.isEmpty())callOut.computeIfAbsent(arg,k->new TreeSet<String>()).addAll(t);
                sink(sinks,t,"CALL:"+arg);
            }
        }
        for(PcodeOp op:ins.getPcode()){
            int code=op.getOpcode();Set<String> used=new TreeSet<>();
            for(int j=0;j<op.getNumInputs();j++)used.addAll(tags(state,temporary,op.getInput(j)));
            if(code==PcodeOp.LOAD&&op.getNumInputs()>1){
                sink(sinks,tags(state,temporary,op.getInput(1)),"LOAD_ADDR");
            }else if(code==PcodeOp.STORE&&op.getNumInputs()>2){
                sink(sinks,tags(state,temporary,op.getInput(1)),"STORE_ADDR");
                sink(sinks,tags(state,temporary,op.getInput(2)),"STORE_DATA");
            }else if(code==PcodeOp.CBRANCH){sink(sinks,used,"BRANCH");}
            else if(code==PcodeOp.RETURN){
                sink(sinks,copy(state.get("REG:RAX")),"RETURN_RAX");
            }
            Varnode out=op.getOutput();
            if(out!=null){
                boolean zero=(code==PcodeOp.INT_XOR||code==PcodeOp.INT_SUB)&&
                    op.getNumInputs()==2&&op.getInput(0).equals(op.getInput(1));
                if(zero)used.clear();
                String key=rkey(out);
                if(key!=null){if(used.isEmpty())state.remove(key);else state.put(key,copy(used));}
                else {key=ukey(out);if(key!=null){if(used.isEmpty())temporary.remove(key);else temporary.put(key,copy(used));}}
            }
        }
        if(call){
            // Windows x64 volatile register clobber: unknown after CALL until rewritten.
            for(String reg:Arrays.asList("RCX","RDX","R8","R9","R10","R11","RAX"))state.remove("REG:"+reg);
        }
        return state;
    }
    String stringSet(Set<String> set){
        List<String> p=new ArrayList<>();if(set!=null)for(String v:set)p.add(q(v));
        return "["+String.join(",",p)+"]";
    }
    // This is a separate, strictly observational v0.15.2 data channel.
    // Unlike the old ARG -> broad sink set, preserve the P-code operation,
    // the input argument provenance and small, non-address constants.
    // Purely synthetic register assignments are not used as proof of ABI.
    String deepFlow(List<Instruction> instructions,List<Map<String,Set<String>>> states){
        TreeMap<String,Integer> tokens=new TreeMap<>();
        TreeMap<String,Integer> bigrams=new TreeMap<>();
        ArrayList<String> sequence=new ArrayList<>();
        int total=0;boolean capped=false;
        for(int ix=0;ix<instructions.size();ix++){
            Map<String,Set<String>> initial=states.get(ix);
            if(initial==null)continue;
            Map<String,Set<String>> state=new HashMap<>();join(state,initial);
            Map<String,Set<String>> temporaries=new HashMap<>();
            for(PcodeOp op:instructions.get(ix).getPcode()){
                int code=op.getOpcode();TreeSet<String> used=new TreeSet<>();
                TreeSet<String> directConstants=new TreeSet<>();
                for(int j=0;j<op.getNumInputs();j++){
                    Varnode node=op.getInput(j);
                    used.addAll(tags(state,temporaries,node));
                    if(node!=null&&node.isConstant()){
                        long value=node.getOffset();
                        if(Long.compareUnsigned(value,0x7FL)<=0)
                            directConstants.add("K"+Long.toHexString(value));
                    }
                }
                if(!used.isEmpty()){
                    for(String source:used){
                        if(!source.startsWith("ARG_"))continue;
                        String token=source+"|P"+code;
                        // Only operands small enough not to be likely relocations.
                        // Keep two or fewer constants to avoid combinatorial noise.
                        int bound=0;
                        for(String c:directConstants){if(bound++>=2)break;token+="|"+c;}
                        tokens.put(token,tokens.getOrDefault(token,0)+1);
                        if(sequence.size()<MAX_DEEP_EVENTS)sequence.add(token);
                        else capped=true;
                        total++;
                    }
                }
                Varnode out=op.getOutput();
                if(out!=null){
                    boolean zero=(code==PcodeOp.INT_XOR||code==PcodeOp.INT_SUB)&&
                        op.getNumInputs()==2&&op.getInput(0).equals(op.getInput(1));
                    if(zero)used.clear();
                    String key=rkey(out);
                    if(key!=null){if(used.isEmpty())state.remove(key);else state.put(key,copy(used));}
                    else{key=ukey(out);if(key!=null){
                        if(used.isEmpty())temporaries.remove(key);else temporaries.put(key,copy(used));}}
                }
            }
        }
        for(int i=0;i+1<sequence.size();i++){
            String key=sequence.get(i)+">"+sequence.get(i+1);
            bigrams.put(key,bigrams.getOrDefault(key,0)+1);
        }
        List<String> ts=new ArrayList<>(),bs=new ArrayList<>();
        for(Map.Entry<String,Integer> e:tokens.entrySet())ts.add(q(e.getKey())+":"+e.getValue());
        for(Map.Entry<String,Integer> e:bigrams.entrySet())bs.add(q(e.getKey())+":"+e.getValue());
        return "{\"total\":"+total+",\"capped\":"+capped+
               ",\"tokens\":{"+String.join(",",ts)+"},\"bigrams\":{"+String.join(",",bs)+"}}";
    }

    String pointerWindows(Function f,List<Address> refs){
        List<String> windows=new ArrayList<>();
        long image=currentProgram.getImageBase().getOffset();
        for(Address slot:refs){
            if(slot.getOffset()%8!=0)continue;
            // A Ghidra data reference alone is not proof of an actual function
            // pointer. Require raw 64-bit memory at the central slot to point
            // exactly at this function's entry before auditing its neighbors.
            try{if(currentProgram.getMemory().getLong(slot)!=f.getEntryPoint().getOffset())continue;}
            catch(MemoryAccessException ex){continue;}
            List<String> entries=new ArrayList<>();int valid=0;
            for(int delta=-WINDOW;delta<=WINDOW;delta++){
                Address addr;
                try{addr=slot.add((long)delta*8);}catch(Exception ex){continue;}
                try {
                    long ptr=currentProgram.getMemory().getLong(addr);
                    // Compare as UNSIGNED: a raw pointer may have its sign bit
                    // set or point far outside the PE image. Signed `offset >`
                    // incorrectly let huge values reach Address.add().
                    if(!inImageRva(ptr,image))continue;
                    long offset=ptr-image;
                    Address pointed=currentProgram.getImageBase().add(offset);
                    if(!currentProgram.getMemory().contains(pointed))continue;
                    Function neighbor=currentProgram.getFunctionManager().getFunctionAt(pointed);
                    if(neighbor!=null){valid++;entries.add("{\"delta\":"+delta+",\"target_rva\":"+q(hx(neighbor.getEntryPoint()))+"}");}
                }catch(MemoryAccessException|AddressOutOfBoundsException|IllegalArgumentException ex){
                    /* Unmapped, unreadable, or out-of-bounds pointer: not disproof. */
                }
            }
            if(valid>=2)windows.add("{\"slot_rva\":"+q(hx(slot))+
                ",\"neighbors\":["+String.join(",",entries)+"]}");
        }
        return "["+String.join(",",windows)+"]";
    }
    String inspect(Function f) throws ghidra.util.exception.CancelledException {
        List<Instruction> instructions=new ArrayList<>();
        InstructionIterator iterator=currentProgram.getListing().getInstructions(f.getBody(),true);
        boolean truncated=false;
        while(iterator.hasNext()){
            monitor.checkCancelled();if(instructions.size()>=MAX_INS){truncated=true;break;}
            instructions.add(iterator.next());
        }
        Map<Address,Integer> lookup=new HashMap<>();
        for(int i=0;i<instructions.size();i++)lookup.put(instructions.get(i).getAddress(),i);
        List<List<Integer>> edges=new ArrayList<>();
        for(Instruction ins:instructions){
            TreeSet<Integer> adjacent=new TreeSet<>();
            Address fall=ins.getFallThrough();
            if(fall!=null&&lookup.containsKey(fall))adjacent.add(lookup.get(fall));
            Address[] flows=ins.getFlows();if(flows!=null)for(Address dest:flows){
                Integer idx=lookup.get(dest);if(idx!=null)adjacent.add(idx);
            }
            edges.add(new ArrayList<>(adjacent));
        }
        Map<String,Set<String>> sinks=new TreeMap<>();
        Map<Address,Map<String,Set<String>>> atCalls=new HashMap<>();
        List<Map<String,Set<String>>> states=new ArrayList<>();
        for(int i=0;i<instructions.size();i++)states.add(null);
        int visited=0,steps=0;
        boolean dataflowComplete=!truncated;
        if(!instructions.isEmpty()&&lookup.containsKey(f.getEntryPoint())){
            Map<String,Set<String>> first=new HashMap<>();
            for(String reg:ARGS)first.put("REG:"+reg,Collections.singleton("ARG_"+reg));
            int start=lookup.get(f.getEntryPoint());states.set(start,first);
            ArrayDeque<Integer> pending=new ArrayDeque<>();boolean[] queued=new boolean[instructions.size()];
            pending.add(start);queued[start]=true;
            while(!pending.isEmpty()){
                monitor.checkCancelled();
                if(++steps>MAX_ITER){dataflowComplete=false;break;}
                int i=pending.removeFirst();queued[i]=false;
                Instruction ins=instructions.get(i);
                Map<String,Set<String>> incoming=states.get(i);
                Map<String,Set<String>> callOut=atCalls.computeIfAbsent(ins.getAddress(),k->new TreeMap<>());
                Map<String,Set<String>> result=transfer(ins,incoming,sinks,callOut);
                for(int successor:edges.get(i)){
                    Map<String,Set<String>> prev=states.get(successor);
                    if(prev==null){
                        states.set(successor,new HashMap<>());join(states.get(successor),result);
                        if(!queued[successor]){pending.add(successor);queued[successor]=true;}
                    }else{
                        Map<String,Set<String>> merged=new HashMap<>();join(merged,prev);join(merged,result);
                        if(!merged.equals(prev)){states.set(successor,merged);
                            if(!queued[successor]){pending.add(successor);queued[successor]=true;}
                        }
                    }
                }
            }
            for(Map<String,Set<String>> s:states)if(s!=null)visited++;
            // Do not claim complete CFG coverage when a computed indirect jump
            // or missing function-body edges left most instructions unreachable.
            // 70% is a conservative screening threshold, not semantic proof.
            if(visited*10 < instructions.size()*7)dataflowComplete=false;
        }else dataflowComplete=false;
        List<Address> referenceSlots=new ArrayList<>();int totalRefs=0;
        ReferenceIterator it=currentProgram.getReferenceManager().getReferencesTo(f.getEntryPoint());
        while(it.hasNext()){
            monitor.checkCancelled();Reference ref=it.next();Address from=ref.getFromAddress();
            if(from==null||!from.isMemoryAddress())continue;
            if(currentProgram.getFunctionManager().getFunctionContaining(from)==null){
                totalRefs++;
                if(referenceSlots.size()<MAX_REFS)referenceSlots.add(from);
            }
        }
        List<String> formattedCalls=new ArrayList<>();
        for(Instruction ins:instructions){
            if(!ins.getMnemonicString().toUpperCase(Locale.ROOT).startsWith("CALL"))continue;
            Address[] flow=ins.getFlows();String callee=null;
            if(flow!=null&&flow.length==1){Function target=currentProgram.getFunctionManager().getFunctionAt(flow[0]);
                if(target!=null)callee=hx(target.getEntryPoint());
            }
            Map<String,Set<String>> argmap=atCalls.get(ins.getAddress());List<String> argstrings=new ArrayList<>();
            if(argmap!=null)for(String reg:ARGS)argstrings.add(q(reg)+":"+stringSet(argmap.get(reg)));
            formattedCalls.add("{\"site_rva\":"+q(hx(ins.getAddress()))+
                ",\"offset\":"+ins.getAddress().subtract(f.getEntryPoint())+
                ",\"callee_rva\":"+q(callee)+
                ",\"args\":{" +String.join(",",argstrings)+"}}");
        }
        List<String> formattedSinks=new ArrayList<>();
        for(Map.Entry<String,Set<String>> entry:sinks.entrySet()){
            formattedSinks.add(q(entry.getKey())+":"+stringSet(entry.getValue()));
        }
        return "{\"schema\":"+q(SCHEMA)+",\"rva\":"+q(hx(f.getEntryPoint()))+
            ",\"instruction_count\":"+instructions.size()+",\"truncated\":"+truncated+
            ",\"dataflow_complete\":"+dataflowComplete+
            ",\"reachable_instruction_count\":"+visited+
            ",\"dataflow_steps\":"+steps+
            ",\"body_taint_sinks\":{" +String.join(",",formattedSinks)+"}"+
            ",\"deep_flow\":"+deepFlow(instructions,states)+
            ",\"call_argument_sources\":["+String.join(",",formattedCalls)+"]"+
            ",\"pointer_span\":"+WINDOW+
            ",\"pointer_windows\":"+pointerWindows(f,referenceSlots)+
            ",\"nonfunction_ref_count\":"+totalRefs+"}";
    }
    @Override protected void run() throws Exception {
        String[] args=getScriptArgs();
        if(args.length!=2||currentProgram==null)throw new IllegalArgumentException("Need outfile.jsonl request_rvas.txt");
        Set<Long> seen=new HashSet<>();int count=0;
        try(BufferedWriter writer=Files.newBufferedWriter(Paths.get(args[0]),StandardCharsets.UTF_8)){
            for(String raw:Files.readAllLines(Paths.get(args[1]),StandardCharsets.UTF_8)){
                monitor.checkCancelled();String val=raw.trim();if(val.isEmpty())continue;
                if(!val.matches("(?i)0x[0-9a-f]+"))throw new IllegalArgumentException("Bad RVA: "+val);
                long n=Long.parseUnsignedLong(val.substring(2),16);
                if(!seen.add(n))throw new IllegalArgumentException("Duplicate RVA: "+val);
                Function f=currentProgram.getFunctionManager().getFunctionAt(currentProgram.getImageBase().add(n));
                if(f==null)throw new IllegalArgumentException("Missing exact function entry: "+val);
                writer.write(inspect(f));writer.newLine();count++;
            }
        }
        if(count==0)throw new IllegalArgumentException("No function requested");
        println("EXPERIMENTAL_DEEP_V152_OK:"+count);
    }
}
