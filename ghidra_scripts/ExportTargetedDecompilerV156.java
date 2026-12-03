// DLL Analyzer v0.15.6: bounded, read-only targeted decompiler evidence.
// Request line: 0xFUNCTION_RVA|0xSITE_RVA,0xSITE_RVA
// @category DLLAnalyzer
import ghidra.app.script.GhidraScript;
import ghidra.app.decompiler.DecompInterface;
import ghidra.app.decompiler.DecompileResults;
import ghidra.program.model.address.Address;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.Instruction;
import ghidra.program.model.pcode.HighFunction;
import ghidra.program.model.pcode.PcodeOp;
import ghidra.program.model.pcode.PcodeOpAST;
import ghidra.program.model.pcode.Varnode;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Paths;
import java.io.BufferedWriter;
import java.util.*;

public class ExportTargetedDecompilerV156 extends GhidraScript {
    static final String SCHEMA="dll_analyzer_targeted_decomp_v156_v1";
    static final int MAX_FUNCTIONS=80, MAX_SITES=16, MAX_C_CHARS=24000;
    static final int MAX_PCODE_OPS=30000, MAX_INSTRUCTIONS=30000, MAX_CALL_SITES=2000;
    static String q(String input) {
        if(input==null)return "null";
        StringBuilder b=new StringBuilder("\"");
        for(char c:input.toCharArray()){
            if(c=='\\')b.append("\\\\");
            else if(c=='\"')b.append("\\\"");
            else if(c=='\n')b.append("\\n");
            else if(c=='\r')b.append("\\r");
            else if(c=='\t')b.append("\\t");
            else if(c<0x20)b.append(String.format(Locale.ROOT,"\\u%04x",(int)c));
            else b.append(c);
        }
        return b.append('"').toString();
    }
    static String arr(Collection<String> elements){return "["+String.join(",",elements)+"]";}
    static void inc(Map<String,Integer> m,String key){m.put(key,m.getOrDefault(key,0)+1);}
    static String counts(Map<String,Integer> m){
        List<String> e=new ArrayList<>();
        for(Map.Entry<String,Integer> kv:m.entrySet())e.add(q(kv.getKey())+":"+kv.getValue());
        return "{"+String.join(",",e)+"}";
    }
    String rva(Address a){
        if(a==null||!a.isMemoryAddress())return null;
        long n=a.getOffset()-currentProgram.getImageBase().getOffset();
        if(Long.compareUnsigned(a.getOffset(),currentProgram.getImageBase().getOffset())<0 ||
           Long.compareUnsigned(n,0x10000000L)>0)return null;
        return "0x"+Long.toHexString(n).toUpperCase(Locale.ROOT);
    }
    Address addr(String h){
        long n=Long.parseUnsignedLong(h.substring(2),16);
        if(Long.compareUnsigned(n,0x10000000L)>0)throw new IllegalArgumentException("Unexpected RVA "+h);
        return currentProgram.getImageBase().add(n);
    }
    String siteEntry(String address,boolean found,List<String> mnemonics,List<String> operations){
        return "{\"site_rva\":"+q(address)+",\"found\":"+found+
               ",\"instruction_context\":"+arr(mnemonics)+",\"pcode_ops\":"+arr(operations)+"}";
    }
    String failure(String rv,List<String> sites,String status,String message){
        return "{\"schema\":"+q(SCHEMA)+",\"rva\":"+q(rv)+
               ",\"requested_sites\":"+jsonSites(sites)+",\"status\":"+q(status)+
               ",\"message\":"+q(message)+"}";
    }
    String jsonSites(List<String> sites){List<String> names=new ArrayList<>();for(String n:sites)names.add(q(n));return arr(names);}
    String varType(Varnode node){
        if(node==null)return "null";
        if(node.isConstant()){
            long val=node.getOffset();
            return Long.compareUnsigned(val,0x7fL)<=0?"SMALL_K:"+Long.toHexString(val):"CONST_OTHER";
        }
        if(node.isRegister())return "REGISTER:"+node.getSize();
        if(node.isAddress())return "MEMORY:"+node.getSize();
        if(node.isUnique())return "TEMP:"+node.getSize();
        return "OTHER:"+node.getSize();
    }
    String inspect(String rv,List<String> requested,DecompInterface dec) throws Exception {
        Function f=currentProgram.getFunctionManager().getFunctionAt(addr(rv));
        if(f==null||f.isExternal())return failure(rv,requested,"NO_FUNCTION_START","Function is unavailable");
        DecompileResults r=dec.decompileFunction(f,22,monitor);
        if(r==null||!r.decompileCompleted()||r.getHighFunction()==null)
            return failure(rv,requested,"DECOMPILATION_FAILED",r==null?"No results":r.getErrorMessage());
        HighFunction h=r.getHighFunction();
        TreeMap<String,Integer> opcodes=new TreeMap<>(),smallConstants=new TreeMap<>(),fieldOffsets=new TreeMap<>();
        TreeMap<String,Integer> outgoing=new TreeMap<>();
        Map<String,List<String>> siteOps=new HashMap<>();
        List<String> calls=new ArrayList<>();
        Set<String> requestedSet=new HashSet<>(requested);
        int ops=0,direct=0,indirect=0,stores=0,loads=0,branches=0,returns=0;
        boolean pcodeTruncated=false;
        Iterator<PcodeOpAST> it=h.getPcodeOps();
        while(it.hasNext()){
            if((ops & 255)==0)monitor.checkCancelled();
            PcodeOpAST op=it.next();ops++;
            if(ops>MAX_PCODE_OPS){pcodeTruncated=true;break;}
            int code=op.getOpcode();String mnemonic=PcodeOp.getMnemonic(code);
            inc(opcodes,mnemonic);
            String site=rva(op.getSeqnum().getTarget());
            if(site!=null&&requestedSet.contains(site)){
                List<String> local=siteOps.computeIfAbsent(site,k->new ArrayList<>());
                if(local.size()<80){
                    List<String> operands=new ArrayList<>();
                    for(int i=0;i<op.getNumInputs();i++)operands.add(varType(op.getInput(i)));
                    local.add(q(mnemonic+":"+String.join(",",operands)));
                }
            }
            if(code==PcodeOp.STORE)stores++;
            if(code==PcodeOp.LOAD)loads++;
            if(code==PcodeOp.CBRANCH||code==PcodeOp.BRANCH||code==PcodeOp.BRANCHIND)branches++;
            if(code==PcodeOp.RETURN)returns++;
            if(code==PcodeOp.CALLIND)indirect++;
            if(code==PcodeOp.CALL){
                direct++;
                String called=null;
                if(op.getNumInputs()>0){
                    Varnode dest=op.getInput(0);
                    if(dest!=null&&dest.isAddress())called=rva(dest.getAddress());
                }
                if(called!=null)inc(outgoing,called);
                if(calls.size()<MAX_CALL_SITES){
                    List<String> args=new ArrayList<>();
                    for(int i=1;i<op.getNumInputs() && i<=8;i++)args.add(q(varType(op.getInput(i))));
                    calls.add("{\"site_rva\":"+q(site)+",\"callee_rva\":"+q(called)+
                        ",\"argument_count\":"+Math.max(0,op.getNumInputs()-1)+
                        ",\"argument_forms\":"+arr(args)+"}");
                }
            }
            for(int i=0;i<op.getNumInputs();i++){
                Varnode v=op.getInput(i);
                if(v!=null&&v.isConstant()){
                    long n=v.getOffset();
                    if(Long.compareUnsigned(n,0x7f)<=0)inc(smallConstants,Long.toString(n));
                    if((code==PcodeOp.PTRADD||code==PcodeOp.PTRSUB||code==PcodeOp.INT_ADD)
                        && i>=1 && Long.compareUnsigned(n,8)>=0 && Long.compareUnsigned(n,65535)<=0)
                        inc(fieldOffsets,Long.toString(n));
                }
            }
        }
        Map<String,Integer> index=new HashMap<>();List<String> instructions=new ArrayList<>();
        Iterator<Instruction> inst=currentProgram.getListing().getInstructions(f.getBody(),true);
        int ins=0;
        while(inst.hasNext()){
            if((ins & 255)==0)monitor.checkCancelled();
            Instruction instruction=inst.next();ins++;
            if(ins>MAX_INSTRUCTIONS)break;
            String address=rva(instruction.getAddress());
            if(address!=null&&requestedSet.contains(address))index.put(address,instructions.size());
            instructions.add(instruction.getMnemonicString().toUpperCase(Locale.ROOT));
        }
        List<String> siteRecords=new ArrayList<>();
        for(String site:requested){
            Integer at=index.get(site);
            List<String> context=new ArrayList<>();
            if(at!=null){
                for(int i=Math.max(0,at-5);i<=Math.min(instructions.size()-1,at+5);i++)
                    context.add(q(instructions.get(i)));
            }
            siteRecords.add(siteEntry(site,at!=null,context,siteOps.getOrDefault(site,Collections.emptyList())));
        }
        String c=(r.getDecompiledFunction()==null?"":r.getDecompiledFunction().getC());
        if(c==null)c="";
        boolean cTruncated=c.length()>MAX_C_CHARS;
        if(cTruncated)c=c.substring(0,MAX_C_CHARS);
        return "{\"schema\":"+q(SCHEMA)+",\"rva\":"+q(rv)+
            ",\"requested_sites\":"+jsonSites(requested)+",\"status\":\"OK\""+
            ",\"instruction_count\":"+ins+",\"pcode_ops\":"+ops+
            ",\"pcode_truncated\":"+pcodeTruncated+",\"instruction_truncated\":"+(ins>MAX_INSTRUCTIONS)+
            ",\"c_truncated\":"+cTruncated+",\"c_code\":"+q(c)+
            ",\"opcodes\":"+counts(opcodes)+",\"small_constants\":"+counts(smallConstants)+
            ",\"field_offsets\":"+counts(fieldOffsets)+",\"direct_calls\":"+direct+
            ",\"indirect_calls\":"+indirect+",\"loads\":"+loads+",\"stores\":"+stores+
            ",\"branches\":"+branches+",\"returns\":"+returns+
            ",\"outgoing_calls\":"+counts(outgoing)+",\"call_sites\":"+arr(calls)+
            ",\"sites\":"+arr(siteRecords)+"}";
    }
    @Override protected void run() throws Exception {
        String[] args=getScriptArgs();
        if(args.length!=2||currentProgram==null)throw new IllegalArgumentException("Need outfile.jsonl and requests.txt");
        TreeMap<Long,List<String>> requests=new TreeMap<>();
        for(String line:Files.readAllLines(Paths.get(args[1]),StandardCharsets.UTF_8)){
            monitor.checkCancelled();line=line.trim();if(line.isEmpty()||line.startsWith("#"))continue;
            String[] parts=line.split("\\|",-1);
            if(parts.length!=2||!parts[0].matches("(?i)0x[0-9a-f]{1,8}"))throw new IllegalArgumentException("Invalid request: "+line);
            long rv=Long.parseUnsignedLong(parts[0].substring(2),16);
            if(Long.compareUnsigned(rv,0x10000000L)>0)throw new IllegalArgumentException("RVA out of range");
            LinkedHashSet<String> sites=new LinkedHashSet<>();
            if(!parts[1].isEmpty())for(String name:parts[1].split(",")){
                if(!name.matches("(?i)0x[0-9a-f]{1,8}"))throw new IllegalArgumentException("Bad site: "+name);
                long n=Long.parseUnsignedLong(name.substring(2),16);
                if(Long.compareUnsigned(n,0x10000000L)>0)throw new IllegalArgumentException("Site RVA out of range");
                sites.add("0x"+Long.toHexString(n).toUpperCase(Locale.ROOT));
            }
            if(sites.size()>MAX_SITES||requests.put(rv,new ArrayList<>(sites))!=null||requests.size()>MAX_FUNCTIONS)
                throw new IllegalArgumentException("Duplicate or oversized v156 request");
        }
        if(requests.isEmpty())throw new IllegalArgumentException("No functions requested");
        int saved=0;
        DecompInterface dec=new DecompInterface();
        try{
            dec.toggleCCode(true);dec.toggleSyntaxTree(true);
            if(!dec.openProgram(currentProgram))throw new IllegalStateException("Ghidra decompiler failed to open program");
            try(BufferedWriter w=Files.newBufferedWriter(Paths.get(args[0]),StandardCharsets.UTF_8)){
                for(Map.Entry<Long,List<String>> entry:requests.entrySet()){
                    monitor.checkCancelled();
                    String rv="0x"+Long.toHexString(entry.getKey()).toUpperCase(Locale.ROOT);
                    String json;
                    try{json=inspect(rv,entry.getValue(),dec);}
                    catch(ghidra.util.exception.CancelledException e){throw e;}
                    catch(Exception e){json=failure(rv,entry.getValue(),"ERROR",e.getClass().getSimpleName()+": "+e.getMessage());}
                    w.write(json);w.newLine();w.flush();saved++;
                }
            }
        }finally{dec.dispose();}
        println("TARGETED_DECOMP_V156_OK:"+saved);
    }
}
