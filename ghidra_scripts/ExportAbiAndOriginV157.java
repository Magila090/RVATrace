// DLL Analyzer v0.15.7: read-only source-role/ABI/caller witnesses.
// Request: one hexadecimal FUNCTION RVA per line. @category DLLAnalyzer
import ghidra.app.script.GhidraScript;
import ghidra.app.decompiler.DecompInterface;
import ghidra.app.decompiler.DecompileResults;
import ghidra.program.model.address.Address;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.Parameter;
import ghidra.program.model.listing.Instruction;
import ghidra.program.model.symbol.Reference;
import ghidra.program.model.symbol.ReferenceIterator;
import ghidra.program.model.pcode.PcodeOp;
import ghidra.program.model.pcode.PcodeOpAST;
import ghidra.program.model.pcode.HighFunction;
import ghidra.program.model.pcode.Varnode;
import java.nio.charset.StandardCharsets;
import java.nio.file.*;
import java.io.BufferedWriter;
import java.util.*;

public class ExportAbiAndOriginV157 extends GhidraScript {
    static final String SCHEMA="dll_analyzer_abi_origin_v157_v1";
    static final int MAX_FUNCTIONS=30, MAX_INPUT_REFS=5000, MAX_SAVED_REFS=192,
                     MAX_CALLER_FUNCS=6, MAX_ENTRY_INS=32, MAX_CALLER_PCODE=100000;
    static String q(String text) {
        if(text==null)return "null";
        StringBuilder b=new StringBuilder("\"");
        for(char c:text.toCharArray()) {
            if(c=='\\')b.append("\\\\");
            else if(c=='\"')b.append("\\\"");
            else if(c=='\n')b.append("\\n");
            else if(c=='\r')b.append("\\r");
            else if(c=='\t')b.append("\\t");
            else if(c<32)b.append(String.format(Locale.ROOT,"\\u%04x",(int)c));
            else b.append(c);
        }
        return b.append('"').toString();
    }
    static String arr(List<String> v){return "["+String.join(",",v)+"]";}
    String hx(Address a){
        if(a==null||!a.isMemoryAddress())return null;
        long base=currentProgram.getImageBase().getOffset();
        if(Long.compareUnsigned(a.getOffset(),base)<0)return null;
        long n=a.getOffset()-base;
        if(Long.compareUnsigned(n,0x10000000L)>0)return null;
        return "0x"+Long.toHexString(n).toUpperCase(Locale.ROOT);
    }
    Address addr(long n){return currentProgram.getImageBase().add(n);}
    String failure(String rv,String status,String msg){
        return "{\"schema\":"+q(SCHEMA)+",\"rva\":"+q(rv)+",\"status\":"+q(status)+",\"message\":"+q(msg)+"}";
    }
    String varForm(Varnode v){
        if(v==null)return "UNKNOWN";
        if(v.isConstant())return Long.compareUnsigned(v.getOffset(),0x7fL)<=0?"IMM:"+v.getOffset():"IMM_OTHER";
        if(v.isRegister())return "REGISTER:"+v.getSize();
        if(v.isAddress())return "ADDRESS:"+v.getSize();
        if(v.isUnique())return "TEMP:"+v.getSize();
        return "OTHER:"+v.getSize();
    }
    String inspectCall(Function caller, String referenceSite, String callee, DecompInterface dec) throws ghidra.util.exception.CancelledException {
        // Always preserve negative results: missing call P-code is not evidence of no call.
        String status="NO_PCODE_CALL_AT_REFERENCE", forms="[]";int argc=-1;boolean complete=false;
        try{
            DecompileResults d=dec.decompileFunction(caller,14,monitor);
            if(d==null||!d.decompileCompleted()||d.getHighFunction()==null)
                status="CALLER_DECOMPILATION_FAILED";
            else {
                HighFunction h=d.getHighFunction();Iterator<PcodeOpAST> it=h.getPcodeOps();int scanned=0;
                while(it.hasNext()) {
                    if((scanned++ & 511)==0)monitor.checkCancelled();
                    if(scanned>MAX_CALLER_PCODE){status="CALLER_PCODE_LIMIT";break;}
                    PcodeOpAST op=it.next();
                    if(op.getOpcode()!=PcodeOp.CALL)continue;
                    if(!referenceSite.equals(hx(op.getSeqnum().getTarget())))continue;
                    String actual=null;
                    if(op.getNumInputs()>0 && op.getInput(0)!=null && op.getInput(0).isAddress())
                        actual=hx(op.getInput(0).getAddress());
                    if(actual!=null&&!actual.equals(callee))continue;
                    argc=Math.max(0,op.getNumInputs()-1);
                    List<String> fs=new ArrayList<>();
                    for(int i=1;i<op.getNumInputs()&&i<=8;i++)fs.add(q(varForm(op.getInput(i))));
                    forms=arr(fs);status="CALL_PCODE_FOUND";complete=true;break;
                }
            }
        }catch(ghidra.util.exception.CancelledException e){throw e;}
        catch(Exception e){status="CALLER_EXCEPTION:"+e.getClass().getSimpleName();}
        return "{\"caller_rva\":"+q(hx(caller.getEntryPoint()))+",\"site_rva\":"+q(referenceSite)+
          ",\"callee_rva\":"+q(callee)+",\"status\":"+q(status)+",\"argument_count\":"+argc+
          ",\"argument_forms\":"+forms+",\"pcode_call_found\":"+complete+"}";
    }
    String inspect(String rv,DecompInterface dec) throws Exception {
        Address location=addr(Long.parseUnsignedLong(rv.substring(2),16));
        Function f=currentProgram.getFunctionManager().getFunctionAt(location);
        if(f==null||f.isExternal())return failure(rv,"NO_FUNCTION_START","Missing function at requested RVA");
        List<String> params=new ArrayList<>();
        for(Parameter p:f.getParameters()){
            String typ=p.getDataType()==null?null:p.getDataType().getDisplayName();
            String storage=p.getVariableStorage()==null?null:p.getVariableStorage().toString();
            params.add("{\"name\":"+q(p.getName())+",\"type\":"+q(typ)+
                ",\"storage\":"+q(storage)+",\"length\":"+p.getLength()+"}");
        }
        List<String> instructions=new ArrayList<>();
        Iterator<Instruction> ins=currentProgram.getListing().getInstructions(f.getBody(),true);
        while(ins.hasNext()&&instructions.size()<MAX_ENTRY_INS){
            monitor.checkCancelled();Instruction row=ins.next();
            instructions.add("{\"rva\":"+q(hx(row.getAddress()))+
                ",\"mnemonic\":"+q(row.getMnemonicString())+
                ",\"assembly\":"+q(row.toString())+"}");
        }
        int total=0,callCount=0,noncallCount=0;boolean refsTruncated=false;
        List<String> refRecords=new ArrayList<>(),witnesses=new ArrayList<>();
        LinkedHashMap<String,String> callers=new LinkedHashMap<>();
        ReferenceIterator it=currentProgram.getReferenceManager().getReferencesTo(f.getEntryPoint());
        while(it.hasNext()){
            if((total & 127)==0)monitor.checkCancelled();
            Reference ref=it.next();total++;
            if(total>MAX_INPUT_REFS){refsTruncated=true;break;}
            String from=hx(ref.getFromAddress());
            Function caller=currentProgram.getFunctionManager().getFunctionContaining(ref.getFromAddress());
            String callerRv=caller==null?null:hx(caller.getEntryPoint());
            boolean isCall=ref.getReferenceType().isCall();
            if(isCall){callCount++;if(caller!=null&&from!=null&&callerRv!=null&&!callers.containsKey(from)&&callers.size()<MAX_CALLER_FUNCS)
                callers.put(from,callerRv);}
            else noncallCount++;
            if(refRecords.size()<MAX_SAVED_REFS)refRecords.add("{\"site_rva\":"+q(from)+
                ",\"owner_rva\":"+q(callerRv)+",\"call\":"+isCall+
                ",\"reference_type\":"+q(ref.getReferenceType().getName())+"}");
        }
        for(Map.Entry<String,String> item:callers.entrySet()){
            Function caller=currentProgram.getFunctionManager().getFunctionAt(addr(Long.parseUnsignedLong(item.getValue().substring(2),16)));
            if(caller!=null)witnesses.add(inspectCall(caller,item.getKey(),rv,dec));
        }
        String thunk=null;
        if(f.isThunk()){
            Function target=f.getThunkedFunction(false);
            if(target!=null)thunk=hx(target.getEntryPoint());
        }
        String rt=f.getReturnType()==null?null:f.getReturnType().getDisplayName();
        return "{\"schema\":"+q(SCHEMA)+",\"rva\":"+q(rv)+",\"status\":\"OK\""+
            ",\"function_name\":"+q(f.getName())+
            ",\"calling_convention\":"+q(f.getCallingConventionName())+
            ",\"signature_source\":"+q(String.valueOf(f.getSignatureSource()))+
            ",\"prototype\":"+q(f.getPrototypeString(false,false))+
            ",\"return_type\":"+q(rt)+",\"parameter_count\":"+f.getParameterCount()+
            ",\"parameters\":"+arr(params)+",\"is_thunk\":"+f.isThunk()+
            ",\"thunk_target_rva\":"+q(thunk)+",\"entry_instructions\":"+arr(instructions)+
            ",\"incoming_refs_scanned\":"+total+",\"incoming_calls\":"+callCount+
            ",\"incoming_noncall_refs\":"+noncallCount+
            ",\"references_truncated\":"+refsTruncated+
            ",\"incoming_references\":"+arr(refRecords)+
            ",\"caller_witnesses\":"+arr(witnesses)+"}";
    }
    @Override protected void run() throws Exception{
        String[] args=getScriptArgs();
        if(args.length!=2||currentProgram==null)throw new IllegalArgumentException("Need outfile.jsonl and rvas.txt");
        TreeSet<Long> requested=new TreeSet<>();
        for(String line:Files.readAllLines(Paths.get(args[1]),StandardCharsets.UTF_8)){
            monitor.checkCancelled();String v=line.trim();if(v.isEmpty()||v.startsWith("#"))continue;
            if(!v.matches("(?i)0x[0-9a-f]{1,8}"))throw new IllegalArgumentException("Invalid RVA: "+v);
            long n=Long.parseUnsignedLong(v.substring(2),16);
            if(Long.compareUnsigned(n,0x10000000L)>0||!requested.add(n)||requested.size()>MAX_FUNCTIONS)
                throw new IllegalArgumentException("Duplicate/oversized RVA list");
        }
        if(requested.isEmpty())throw new IllegalArgumentException("No RVA requested");
        DecompInterface dec=new DecompInterface();int processed=0;
        try{
            dec.toggleCCode(false);dec.toggleSyntaxTree(true);
            if(!dec.openProgram(currentProgram))throw new IllegalStateException("Cannot open decompiler");
            try(BufferedWriter writer=Files.newBufferedWriter(Paths.get(args[0]),StandardCharsets.UTF_8)){
                for(Long n:requested){
                    monitor.checkCancelled();String rv="0x"+Long.toHexString(n).toUpperCase(Locale.ROOT);
                    String value;
                    try{value=inspect(rv,dec);}
                    catch(ghidra.util.exception.CancelledException e){throw e;}
                    catch(Exception e){value=failure(rv,"ERROR",e.getClass().getSimpleName()+": "+e.getMessage());}
                    writer.write(value);writer.newLine();writer.flush();processed++;
                }
            }
        } finally{dec.dispose();}
        println("ABI_ORIGIN_V157_OK:"+processed);
    }
}
