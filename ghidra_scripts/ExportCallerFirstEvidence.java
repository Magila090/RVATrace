// DLL Analyzer v0.13.0: SHA-bound, read-only caller/callsite extraction.
// @category DLLAnalyzer
import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.Address;
import ghidra.program.model.listing.*;
import ghidra.program.model.symbol.*;
import java.util.*;
import java.nio.file.*;
import java.nio.charset.StandardCharsets;

public class ExportCallerFirstEvidence extends GhidraScript {
    static final String SCHEMA = "dll_analyzer_caller_first_v130_v1";
    static final int MAX_SITES = 4096;
    static final int MAX_INSTRUCTIONS = 100000;
    String q(String s) {
        if (s == null) return "null";
        StringBuilder b = new StringBuilder("\"");
        for(char c:s.toCharArray()) {
            if(c=='\\'||c=='\"')b.append('\\').append(c);
            else if(c=='\n')b.append("\\n");
            else if(c=='\r')b.append("\\r");
            else if(c=='\t')b.append("\\t");
            else if(c<32)b.append(' ');else b.append(c);
        }
        return b.append('"').toString();
    }
    String hx(Address a) {
        if(a==null || !a.isMemoryAddress())return null;
        long v=a.subtract(currentProgram.getImageBase());
        return v<0?null:"0x"+Long.toHexString(v).toUpperCase(Locale.ROOT);
    }
    long parseRva(String s){
        String n=s.trim();return Long.parseUnsignedLong(n.replaceFirst("^(?i:0x)",""),16);
    }
    String incoming(Function f) throws ghidra.util.exception.CancelledException {
        ReferenceIterator refs=currentProgram.getReferenceManager().getReferencesTo(f.getEntryPoint());
        List<String> rows=new ArrayList<>();Set<String> seen=new HashSet<>();int total=0;
        while(refs.hasNext()) {
            monitor.checkCancelled();Reference ref=refs.next();
            if(!ref.getReferenceType().isCall())continue;
            Address site=ref.getFromAddress();
            Instruction ins=currentProgram.getListing().getInstructionAt(site);
            if(ins==null || !ins.getMnemonicString().toUpperCase(Locale.ROOT).startsWith("CALL"))continue;
            Function caller=currentProgram.getFunctionManager().getFunctionContaining(site);
            if(caller==null || !seen.add(site.toString()))continue;
            long offset=site.subtract(caller.getEntryPoint());if(offset<0)continue;
            total++;
            if(rows.size()<MAX_SITES)rows.add("{\"site_rva\":"+q(hx(site))+",\"caller_rva\":"+
                q(hx(caller.getEntryPoint()))+",\"offset\":"+offset+"}");
        }
        return "{\"direct_calls_total\":"+total+",\"truncated\":"+(total>MAX_SITES)+
          ",\"calls\":["+String.join(",",rows)+"]}";
    }
    String outgoing(Function f) throws ghidra.util.exception.CancelledException {
        InstructionIterator it=currentProgram.getListing().getInstructions(f.getBody(),true);
        List<String> rows=new ArrayList<>();int count=0,total=0;
        while(it.hasNext()) {
            monitor.checkCancelled();Instruction ins=it.next();count++;
            if(count>MAX_INSTRUCTIONS)throw new IllegalArgumentException("Function too large to scan");
            String mn=ins.getMnemonicString().toUpperCase(Locale.ROOT);
            if(!mn.startsWith("CALL"))continue;
            long offset=ins.getAddress().subtract(f.getEntryPoint());
            if(offset<0)continue;
            total++;
            if(rows.size()>=MAX_SITES)continue;
            String callee=null;
            Address[] flows=ins.getFlows();
            if(flows!=null && flows.length==1){
                Function dest=currentProgram.getFunctionManager().getFunctionAt(flows[0]);
                if(dest!=null) callee=hx(dest.getEntryPoint());
            }
            rows.add("{\"site_rva\":"+q(hx(ins.getAddress()))+
                ",\"offset\":"+offset+",\"callee_rva\":"+q(callee)+"}");
        }
        return "{\"direct_calls_total\":"+total+",\"truncated\":"+(total>MAX_SITES)+
            ",\"calls\":["+String.join(",",rows)+"]}";
    }
    @Override protected void run() throws Exception {
        String[] args=getScriptArgs();
        if(args.length!=3)throw new IllegalArgumentException("Expected OUTFILE, REQUESTS, source|target");
        if(!args[2].equals("source")&&!args[2].equals("target"))throw new IllegalArgumentException("Invalid mode");
        Path output=Paths.get(args[0]),requests=Paths.get(args[1]);
        List<String> addresses=Files.readAllLines(requests,StandardCharsets.UTF_8);
        List<String> lines=new ArrayList<>();Set<Long> used=new HashSet<>();
        for(String raw:addresses){
            monitor.checkCancelled();
            if(raw.trim().isEmpty())continue;
            long value=parseRva(raw);if(!used.add(value))throw new IllegalArgumentException("Duplicate requested RVA");
            Address addr=currentProgram.getImageBase().add(value);
            Function f=currentProgram.getFunctionManager().getFunctionAt(addr);
            if(f==null)throw new IllegalArgumentException("Expected exact function entry at "+raw);
            String payload=args[2].equals("source")?incoming(f):outgoing(f);
            lines.add("{\"schema\":"+q(SCHEMA)+",\"mode\":"+q(args[2])+
                ",\"rva\":"+q(hx(addr)) + ",\"complete\":true,\"observations\":"+payload+"}");
        }
        Files.write(output,lines,StandardCharsets.UTF_8);
        println("CALLER_FIRST_OK:"+lines.size());
    }
}
