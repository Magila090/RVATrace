// DLL Analyzer v0.10.12: targeted read-only decompiler and table-use evidence.
// Usage: -postScript ExportPcodeContext.java <output.jsonl> <requests.txt>
// Input line: 0xFUNCTION_RVA|0xTABLE_START,0xSECOND_TABLE_START
// @category DLLAnalyzer
import ghidra.app.script.GhidraScript;
import ghidra.app.decompiler.DecompInterface;
import ghidra.app.decompiler.DecompileResults;
import ghidra.program.model.address.Address;
import ghidra.program.model.listing.Function;
import ghidra.program.model.pcode.HighFunction;
import ghidra.program.model.pcode.PcodeOp;
import ghidra.program.model.pcode.PcodeOpAST;
import ghidra.program.model.pcode.Varnode;
import ghidra.program.model.symbol.Reference;
import ghidra.program.model.symbol.ReferenceIterator;
import java.io.BufferedWriter;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Paths;
import java.util.ArrayList;
import java.util.Collections;
import java.util.HashSet;
import java.util.Iterator;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.TreeMap;

public class ExportPcodeContext extends GhidraScript {
    private static final int MAX_RVAS=96;
    private static final int MAX_TABLES=12;
    private static final int MAX_PCODE_OPS=35000;
    private static final int MAX_TABLE_REFS=256;
    private static String q(String s) {
        if (s==null) return "null";
        StringBuilder b=new StringBuilder("\"");
        for (char c:s.toCharArray()) {
            if(c=='\\') b.append("\\\\"); else if(c=='\"') b.append("\\\"");
            else if(c=='\n')b.append("\\n");else if(c=='\r')b.append("\\r");
            else if(c=='\t')b.append("\\t");else if(c<32)b.append(String.format(Locale.ROOT,"\\u%04x",(int)c));
            else b.append(c);
        }
        return b.append('"').toString();
    }
    private static String arr(List<String> items) {return "["+String.join(",",items)+"]";}
    private static void inc(Map<String,Integer> count,String name){count.put(name,count.getOrDefault(name,0)+1);}
    private static String obj(Map<String,Integer> counts){
        List<String> out=new ArrayList<>();
        for(Map.Entry<String,Integer> e:counts.entrySet())out.add(q(e.getKey())+":"+e.getValue());
        return "{"+String.join(",",out)+"}";
    }
    private Address address(String value) throws Exception {
        if(!value.matches("0x[0-9A-F]{1,8}"))throw new IllegalArgumentException("Invalid RVA "+value);
        return currentProgram.getImageBase().addNoWrap(Long.parseUnsignedLong(value.substring(2),16));
    }
    private String rva(Address addr){
        if(addr==null || !currentProgram.getMemory().contains(addr))return null;
        long n=addr.subtract(currentProgram.getImageBase());
        return n>=0 && n<=0xffffffffL ? "0x"+Long.toHexString(n).toUpperCase(Locale.ROOT):null;
    }
    private Function owner(Address addr){return currentProgram.getFunctionManager().getFunctionContaining(addr);}
    private String importedCall(Varnode varnode) {
        if(varnode==null || !varnode.isAddress())return null;
        Function f=currentProgram.getFunctionManager().getFunctionAt(varnode.getAddress());
        if(f==null)return null;
        if(f.isThunk()) {
            Function dest=f.getThunkedFunction(true);
            if(dest!=null) f=dest;
        }
        if(!f.isExternal())return null;
        String name=f.getName();
        // Do not include auto-generated ordinal placeholders as real API identity.
        if(name==null || name.length()>180 || name.startsWith("FUN_") || name.startsWith("ORDINAL_"))return null;
        return name;
    }
    private String inspect(String req,List<String> tables,DecompInterface dec) throws Exception {
        Address addr=address(req);
        Function f=currentProgram.getFunctionManager().getFunctionAt(addr);
        if(f==null) {
            Function inside=owner(addr);
            return "{\"schema\":1,\"rva\":"+q(req)+",\"status\":"+q(inside==null?"NO_FUNCTION_START":"INTERIOR_FUNCTION")+"}";
        }
        DecompileResults r=dec.decompileFunction(f,35,monitor);
        if(r==null || !r.decompileCompleted() || r.getHighFunction()==null)
            return "{\"schema\":1,\"rva\":"+q(req)+",\"status\":\"DECOMPILATION_FAILED\",\"message\":"+q(r==null?"null results":r.getErrorMessage())+"}";
        HighFunction h=r.getHighFunction();
        TreeMap<String,Integer> ops=new TreeMap<>();
        TreeMap<String,Integer> smallConstants=new TreeMap<>();
        TreeMap<String,Integer> fieldOffsets=new TreeMap<>();
        TreeMap<String,Integer> externalCalls=new TreeMap<>();
        int opsCount=0, indirectCalls=0, directCalls=0;
        Iterator<PcodeOpAST> it=h.getPcodeOps();
        while(it.hasNext()) {
            monitor.checkCancelled();
            PcodeOpAST op=it.next();
            opsCount++;
            if(opsCount>MAX_PCODE_OPS)
                return "{\"schema\":1,\"rva\":"+q(req)+",\"status\":\"PCODE_TOO_LARGE\"}";
            int code=op.getOpcode();
            inc(ops,PcodeOp.getMnemonic(code));
            if(code==PcodeOp.CALLIND)indirectCalls++;
            if(code==PcodeOp.CALL) {
                directCalls++;
                String api=importedCall(op.getNumInputs()>0?op.getInput(0):null);
                if(api!=null)inc(externalCalls,api);
            }
            for(int i=0;i<op.getNumInputs();i++) {
                Varnode in=op.getInput(i);
                if(in==null || !in.isConstant())continue;
                long n=in.getOffset();
                // Small literals are weak context, NOT a proof of equivalence.
                if(n>=16 && n<=65535) inc(smallConstants,Long.toUnsignedString(n));
                if((code==PcodeOp.PTRSUB || code==PcodeOp.PTRADD || code==PcodeOp.INT_ADD) &&
                      i>=1 && n>=8 && n<=65535) inc(fieldOffsets,Long.toUnsignedString(n));
            }
        }
        List<String> tableRefs=new ArrayList<>();
        int observedRefs=0;
        for(String table:tables) {
            Address base=address(table);
            ReferenceIterator refs=currentProgram.getReferenceManager().getReferencesTo(base);
            while(refs.hasNext()) {
                monitor.checkCancelled();
                Reference ref=refs.next();
                if(!ref.isMemoryReference())continue;
                Function caller=owner(ref.getFromAddress());
                if(caller==null || caller.isExternal())continue;
                String site=rva(ref.getFromAddress());
                String ownerRva=rva(caller.getEntryPoint());
                if(site==null || ownerRva==null)continue;
                observedRefs++;
                if(observedRefs<=MAX_TABLE_REFS)
                    tableRefs.add("{\"table_rva\":"+q(table)+",\"owner_rva\":"+q(ownerRva)+
                            ",\"site_rva\":"+q(site)+",\"owner_offset\":"+
                            ref.getFromAddress().subtract(caller.getEntryPoint())+"}");
            }
        }
        if(observedRefs>MAX_TABLE_REFS)
            return "{\"schema\":1,\"rva\":"+q(req)+",\"status\":\"TABLE_REFS_TRUNCATED\"}";
        return "{\"schema\":1,\"rva\":"+q(req)+",\"status\":\"OK\",\"pcode_ops\":"+opsCount+
                ",\"direct_calls\":"+directCalls+",\"indirect_calls\":"+indirectCalls+
                ",\"opcodes\":"+obj(ops)+",\"small_constants\":"+obj(smallConstants)+
                ",\"field_offsets\":"+obj(fieldOffsets)+",\"external_apis\":"+obj(externalCalls)+
                ",\"table_code_references\":"+arr(tableRefs)+",\"table_code_references_total\":"+observedRefs+"}";
    }
    @Override protected void run() throws Exception {
        String[] args=getScriptArgs();
        if(args.length!=2 || currentProgram==null)
            throw new IllegalArgumentException("Expected <output.jsonl> <requests.txt>");
        TreeMap<String,List<String>> requests=new TreeMap<>((a,b)->Long.compareUnsigned(
            Long.parseUnsignedLong(a.substring(2),16),Long.parseUnsignedLong(b.substring(2),16)));
        for(String line:Files.readAllLines(Paths.get(args[1]),StandardCharsets.UTF_8)) {
            String value=line.trim().toUpperCase(Locale.ROOT);
            if(value.isEmpty() || value.startsWith("#"))continue;
            String[] parts=value.split("\\|",-1);
            if(parts.length!=2 || !parts[0].matches("0X[0-9A-F]{1,8}"))throw new IllegalArgumentException("Bad request: "+line);
            String id="0x"+Long.toHexString(Long.parseUnsignedLong(parts[0].substring(2),16)).toUpperCase(Locale.ROOT);
            if(requests.containsKey(id))throw new IllegalArgumentException("Duplicate function RVA "+id);
            List<String> tableNames=new ArrayList<>();Set<String> seen=new HashSet<>();
            if(!parts[1].isEmpty())for(String part:parts[1].split(",")) {
                if(!part.matches("0X[0-9A-F]{1,8}"))throw new IllegalArgumentException("Bad table address "+part);
                String tbl="0x"+Long.toHexString(Long.parseUnsignedLong(part.substring(2),16)).toUpperCase(Locale.ROOT);
                if(seen.add(tbl))tableNames.add(tbl);
            }
            if(tableNames.size()>MAX_TABLES)throw new IllegalArgumentException("Too many tables for one function");
            requests.put(id,tableNames);
            if(requests.size()>MAX_RVAS)throw new IllegalArgumentException("Too many functions in a single export");
        }
        int completed=0;
        DecompInterface dec=new DecompInterface();
        try {
            dec.toggleCCode(false);
            dec.toggleSyntaxTree(true);
            if(!dec.openProgram(currentProgram))throw new IllegalStateException("Decompiler could not open program");
            try(BufferedWriter writer=Files.newBufferedWriter(Paths.get(args[0]),StandardCharsets.UTF_8)) {
                for(Map.Entry<String,List<String>> req:requests.entrySet()) {
                    monitor.checkCancelled();
                    String result;
                    try {result=inspect(req.getKey(),req.getValue(),dec);}
                    catch(ghidra.util.exception.CancelledException e){throw e;}
                    catch(Exception e){result="{\"schema\":1,\"rva\":"+q(req.getKey())+
                                    ",\"status\":\"ERROR\",\"message\":"+q(e.toString())+"}";}
                    if(result.contains("\"status\":\"OK\""))completed++;
                    writer.write(result);writer.newLine();
                }
            }
        } finally { dec.dispose(); }
        println("PCODE_CONTEXT_EXPORT_OK: requested="+requests.size()+" complete="+completed);
    }
}
