// DLL Analyzer v0.10.15: targeted table-owner code/P-code context.
// Usage: -postScript ExportOwnerFlow.java <output.jsonl> <requests.txt>
// Request line: 0xOWNER_RVA|0xSITE_RVA,0xSITE_RVA
// No table identity is supplied to the exporter; no TOML or binary modification.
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
import java.io.BufferedWriter;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Paths;
import java.util.ArrayList;
import java.util.Collections;
import java.util.HashMap;
import java.util.HashSet;
import java.util.Iterator;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.TreeMap;

public class ExportOwnerFlow extends GhidraScript {
    private static final int SCHEMA=1, MAX_OWNERS=128, MAX_SITES=128;
    private static final int MAX_INS=4096, MAX_OPS=20000, MAX_SLICE=128, DEPTH=4;
    private static String q(String s) {
        if(s==null)return "null";
        StringBuilder b=new StringBuilder("\"");
        for(char c:s.toCharArray()) {
            if(c=='\\')b.append("\\\\");else if(c=='\"')b.append("\\\"");
            else if(c=='\n')b.append("\\n");else if(c=='\r')b.append("\\r");
            else if(c=='\t')b.append("\\t");else if(c<32)b.append(String.format(Locale.ROOT,"\\u%04x",(int)c));
            else b.append(c);
        }
        return b.append('"').toString();
    }
    private static String array(List<String> xs) {return "["+String.join(",",xs)+"]";}
    private static String canon(String s) {
        s=s.trim().toUpperCase(Locale.ROOT);
        if(!s.matches("0X[0-9A-F]{1,8}"))throw new IllegalArgumentException("Bad RVA: "+s);
        return "0x"+Long.toHexString(Long.parseUnsignedLong(s.substring(2),16)).toUpperCase(Locale.ROOT);
    }
    private Address addr(String rva) throws Exception {
        return currentProgram.getImageBase().addNoWrap(Long.parseUnsignedLong(rva.substring(2),16));
    }
    private String rva(Address a) {
        if(a==null)return null;
        long n=a.subtract(currentProgram.getImageBase());
        return n>=0&&n<=0xffffffffL?"0x"+Long.toHexString(n).toUpperCase(Locale.ROOT):null;
    }
    private static String node(Varnode v) {
        if(v==null)return "NULL";
        if(v.isConstant()) {
            long x=v.getOffset();
            if(x<=32L||x==64L||x==128L||x==256L)return "K"+x;
            return "CONST"; // Exclude binary addresses and large constants
        }
        if(v.isRegister())return "REG";
        if(v.isUnique())return "TMP";
        if(v.isAddress())return "ADDR";
        return "OTHER";
    }
    private static String opToken(PcodeOp op) {
        StringBuilder b=new StringBuilder(op.getMnemonic());
        b.append(':').append(op.getNumInputs());
        for(int i=0;i<op.getNumInputs();i++)b.append(':').append(node(op.getInput(i)));
        Varnode o=op.getOutput();
        b.append(":OUT").append(o==null?0:o.getSize());
        return b.toString();
    }
    private static void trace(Varnode v,int depth,Set<PcodeOp> seen,List<String> output) {
        if(v==null||depth>DEPTH||output.size()>=MAX_SLICE)return;
        PcodeOp op=v.getDef();
        if(op==null||!seen.add(op))return;
        output.add(opToken(op));
        for(int i=0;i<op.getNumInputs()&&output.size()<MAX_SLICE;i++)
            trace(op.getInput(i),depth+1,seen,output);
    }
    private static String status(String owner,String state) {
        return "{\"schema\":1,\"owner_rva\":"+q(owner)+",\"status\":"+q(state)+"}";
    }
    private String inspect(String owner,List<String> sites,DecompInterface dec) throws Exception {
        Function function=currentProgram.getFunctionManager().getFunctionAt(addr(owner));
        if(function==null||function.isExternal())return status(owner,"NO_FUNCTION_START");
        HashSet<String> wanted=new HashSet<>(sites);
        Map<String,Integer> siteIndex=new HashMap<>();
        List<String> positions=new ArrayList<>(), insTokens=new ArrayList<>(), ops=new ArrayList<>();
        Iterator<Instruction> ins=currentProgram.getListing().getInstructions(function.getBody(),true);
        boolean trunc=false;
        while(ins.hasNext()) {
            monitor.checkCancelled();
            Instruction instruction=ins.next();
            if(insTokens.size()>=MAX_INS){trunc=true;break;}
            String address=rva(instruction.getAddress());
            if(address==null)continue;
            positions.add(address);
            // The instruction that refers to the candidate table is deliberately
            // EXCLUDED from the table-independent matching features.
            insTokens.add(wanted.contains(address)?"TABLE_SITE_MASKED":instruction.getMnemonicString().toUpperCase(Locale.ROOT));
            if(wanted.contains(address))siteIndex.put(address,insTokens.size()-1);
        }
        DecompileResults result=dec.decompileFunction(function,45,monitor);
        boolean decompiled=result!=null&&result.decompileCompleted()&&result.getHighFunction()!=null;
        Map<String,List<PcodeOpAST>> sitePcode=new HashMap<>();
        if(decompiled) {
            HighFunction hf=result.getHighFunction();
            Iterator<PcodeOpAST> iterator=hf.getPcodeOps();
            while(iterator.hasNext()) {
                monitor.checkCancelled();
                PcodeOpAST op=iterator.next();
                String site=rva(op.getSeqnum().getTarget());
                if(wanted.contains(site)){
                    sitePcode.computeIfAbsent(site,k->new ArrayList<>()).add(op);
                    continue; // no table-site operation in global features
                }
                if(ops.size()>=MAX_OPS){trunc=true;break;}
                ops.add(opToken(op));
            }
        }
        List<String> jsonIns=new ArrayList<>(),jsonOps=new ArrayList<>(),jsonSites=new ArrayList<>();
        for(String x:insTokens)jsonIns.add(q(x));
        for(String x:ops)jsonOps.add(q(x));
        for(String site:sites) {
            Integer at=siteIndex.get(site);
            List<String> left=new ArrayList<>(),right=new ArrayList<>(),slice=new ArrayList<>();
            if(at!=null) {
                for(int i=Math.max(0,at-12);i<at;i++)left.add(q(insTokens.get(i)));
                for(int i=at+1;i<=Math.min(insTokens.size()-1,at+12);i++)right.add(q(insTokens.get(i)));
                HashSet<PcodeOp> seen=new HashSet<>();
                for(PcodeOpAST op:sitePcode.getOrDefault(site,Collections.emptyList())) {
                    if(slice.size()>=MAX_SLICE)break;
                    slice.add(opToken(op));
                    for(int j=0;j<op.getNumInputs()&&slice.size()<MAX_SLICE;j++)
                        trace(op.getInput(j),1,seen,slice);
                }
            }
            List<String> sj=new ArrayList<>();for(String x:slice)sj.add(q(x));
            jsonSites.add("{\"site_rva\":"+q(site)+",\"found\":"+(at!=null)+
                ",\"instruction_index\":"+(at==null?"null":at)+
                ",\"before\":"+array(left)+",\"after\":"+array(right)+
                ",\"pcode_slice\":"+array(sj)+"}");
        }
        String state=trunc?"TRUNCATED":!decompiled?"DECOMPILATION_FAILED":"OK";
        return "{\"schema\":1,\"owner_rva\":"+q(owner)+",\"status\":"+q(state)+
            ",\"instruction_count_exported\":"+insTokens.size()+
            ",\"pcode_count_exported\":"+ops.size()+
            ",\"decompiled\":"+decompiled+
            ",\"instruction_tokens\":"+array(jsonIns)+
            ",\"pcode_tokens\":"+array(jsonOps)+
            ",\"sites\":"+array(jsonSites)+"}";
    }
    @Override protected void run() throws Exception {
        String[] args=getScriptArgs();
        if(currentProgram==null||args.length!=2)throw new IllegalArgumentException("Expected output.jsonl requests.txt");
        TreeMap<String,List<String>> req=new TreeMap<>();
        for(String line:Files.readAllLines(Paths.get(args[1]),StandardCharsets.UTF_8)) {
            line=line.trim();if(line.isEmpty()||line.startsWith("#"))continue;
            String[] fields=line.split("\\|",-1);
            if(fields.length!=2)throw new IllegalArgumentException("Malformed request: "+line);
            String owner=canon(fields[0]);
            HashSet<String> unique=new HashSet<>();
            if(!fields[1].isEmpty())for(String site:fields[1].split(","))unique.add(canon(site));
            if(unique.isEmpty()||unique.size()>MAX_SITES)throw new IllegalArgumentException("Bad site count");
            List<String> sites=new ArrayList<>(unique);Collections.sort(sites);
            if(req.put(owner,sites)!=null||req.size()>MAX_OWNERS)throw new IllegalArgumentException("Duplicate/too many owners");
        }
        int successes=0;
        DecompInterface dec=new DecompInterface();
        try {
            dec.toggleCCode(false);dec.toggleSyntaxTree(true);
            if(!dec.openProgram(currentProgram))throw new IllegalStateException("Cannot open decompiler");
            try(BufferedWriter out=Files.newBufferedWriter(Paths.get(args[0]),StandardCharsets.UTF_8)) {
                for(Map.Entry<String,List<String>> entry:req.entrySet()) {
                    monitor.checkCancelled();
                    String line;
                    try {line=inspect(entry.getKey(),entry.getValue(),dec);}
                    catch(ghidra.util.exception.CancelledException e){throw e;}
                    catch(Exception e){line=status(entry.getKey(),"ERROR");}
                    if(line.contains("\"status\":\"OK\""))successes++;
                    out.write(line);out.newLine();
                }
            }
        } finally {dec.dispose();}
        println("OWNER_FLOW_EXPORT_OK: requested="+req.size()+" complete="+successes);
    }
}
