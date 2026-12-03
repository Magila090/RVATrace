// DLL Analyzer v0.10.13: read-only, bounded static references to pointer tables.
// Usage: -postScript ExportTableUseContext.java <output.jsonl> <requests.txt>
// Request: 0xTABLE_START|SLOT_COUNT (one per line, hex RVA canonicalized).
// IMPORTANT: This detects Ghidra's *static* xrefs, NOT dynamic/indirect uses.
// @category DLLAnalyzer
import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.Address;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.Instruction;
import ghidra.program.model.listing.Data;
import ghidra.program.model.symbol.Reference;
import ghidra.program.model.symbol.ReferenceIterator;
import ghidra.program.model.symbol.Symbol;
import java.io.BufferedWriter;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Paths;
import java.util.ArrayList;
import java.util.HashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.TreeMap;

public class ExportTableUseContext extends GhidraScript {
    private static final int SCHEMA = 1;
    private static final int MAX_TABLES=80;
    private static final int MAX_SLOTS=512;
    private static final int MAX_REFS=1024;
    private static String q(String s) {
        if(s==null) return "null";
        StringBuilder b = new StringBuilder("\"");
        for(char c : s.toCharArray()) {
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
    private static String arr(List<String> items) {return "["+String.join(",",items)+"]";}
    private static String canon(String input) {
        String s=input.trim().toUpperCase(Locale.ROOT);
        if(!s.matches("0X[0-9A-F]{1,8}"))throw new IllegalArgumentException("Bad table RVA: "+input);
        return "0x"+Long.toHexString(Long.parseUnsignedLong(s.substring(2),16)).toUpperCase(Locale.ROOT);
    }
    private Address addr(String rva) throws Exception {
        return currentProgram.getImageBase().addNoWrap(Long.parseUnsignedLong(rva.substring(2),16));
    }
    private String rva(Address a) {
        if(a==null || !currentProgram.getMemory().contains(a))return null;
        long n=a.subtract(currentProgram.getImageBase());
        return n>=0 && n<=0xffffffffL ? "0x"+Long.toHexString(n).toUpperCase(Locale.ROOT) : null;
    }
    private String inspect(String base, int slots) throws Exception {
        int ptr=currentProgram.getDefaultPointerSize();
        if(ptr!=4 && ptr!=8)return "{\"schema\":1,\"base_rva\":"+q(base)+",\"status\":\"BAD_POINTER_SIZE\"}";
        Address start=addr(base);
        Address finish=start.addNoWrap(((long)slots-1)*ptr);
        if(!currentProgram.getMemory().contains(start) || !currentProgram.getMemory().contains(finish))
            return "{\"schema\":1,\"base_rva\":"+q(base)+",\"status\":\"NO_MEMORY\"}";
        Symbol symbol=currentProgram.getSymbolTable().getPrimarySymbol(start);
        Data data=currentProgram.getListing().getDefinedDataAt(start);
        String label=symbol==null?null:symbol.getName();
        String dataType=data==null?null:data.getDataType().getName();
        List<String> results=new ArrayList<>();
        HashSet<String> seen=new HashSet<>();
        int total=0,codeRefs=0,dataRefs=0;
        for(int index=0;index<slots;index++) {
            monitor.checkCancelled();
            Address at=start.addNoWrap(((long)index)*ptr);
            ReferenceIterator iterator=currentProgram.getReferenceManager().getReferencesTo(at);
            while(iterator.hasNext()) {
                monitor.checkCancelled();
                Reference ref=iterator.next();
                if(!ref.isMemoryReference()) continue;
                Address from=ref.getFromAddress();
                String site=rva(from);
                if(site==null)continue;
                String refKind=ref.getReferenceType().toString();
                // A memory reference can be reported twice in certain analyzer passes.
                String dedup=index+":"+site+":"+ref.getOperandIndex()+":"+refKind;
                if(!seen.add(dedup))continue;
                Instruction ins=currentProgram.getListing().getInstructionContaining(from);
                Function owner=currentProgram.getFunctionManager().getFunctionContaining(from);
                String ownerRva=owner==null?null:rva(owner.getEntryPoint());
                String mnemonic=ins==null?null:ins.getMnemonicString();
                boolean code=(ins!=null && ownerRva!=null && !owner.isExternal());
                if(code)codeRefs++;else dataRefs++;
                total++;
                if(results.size()<MAX_REFS) {
                    Long off=owner==null?null:from.subtract(owner.getEntryPoint());
                    results.add("{\"slot_index\":"+index+",\"site_rva\":"+q(site)+
                        ",\"owner_rva\":"+q(ownerRva)+",\"owner_offset\":"+off+
                        ",\"kind\":"+q(code?"CODE":"DATA")+
                        ",\"mnemonic\":"+q(mnemonic)+",\"reference_type\":"+q(refKind)+
                        ",\"operand_index\":"+ref.getOperandIndex()+"}");
                }
            }
        }
        String status=total>MAX_REFS?"TRUNCATED":"OK";
        return "{\"schema\":1,\"base_rva\":"+q(base)+",\"status\":"+q(status)+
          ",\"slots\":"+slots+",\"pointer_size\":"+ptr+
          ",\"symbol_name\":"+q(label)+",\"data_type\":"+q(dataType)+
          ",\"total_references\":"+total+",\"code_references\":"+codeRefs+
          ",\"data_references\":"+dataRefs+",\"references\":"+arr(results)+"}";
    }
    @Override protected void run() throws Exception {
        String[] args=getScriptArgs();
        if(currentProgram==null || args.length!=2)
            throw new IllegalArgumentException("Expected <output.jsonl> <requests.txt>");
        TreeMap<String,Integer> requests=new TreeMap<>((a,b)->Long.compareUnsigned(
            Long.parseUnsignedLong(a.substring(2),16),Long.parseUnsignedLong(b.substring(2),16)));
        for(String line:Files.readAllLines(Paths.get(args[1]),StandardCharsets.UTF_8)) {
            String s=line.trim();if(s.isEmpty()||s.startsWith("#"))continue;
            String[] parts=s.split("\\|",-1);
            if(parts.length!=2)throw new IllegalArgumentException("Bad request: "+s);
            String rva=canon(parts[0]);
            if(!parts[1].matches("[1-9][0-9]{0,3}"))throw new IllegalArgumentException("Bad slot count: "+s);
            int count=Integer.parseInt(parts[1]);
            if(count>MAX_SLOTS)throw new IllegalArgumentException("Too many slots: "+s);
            if(requests.put(rva,count)!=null)throw new IllegalArgumentException("Duplicate table: "+s);
            if(requests.size()>MAX_TABLES)throw new IllegalArgumentException("Too many tables");
        }
        try(BufferedWriter writer=Files.newBufferedWriter(Paths.get(args[0]),StandardCharsets.UTF_8)) {
            for(Map.Entry<String,Integer> e:requests.entrySet()) {
                monitor.checkCancelled();
                String line;
                try {line=inspect(e.getKey(),e.getValue());}
                catch(Exception ex) {
                    if(ex instanceof ghidra.util.exception.CancelledException)throw ex;
                    line="{\"schema\":1,\"base_rva\":"+q(e.getKey())+
                       ",\"status\":\"ERROR\",\"message\":"+q(ex.toString())+"}";
                }
                writer.write(line);writer.newLine();
            }
        }
        println("TABLE_USE_EXPORT_OK: "+requests.size());
    }
}
