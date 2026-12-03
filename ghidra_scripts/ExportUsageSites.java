// DLL Analyzer v0.10.8: use sites of function entry and pointer-table slots.
// Ghidra 12.1.x: -postScript ExportUsageSites.java <out.jsonl> <requests.txt>
// Input: one line per function: 0xRVA|0xSLOT,0xSLOT,...
// @category DLLAnalyzer
import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.Address;
import ghidra.program.model.listing.Function;
import ghidra.program.model.mem.MemoryBlock;
import ghidra.program.model.symbol.Reference;
import ghidra.program.model.symbol.ReferenceIterator;
import java.io.BufferedWriter;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Paths;
import java.util.ArrayList;
import java.util.HashSet;
import java.util.List;
import java.util.Locale;
import java.util.Set;

public class ExportUsageSites extends GhidraScript {
    private static final int MAX_RVAS = 2048;
    private static final int MAX_SLOTS_PER_FUNCTION = 256;
    private static final int MAX_REFERENCES_PER_FUNCTION = 2048;
    private static final int MAX_BACK_SLOTS = 32;

    private static String q(String v) {
        if (v == null) return "null";
        StringBuilder b = new StringBuilder("\"");
        for (char c : v.toCharArray()) {
            if (c == '"') b.append("\\\"");
            else if (c == '\\') b.append("\\\\");
            else if (c == '\n') b.append("\\n");
            else if (c == '\r') b.append("\\r");
            else if (c == '\t') b.append("\\t");
            else if (c < 32) b.append(String.format(Locale.ROOT,"\\u%04x",(int)c));
            else b.append(c);
        }
        return b.append('"').toString();
    }
    private static String array(List<String> items) { return "["+String.join(",",items)+"]"; }
    private Address addr(String key) throws Exception {
        if (!key.matches("0x[0-9A-F]{1,8}")) throw new IllegalArgumentException("Bad RVA");
        return currentProgram.getImageBase().addNoWrap(Long.parseUnsignedLong(key.substring(2),16));
    }
    private String rva(Address a) {
        if (a == null || !currentProgram.getMemory().contains(a)) return null;
        long d=a.subtract(currentProgram.getImageBase());
        return d<0||d>0xffffffffL ? null : "0x"+Long.toHexString(d).toUpperCase(Locale.ROOT);
    }
    private String owner(Address site) {
        Function f=currentProgram.getFunctionManager().getFunctionContaining(site);
        return f==null || f.isExternal() ? null : rva(f.getEntryPoint());
    }
    private String type(Reference ref) {
        return ref.getReferenceType().isCall() ? "CALL" : "CODE_REF";
    }
    private String entry(String id, List<String> slotNames) throws Exception {
        Address a;
        try { a=addr(id); }
        catch (Exception e) { return "{\"schema\":1,\"rva\":"+q(id)+",\"status\":\"BAD_ADDRESS\"}"; }
        Function f=currentProgram.getFunctionManager().getFunctionAt(a);
        String kind="FUNCTION_START";
        if (f == null) {
            f=currentProgram.getFunctionManager().getFunctionContaining(a);
            kind=f==null ? "NOT_FUNCTION" : "INTERIOR_FUNCTION";
        }
        if (f == null) return "{\"schema\":1,\"rva\":"+q(id)+",\"status\":\"NOT_FUNCTION\"}";
        List<String> callers=new ArrayList<>();
        List<String> users=new ArrayList<>();
        Set<String> callerSeen=new HashSet<>();
        Set<String> userSeen=new HashSet<>();
        int callerTotal=0;
        int slotTotal=0;
        ReferenceIterator refs=currentProgram.getReferenceManager().getReferencesTo(f.getEntryPoint());
        while (refs.hasNext()) {
            monitor.checkCancelled();
            Reference ref=refs.next();
            if (!ref.isMemoryReference()) continue;
            Address from=ref.getFromAddress();
            String caller=owner(from);
            if (caller==null || caller.equals(rva(f.getEntryPoint()))) continue;
            String site=rva(from);
            if (site==null) continue;
            callerTotal++;
            String fingerprint=caller+":"+site+":"+type(ref);
            if(callerSeen.add(fingerprint) && callers.size()<MAX_REFERENCES_PER_FUNCTION)
                callers.add("{\"caller_rva\":"+q(caller)+",\"site_rva\":"+q(site)+",\"kind\":"+q(type(ref))+"}");
        }
        int ptrSize=currentProgram.getDefaultPointerSize();
        if(ptrSize!=4 && ptrSize!=8) throw new IllegalStateException("Unsupported pointer size");
        for(String slotName:slotNames) {
            monitor.checkCancelled();
            Address slot=addr(slotName);
            MemoryBlock block=currentProgram.getMemory().getBlock(slot);
            if(block==null || !block.isInitialized() || block.isExecute()) continue;
            for(int step=-2;step<=MAX_BACK_SLOTS;step++) {
                monitor.checkCancelled();
                Address inspected;
                try { inspected=slot.addNoWrap(-((long)step)*ptrSize); }
                catch(Exception e) { continue; }
                if(!block.equals(currentProgram.getMemory().getBlock(inspected))) continue;
                ReferenceIterator at=currentProgram.getReferenceManager().getReferencesTo(inspected);
                while(at.hasNext()) {
                    monitor.checkCancelled();
                    Reference ref=at.next();
                    if(!ref.isMemoryReference()) continue;
                    String caller=owner(ref.getFromAddress());
                    if(caller==null) continue; // No inferred registration owner for unowned data references.
                    String site=rva(ref.getFromAddress());
                    if(site==null) continue;
                    slotTotal++;
                    String finger=slotName+":"+caller+":"+site+":"+step;
                    if(userSeen.add(finger) && users.size()<MAX_REFERENCES_PER_FUNCTION)
                        users.add("{\"slot_rva\":"+q(slotName)+",\"caller_rva\":"+q(caller)+
                                  ",\"site_rva\":"+q(site)+",\"slot_offset\":"+(step*ptrSize)+
                                  ",\"kind\":"+q(type(ref))+"}");
                }
            }
        }
        boolean truncated=callerTotal>MAX_REFERENCES_PER_FUNCTION || slotTotal>MAX_REFERENCES_PER_FUNCTION;
        return "{\"schema\":1,\"rva\":"+q(id)+",\"status\":"+q(truncated?"TRUNCATED":"OK")+
            ",\"address_kind\":"+q(kind)+",\"function_entry_rva\":"+q(rva(f.getEntryPoint()))+
            ",\"requested_slots\":"+slotNames.size()+",\"callers_total\":"+callerTotal+
            ",\"slot_users_total\":"+slotTotal+",\"callers\":"+array(callers)+
            ",\"slot_users\":"+array(users)+"}";
    }
    @Override protected void run() throws Exception {
        String[] args=getScriptArgs();
        if(args.length!=2 || currentProgram==null)
            throw new IllegalArgumentException("Usage: <out.jsonl> <requests.txt>");
        List<String> ids=new ArrayList<>();
        List<List<String>> slots=new ArrayList<>();
        Set<String> seen=new HashSet<>();
        for(String line:Files.readAllLines(Paths.get(args[1]),StandardCharsets.UTF_8)) {
            String raw=line.trim().toUpperCase(Locale.ROOT);
            if(raw.isEmpty() || raw.startsWith("#"))continue;
            String[] split=raw.split("\\|",-1);
            if(split.length!=2 || !split[0].matches("0X[0-9A-F]{1,8}")) throw new IllegalArgumentException("Bad request: "+raw);
            String id="0x"+Long.toHexString(Long.parseUnsignedLong(split[0].substring(2),16)).toUpperCase(Locale.ROOT);
            if(!seen.add(id)) throw new IllegalArgumentException("Duplicate request: "+id);
            List<String> group=new ArrayList<>();
            Set<String> seenSlots=new HashSet<>();
            if(!split[1].isEmpty())for(String s:split[1].split(",")) {
                if(!s.matches("0X[0-9A-F]{1,8}")) throw new IllegalArgumentException("Bad slot: "+s);
                String normal="0x"+Long.toHexString(Long.parseUnsignedLong(s.substring(2),16)).toUpperCase(Locale.ROOT);
                if(seenSlots.add(normal)) group.add(normal);
            }
            if(group.size()>MAX_SLOTS_PER_FUNCTION) throw new IllegalArgumentException("Too many slots for "+id);
            ids.add(id);slots.add(group);
            if(ids.size()>MAX_RVAS)throw new IllegalArgumentException("Too many RVAs");
        }
        int ok=0;
        try(BufferedWriter out=Files.newBufferedWriter(Paths.get(args[0]),StandardCharsets.UTF_8)) {
            for(int i=0;i<ids.size();i++) {
                monitor.checkCancelled();
                try {
                    String result=entry(ids.get(i), slots.get(i));
                    if(result.contains("\"status\":\"OK\""))ok++;
                    out.write(result);out.newLine();
                } catch(ghidra.util.exception.CancelledException e) { throw e; }
                  catch(Exception e) {
                    out.write("{\"schema\":1,\"rva\":"+q(ids.get(i))+",\"status\":\"ERROR\",\"error\":"+q(e.toString())+"}");
                    out.newLine();
                }
            }
        }
        println("USAGE_SITES_EXPORT_OK: requested="+ids.size()+" complete="+ok+" output="+args[0]);
    }
}
