// DLL Analyzer v0.9.8. Read-only contiguous pointer runs and data references.
// Headless: -postScript ExportTableAlignment.java <output.jsonl> <rvas.txt>
// @category DLLAnalyzer
import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.Address;
import ghidra.program.model.listing.Data;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.Instruction;
import ghidra.program.model.listing.InstructionIterator;
import ghidra.program.model.mem.Memory;
import ghidra.program.model.mem.MemoryBlock;
import ghidra.program.model.symbol.Reference;
import ghidra.program.model.symbol.ReferenceIterator;
import ghidra.program.model.symbol.ReferenceManager;
import java.io.BufferedWriter;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Paths;
import java.security.MessageDigest;
import java.util.ArrayList;
import java.util.Collections;
import java.util.HashMap;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;

public class ExportTableAlignment extends GhidraScript {
    private static final int SCHEMA = 2;
    private static final int MAX_SELECTION = 4096;
    private static final int MAX_SLOTS = 256;
    private static final int MAX_OUTREFS = 1024;
    private static final long MAX_SCAN_BYTES = 192L * 1024 * 1024;
    private static final int RUN_SIDE_CAP = 128;
    private static final int CHUNK = 1 << 20;
    private final Map<Long, Set<Long>> rawSlots = new HashMap<>();
    private boolean scanIncomplete = false;
    private int pointerSize = 8;

    private static String esc(String v) {
        if (v == null) return "null";
        StringBuilder s = new StringBuilder("\"");
        for (int i=0; i<v.length(); i++) {
            char c=v.charAt(i);
            if (c=='"') s.append("\\\"");
            else if (c=='\\') s.append("\\\\");
            else if (c=='\n') s.append("\\n");
            else if (c=='\r') s.append("\\r");
            else if (c=='\t') s.append("\\t");
            else if (c<32) s.append(String.format(Locale.ROOT,"\\u%04x",(int)c));
            else s.append(c);
        }
        return s.append('"').toString();
    }
    private String rva(Address a) {
        if (a == null || !currentProgram.getMemory().contains(a)) return null;
        long off=a.subtract(currentProgram.getImageBase());
        return off<0 || off>0xffffffffL ? null : "0x"+Long.toHexString(off).toUpperCase(Locale.ROOT);
    }
    private Address addressFromRva(String id) throws Exception {
        long n=Long.parseUnsignedLong(id.substring(2),16);
        if (n>0xffffffffL) throw new IllegalArgumentException("RVA too large");
        return currentProgram.getImageBase().addNoWrap(n);
    }
    private String hexDigest(String data) throws Exception {
        byte[] bytes=MessageDigest.getInstance("SHA-256").digest(data.getBytes(StandardCharsets.UTF_8));
        StringBuilder out=new StringBuilder();
        for (byte b:bytes) out.append(String.format(Locale.ROOT,"%02x",b & 255));
        return out.toString();
    }
    private static String array(List<String> a) { return "[" + String.join(",",a) + "]"; }
    private long pointerBytes(byte[] buf, int start, boolean big) {
        long result=0;
        if (big) for (int j=0;j<pointerSize;j++) result=(result<<8)|(buf[start+j]&0xffL);
        else for (int j=pointerSize-1;j>=0;j--) result=(result<<8)|(buf[start+j]&0xffL);
        return result;
    }
    // Scan DATA (not executable code) exactly once. Raw pointers are hypotheses,
    // not proof of a C++ vtable or even an intentional pointer in the original.
    private void scanDataPointers(Set<Long> requestedTargets) throws Exception {
        Memory mem=currentProgram.getMemory();
        boolean big=currentProgram.getLanguage().isBigEndian();
        long scanned=0;
        for (MemoryBlock block:mem.getBlocks()) {
            monitor.checkCancelled();
            if (!block.isInitialized() || block.isExecute() || !block.isRead()) continue;
            long size=block.getSize();
            if (size>MAX_SCAN_BYTES-scanned) { scanIncomplete=true; continue; }
            scanned+=size;
            long base=block.getStart().getOffset();
            long first=((pointerSize-(base%pointerSize))%pointerSize);
            for (long pos=first;pos+pointerSize<=size;) {
                monitor.checkCancelled();
                int n=(int)Math.min(CHUNK,size-pos);
                n-=n%pointerSize;
                if (n<pointerSize) break;
                byte[] buf=new byte[n];
                int received=mem.getBytes(block.getStart().addNoWrap(pos),buf);
                if (received!=n) { scanIncomplete=true; break; }
                for (int i=0;i+pointerSize<=n;i+=pointerSize) {
                    long value=pointerBytes(buf,i,big);
                    if (requestedTargets.contains(value)) {
                        rawSlots.computeIfAbsent(value,k->new HashSet<>()).add(base+pos+i);
                    }
                }
                pos+=n;
            }
        }
    }
    private Address absolute(long offset) {
        try { return currentProgram.getAddressFactory().getDefaultAddressSpace().getAddress(offset); }
        catch (Exception e) { return null; }
    }
    private String functionPointerAt(Address slot) {
        try {
            Memory mem=currentProgram.getMemory();
            MemoryBlock block=mem.getBlock(slot);
            if (block==null || !block.isInitialized() || block.isExecute()) return null;
            long raw=pointerSize==8 ? mem.getLong(slot) : (mem.getInt(slot)&0xffffffffL);
            Address dest=absolute(raw);
            Function f=dest==null?null:currentProgram.getFunctionManager().getFunctionAt(dest);
            if (f==null || f.isExternal()) return null;
            return rva(f.getEntryPoint());
        } catch (Exception e) { return null; }
    }
    // A contiguous run of *recognised function entry pointers* around a slot.
    // This is NOT proof of a vtable, and boundaries are limited by the scan cap.
    private String makeSlot(long rawAddr, boolean fromRaw, boolean fromReference, String expected) throws Exception {
        Address slot=absolute(rawAddr);
        if (slot==null) return null;
        Memory mem=currentProgram.getMemory();
        MemoryBlock block=mem.getBlock(slot);
        if (block==null || block.isExecute() || !block.isInitialized() || !block.isRead()) return null;
        String center=functionPointerAt(slot);
        if (center==null || !center.equals(expected)) return null;
        List<String> neighbors=new ArrayList<>();
        List<String> left=new ArrayList<>();
        List<String> right=new ArrayList<>();
        int leftCount=0, rightCount=0;
        boolean leftComplete=false, rightComplete=false;
        for(int sign=-1;sign<=1;sign+=2) {
            for(int step=1;step<=RUN_SIDE_CAP+1;step++) {
                monitor.checkCancelled();
                Address near;
                try { near=slot.addNoWrap((long)sign*step*pointerSize); }
                catch(Exception e) { if(sign<0)leftComplete=true; else rightComplete=true; break; }
                MemoryBlock adjacent=mem.getBlock(near);
                if(adjacent==null || !adjacent.equals(block)) {
                    if(sign<0)leftComplete=true; else rightComplete=true;
                    break;
                }
                String target=functionPointerAt(near);
                if(target==null) {
                    if(sign<0)leftComplete=true; else rightComplete=true;
                    break;
                }
                if(step>RUN_SIDE_CAP) break;
                String item="{\"offset\":"+(sign*step)+",\"rva\":"+esc(target)+"}";
                if(sign<0) { left.add(item); leftCount++; }
                else {right.add(item);rightCount++;}
            }
        }
        Collections.reverse(left);
        neighbors.addAll(left);
        neighbors.add("{\"offset\":0,\"rva\":"+esc(center)+"}");
        neighbors.addAll(right);
        Address start=slot.add((long)-leftCount*pointerSize);
        Address end=slot.add((long)rightCount*pointerSize);
        String kind=(leftCount+rightCount)>0 ? "POINTER_ARRAY_CANDIDATE":"SINGLE_POINTER";
        return "{\"slot_rva\":"+esc(rva(slot))+
            ",\"section\":"+esc(block.getName())+
            ",\"kind\":"+esc(kind)+
            ",\"raw_detected\":"+fromRaw+
            ",\"ghidra_reference\":"+fromReference+
            ",\"run_start_rva\":"+esc(rva(start))+
            ",\"run_end_rva\":"+esc(rva(end))+
            ",\"run_slots\":"+(1+leftCount+rightCount)+
            ",\"run_complete\":"+(leftComplete && rightComplete)+
            ",\"left_complete\":"+leftComplete+
            ",\"right_complete\":"+rightComplete+
            ",\"neighbors\":"+array(neighbors)+"}";
    }
    private String entry(String id) throws Exception {
        Address address;
        try { address=addressFromRva(id); }
        catch(Exception e) { return "{\"schema\":2,\"rva\":"+esc(id)+",\"status\":\"BAD_ADDRESS\"}"; }
        Function f=currentProgram.getFunctionManager().getFunctionAt(address);
        String kind="FUNCTION_START";
        if (f==null) { f=currentProgram.getFunctionManager().getFunctionContaining(address);
            kind=f==null ? "NOT_FUNCTION" : "INTERIOR_FUNCTION"; }
        if (f==null) return "{\"schema\":2,\"rva\":"+esc(id)+",\"status\":\"NOT_FUNCTION\"}";
        ReferenceManager refs=currentProgram.getReferenceManager();
        long funcOffset=f.getEntryPoint().getOffset();
        Set<Long> locations=new HashSet<>();
        Set<Long> refLocations=new HashSet<>();
        ReferenceIterator incoming=refs.getReferencesTo(f.getEntryPoint());
        while (incoming.hasNext()) {
            monitor.checkCancelled();
            Reference ref=incoming.next();
            if (!ref.isMemoryReference() || !ref.getReferenceType().isData()) continue;
            Address from=ref.getFromAddress();
            MemoryBlock block=currentProgram.getMemory().getBlock(from);
            if (block==null || block.isExecute()) continue;
            locations.add(from.getOffset()); refLocations.add(from.getOffset());
            if (locations.size()>MAX_SLOTS) break;
        }
        Set<Long> raw=rawSlots.get(funcOffset);
        if (raw!=null) locations.addAll(raw);
        List<Long> ordered=new ArrayList<>(locations); Collections.sort(ordered);
        boolean truncated=scanIncomplete || ordered.size()>MAX_SLOTS;
        List<String> slots=new ArrayList<>();
        for (int i=0;i<ordered.size() && i<MAX_SLOTS;i++) {
            long loc=ordered.get(i);
            String result=makeSlot(loc,raw!=null && raw.contains(loc),refLocations.contains(loc),rva(f.getEntryPoint()));
            if(result!=null) slots.add(result);
        }
        // Code-to-data references in the function body. Only exact string values
        // can be used as cross-binary fingerprints; generic data stays diagnostic.
        Map<String,String> outbound=new LinkedHashMap<>();
        int outCount=0;
        InstructionIterator it=currentProgram.getListing().getInstructions(f.getBody(),true);
        while (it.hasNext()) {
            monitor.checkCancelled();
            Instruction ins=it.next();
            for (Reference ref:refs.getReferencesFrom(ins.getAddress())) {
                if (!ref.isMemoryReference() || !ref.getReferenceType().isData()) continue;
                Address to=ref.getToAddress();
                MemoryBlock block=currentProgram.getMemory().getBlock(to);
                if(block==null || block.isExecute()) continue;
                outCount++;
                Data data=currentProgram.getListing().getDataContaining(to);
                String type=data==null?"UNDEFINED":data.getDataType().getName();
                String label="DATA";
                String digest=null;
                if (data!=null && data.getValue() instanceof String) {
                    String literal=(String)data.getValue();
                    if (literal.length()>=3 && literal.length()<=4096) {
                        label="STRING"; digest=hexDigest(literal);
                    }
                }
                String key=label+"/"+(digest==null ? rva(to):digest);
                if(!outbound.containsKey(key)) {
                    outbound.put(key,"{\"kind\":"+esc(label)+
                        ",\"digest\":"+esc(digest)+
                        ",\"data_rva\":"+esc(rva(to))+
                        ",\"section\":"+esc(block.getName())+
                        ",\"data_type\":"+esc(type)+"}");
                }
                if(outCount>MAX_OUTREFS) break;
            }
            if(outCount>MAX_OUTREFS) break;
        }
        if(outCount>MAX_OUTREFS || outbound.size()>MAX_OUTREFS) truncated=true;
        List<String> values=new ArrayList<>(outbound.values());
        if (values.size()>MAX_OUTREFS) values=new ArrayList<>(values.subList(0,MAX_OUTREFS));
        return "{\"schema\":2,\"rva\":"+esc(id)+
            ",\"status\":"+esc(truncated ? "TRUNCATED":"OK")+
            ",\"address_kind\":"+esc(kind)+
            ",\"function_entry_rva\":"+esc(rva(f.getEntryPoint()))+
            ",\"is_thunk\":"+f.isThunk()+
            ",\"pointer_size\":"+pointerSize+
            ",\"scan_complete\":"+(!scanIncomplete)+
            ",\"table_slots_total\":"+ordered.size()+
            ",\"table_slots\":"+array(slots)+
            ",\"data_refs_total\":"+outCount+
            ",\"data_refs\":"+array(values)+"}";
    }
    @Override
    protected void run() throws Exception {
        String[] args=getScriptArgs();
        if(args.length!=2 || currentProgram==null)
            throw new IllegalArgumentException("Need <out.jsonl> <rvas.txt> and currentProgram");
        pointerSize=currentProgram.getDefaultPointerSize();
        if(pointerSize!=4 && pointerSize!=8) throw new IllegalStateException("Unsupported pointer size");
        Set<String> seen=new HashSet<>();
        List<String> ids=new ArrayList<>();
        Set<Long> targetAbsolute=new HashSet<>();
        for (String text:Files.readAllLines(Paths.get(args[1]),StandardCharsets.UTF_8)) {
            String raw=text.trim().toUpperCase(Locale.ROOT);
            if(raw.isEmpty() || raw.startsWith("#")) continue;
            if(!raw.matches("0X[0-9A-F]{1,8}")) throw new IllegalArgumentException("Invalid RVA: "+raw);
            String id="0x"+Long.toHexString(Long.parseUnsignedLong(raw.substring(2),16)).toUpperCase(Locale.ROOT);
            if(seen.add(id)) {
                ids.add(id);
                targetAbsolute.add(addressFromRva(id).getOffset());
            }
            if(ids.size()>MAX_SELECTION) throw new IllegalArgumentException("Too many RVAs");
        }
        scanDataPointers(targetAbsolute);
        int ok=0;
        try(BufferedWriter output=Files.newBufferedWriter(Paths.get(args[0]),StandardCharsets.UTF_8)) {
            for(String id:ids) {
                monitor.checkCancelled();
                try {
                    String row=entry(id);
                    output.write(row); output.newLine();
                    if(row.contains("\"status\":\"OK\"")) ok++;
                } catch (ghidra.util.exception.CancelledException e) { throw e; }
                  catch (Exception e) {
                    output.write("{\"schema\":2,\"rva\":"+esc(id)+
                        ",\"status\":\"ERROR\",\"error\":"+esc(e.toString())+"}");
                    output.newLine();
                }
            }
        }
        println("TABLE_ALIGNMENT_EXPORT_OK: requested="+ids.size()+" complete="+ok+
                " scan_complete="+(!scanIncomplete)+" output="+args[0]);
    }
}
