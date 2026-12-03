// DLL Analyzer v0.15.4: bounded read-only interface-pointer and owner-reference probe.
// @category DLLAnalyzer
import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressOutOfBoundsException;
import ghidra.program.model.listing.Function;
import ghidra.program.model.symbol.Reference;
import ghidra.program.model.symbol.ReferenceIterator;
import ghidra.program.model.mem.MemoryAccessException;
import java.io.BufferedWriter;
import java.nio.charset.StandardCharsets;
import java.nio.file.*;
import java.util.*;

public class ExportInterfaceOwnerV154 extends GhidraScript {
    static final int SPAN=96,MAX_CENTERS=8,MAX_OWNER_REFS=512,MAX_RVA=0x10000000;
    static final String SCHEMA="dll_analyzer_interface_owners_v154_v1";
    static boolean plausiblePointer(long p,long base){
        return Long.compareUnsigned(p,base)>=0 &&
               Long.compareUnsigned(p-base,MAX_RVA)<=0;
    }
    String q(String v){
        if(v==null)return "null";
        StringBuilder b=new StringBuilder("\"");
        for(char c:v.toCharArray()){
            if(c=='\\'||c=='\"')b.append('\\').append(c);
            else if(c=='\n')b.append("\\n");
            else if(c=='\r')b.append("\\r");
            else if(c=='\t')b.append("\\t");
            else if(c<32)b.append(' ');else b.append(c);
        }
        return b.append('"').toString();
    }
    String hx(Address addr){
        if(addr==null||!addr.isMemoryAddress())return null;
        long base=currentProgram.getImageBase().getOffset();
        long diff=addr.getOffset()-base;
        return Long.compareUnsigned(addr.getOffset(),base)<0?null:"0x"+Long.toHexString(diff).toUpperCase(Locale.ROOT);
    }
    String center(Function f,Address slot) throws ghidra.util.exception.CancelledException {
        List<String> cells=new ArrayList<>(),owners=new ArrayList<>();
        long base=currentProgram.getImageBase().getOffset();
        int seenOwners=0,valid=0;boolean truncated=false;
        Set<String> ownerDedupe=new HashSet<>();
        for(int delta=-SPAN;delta<=SPAN;delta++){
            if((delta & 15)==0)monitor.checkCancelled();
            Address at;
            try{at=slot.add((long)delta*8L);}catch(AddressOutOfBoundsException | IllegalArgumentException e){continue;}
            // Raw pointers must be inside the bounded mapped PE image. A
            // structure-relative integer or random data is NOT a pointer.
            try {
                long raw=currentProgram.getMemory().getLong(at);
                if(plausiblePointer(raw,base)){
                    Address to=currentProgram.getImageBase().add(raw-base);
                    if(currentProgram.getMemory().contains(to)){
                        Function target=currentProgram.getFunctionManager().getFunctionAt(to);
                        if(target!=null){valid++;cells.add("{\"delta\":"+delta+
                            ",\"target_rva\":"+q(hx(target.getEntryPoint()))+"}");}
                    }
                }
            }catch(MemoryAccessException | AddressOutOfBoundsException | IllegalArgumentException ignored){}
            // Real code references to this memory location, not references
            // *from* a pointer cell to a function. Scan only 193 addresses.
            ReferenceIterator references=currentProgram.getReferenceManager().getReferencesTo(at);
            while(references.hasNext()){
                Reference ref=references.next();Address from=ref.getFromAddress();
                if(from==null||!from.isMemoryAddress())continue;
                Function parent=currentProgram.getFunctionManager().getFunctionContaining(from);
                if(parent==null)continue;
                String owner=hx(parent.getEntryPoint());
                String site=hx(from);
                String key=owner+":"+site+":"+delta;
                if(!ownerDedupe.add(key))continue;
                seenOwners++;
                if(owners.size()<MAX_OWNER_REFS){
                    owners.add("{\"delta\":"+delta+
                        ",\"owner_rva\":"+q(owner)+
                        ",\"site_rva\":"+q(site)+"}");
                }else truncated=true;
            }
        }
        return "{\"slot_rva\":"+q(hx(slot))+
            ",\"scan_span\":"+SPAN+
            ",\"neighbors\":["+String.join(",",cells)+"]"+
            ",\"pointer_entries\":"+valid+
            ",\"owner_code_refs\":["+String.join(",",owners)+"]"+
            ",\"owner_ref_count\":"+seenOwners+
            ",\"owner_refs_truncated\":"+truncated+"}";
    }
    String inspect(Function f) throws ghidra.util.exception.CancelledException {
        ReferenceIterator it=currentProgram.getReferenceManager().getReferencesTo(f.getEntryPoint());
        List<String> windows=new ArrayList<>();int nonfunction=0;boolean truncated=false;
        while(it.hasNext()){
            monitor.checkCancelled();Reference ref=it.next();Address at=ref.getFromAddress();
            if(at==null||!at.isMemoryAddress()||at.getOffset()%8!=0)continue;
            if(currentProgram.getFunctionManager().getFunctionContaining(at)!=null)continue;
            nonfunction++;
            if(windows.size()>=MAX_CENTERS){truncated=true;continue;}
            // Guard before probing a data reference: it may be arbitrary
            // data and not a pointer to the function's actual entry.
            try {
                if(currentProgram.getMemory().getLong(at)!=f.getEntryPoint().getOffset())continue;
            }catch(MemoryAccessException ignored){continue;}
            windows.add(center(f,at));
        }
        return "{\"schema\":"+q(SCHEMA)+",\"rva\":"+q(hx(f.getEntryPoint()))+
               ",\"pointer_slots\":["+String.join(",",windows)+"]"+
               ",\"nonfunction_refs\":"+nonfunction+
               ",\"centers_truncated\":"+truncated+"}";
    }
    @Override protected void run() throws Exception {
        String[] args=getScriptArgs();
        if(args.length!=2||currentProgram==null)throw new IllegalArgumentException("Need outfile.jsonl request.txt");
        Set<Long> seen=new HashSet<>();int count=0;
        try(BufferedWriter writer=Files.newBufferedWriter(Paths.get(args[0]),StandardCharsets.UTF_8)){
            for(String raw:Files.readAllLines(Paths.get(args[1]),StandardCharsets.UTF_8)){
                monitor.checkCancelled();String value=raw.trim();if(value.isEmpty())continue;
                if(!value.matches("(?i)0x[0-9a-f]+"))throw new IllegalArgumentException("Bad RVA "+value);
                long number=Long.parseUnsignedLong(value.substring(2),16);
                if(!seen.add(number))throw new IllegalArgumentException("Duplicate RVA "+value);
                Function f=currentProgram.getFunctionManager().getFunctionAt(currentProgram.getImageBase().add(number));
                if(f==null)throw new IllegalArgumentException("Function entry unavailable "+value);
                writer.write(inspect(f));writer.newLine();count++;
            }
        }
        if(count==0)throw new IllegalArgumentException("No RVA requested");
        println("EXPERIMENTAL_INTERFACE_V154_OK:"+count);
    }
}
