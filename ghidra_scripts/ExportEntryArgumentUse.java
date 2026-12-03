// v0.12.4 — read-only x64 entry-register prefix usage (not semantic equivalence).
// Captures P-code reads-before-writes for R8/R9 in the straight-line entry prefix.
// Absence of observations MUST NOT be interpreted as absence of argument use.
// @category DLLAnalyzer
import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.Address;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.Instruction;
import ghidra.program.model.listing.InstructionIterator;
import ghidra.program.model.lang.Register;
import ghidra.program.model.pcode.PcodeOp;
import ghidra.program.model.pcode.Varnode;
import java.io.BufferedWriter;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Paths;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.TreeSet;

public class ExportEntryArgumentUse extends GhidraScript {
    private static final String SCHEMA="dll_analyzer_entry_args_v124_v1";
    private static final int MAX_PREFIX=96;
    private String quote(String v){
        if(v==null)return "null";
        StringBuilder b=new StringBuilder("\"");
        for(char c:v.toCharArray()){
            if(c=='\\'||c=='\"')b.append('\\').append(c);
            else if(c=='\n')b.append("\\n");
            else if(c=='\r')b.append("\\r");
            else if(c=='\t')b.append("\\t");
            else if(c<32)b.append(' ');
            else b.append(c);
        }
        return b.append('"').toString();
    }
    private String addr(Address a){
        if(a==null||!a.isMemoryAddress())return null;
        long d=a.subtract(currentProgram.getImageBase());
        return d<0?null:"0x"+Long.toHexString(d).toUpperCase(Locale.ROOT);
    }
    private String array(Iterable<String> items){
        StringBuilder b=new StringBuilder("[");
        for(String x:items){if(b.length()>1)b.append(',');b.append(quote(x));}
        return b.append(']').toString();
    }
    private String canonical(String name){
        if(name==null)return null;
        String r=name.trim().toUpperCase(Locale.ROOT);
        if(r.equals("R8")||r.equals("R8D")||r.equals("R8W")||r.equals("R8B"))return "R8";
        if(r.equals("R9")||r.equals("R9D")||r.equals("R9W")||r.equals("R9B"))return "R9";
        return null;
    }
    private String regOf(Varnode v){
        if(v==null||!v.isRegister())return null;
        Register reg=currentProgram.getRegister(v.getAddress(),v.getSize());
        return reg==null?null:canonical(reg.getName());
    }
    private boolean zeroIdiom(Instruction ins,String mn){
        if(!mn.equals("XOR")&&!mn.equals("SUB"))return false;
        if(ins.getNumOperands()!=2)return false;
        String l=ins.getDefaultOperandRepresentation(0);
        String r=ins.getDefaultOperandRepresentation(1);
        return l!=null&&r!=null&&l.trim().equalsIgnoreCase(r.trim())&&canonical(l)!=null;
    }
    private boolean transfer(String mn){
        String m=mn.toUpperCase(Locale.ROOT);
        return m.startsWith("J")||m.startsWith("CALL")||m.startsWith("RET")||
               m.startsWith("LOOP")||m.equals("INT")||m.equals("SYSCALL")||
               m.equals("UD2")||m.equals("HLT")||m.equals("IRET");
    }
    private String inspect(Function f) throws Exception {
        Map<String,Boolean> written=new HashMap<>(), seenRead=new HashMap<>(), seenWrite=new HashMap<>();
        Map<String,String> firstRead=new HashMap<>(),firstWrite=new HashMap<>();
        for(String r:Arrays.asList("R8","R9")){
            written.put(r,false);seenRead.put(r,false);seenWrite.put(r,false);
        }
        InstructionIterator it=currentProgram.getListing().getInstructions(f.getBody(),true);
        List<String> captures=new ArrayList<>();
        String stop="END_OF_FUNCTION_BODY";
        Address first=null;
        while(it.hasNext()&&captures.size()<MAX_PREFIX){
            monitor.checkCancelled();
            Instruction ins=it.next();
            if(first==null)first=ins.getAddress();
            String site=addr(ins.getAddress());
            String mn=ins.getMnemonicString().toUpperCase(Locale.ROOT);
            boolean zero=zeroIdiom(ins,mn);
            Set<String> rd=new TreeSet<>(),wr=new TreeSet<>();
            // Analyse P-code in order. Reg reads before local definitions are
            // *observations*, not proof of externally visible dependence.
            for(PcodeOp op:ins.getPcode()){
                for(int i=0;i<op.getNumInputs();i++){
                    String name=regOf(op.getInput(i));
                    if(name!=null){
                        rd.add(name);
                        if(!written.get(name)&&!zero){
                            seenRead.put(name,true);
                            if(!firstRead.containsKey(name))firstRead.put(name,site);
                        }
                    }
                }
                String dest=regOf(op.getOutput());
                if(dest!=null){
                    wr.add(dest);
                    written.put(dest,true);
                    seenWrite.put(dest,true);
                    if(!firstWrite.containsKey(dest))firstWrite.put(dest,site);
                }
            }
            StringBuilder b=new StringBuilder("{\"site_rva\":").append(quote(site));
            b.append(",\"mnemonic\":").append(quote(mn));
            b.append(",\"read_registers\":").append(array(rd));
            b.append(",\"written_registers\":").append(array(wr));
            b.append(",\"recognized_zero_idiom\":").append(zero);
            b.append('}'); captures.add(b.toString());
            if(transfer(mn)) {stop="FIRST_CONTROL_TRANSFER";break;}
        }
        if(captures.size()>=MAX_PREFIX)stop="PREFIX_LIMIT_REACHED";
        if(first==null||!first.equals(f.getEntryPoint()))
            throw new IllegalArgumentException("Entry instruction unavailable for "+f.getName());
        StringBuilder b=new StringBuilder("{\"schema\":").append(quote(SCHEMA));
        b.append(",\"rva\":").append(quote(addr(f.getEntryPoint())));
        b.append(",\"full_instruction_count\":").append(currentProgram.getListing().getInstructions(f.getBody(),true).hasNext()?count(f):0);
        b.append(",\"scanned_instructions\":").append(captures.size());
        b.append(",\"stop_reason\":").append(quote(stop));
        b.append(",\"complete\":true,\"arguments\":{");
        boolean firstArg=true;
        for(String r:Arrays.asList("R8","R9")){
            if(!firstArg)b.append(',');firstArg=false;
            b.append(quote(r)).append(":{\"read_before_first_write\":").append(seenRead.get(r));
            b.append(",\"any_write\":").append(seenWrite.get(r));
            b.append(",\"first_read_rva\":").append(quote(firstRead.get(r)));
            b.append(",\"first_write_rva\":").append(quote(firstWrite.get(r)));
            b.append('}');
        }
        b.append("},\"instructions\": [").append(String.join(",",captures)).append("]}");
        return b.toString();
    }
    private int count(Function f){
        int n=0;InstructionIterator it=currentProgram.getListing().getInstructions(f.getBody(),true);
        while(it.hasNext()){it.next();n++;}return n;
    }
    @Override protected void run() throws Exception {
        String[] args=getScriptArgs();
        if(args.length!=2||currentProgram==null)throw new IllegalArgumentException("Expected output JSONL path and request file");
        int n=0;Set<String> seen=new HashSet<>();
        try(BufferedWriter out=Files.newBufferedWriter(Paths.get(args[0]),StandardCharsets.UTF_8)){
            for(String raw:Files.readAllLines(Paths.get(args[1]),StandardCharsets.UTF_8)){
                monitor.checkCancelled();String s=raw.trim();if(s.isEmpty())continue;
                if(!s.matches("(?i)0x[0-9a-f]+"))throw new IllegalArgumentException("Bad RVA: "+s);
                Address a=currentProgram.getImageBase().add(Long.parseUnsignedLong(s.substring(2),16));
                Function f=currentProgram.getFunctionManager().getFunctionAt(a);
                if(f==null||!seen.add(addr(f.getEntryPoint())))throw new IllegalArgumentException("Missing/duplicate entry: "+s);
                out.write(inspect(f));out.newLine();n++;
            }
        }
        if(n==0)throw new IllegalArgumentException("No entry-register requests");
        println("ENTRY_ARGUMENT_OK:"+n);
    }
}
