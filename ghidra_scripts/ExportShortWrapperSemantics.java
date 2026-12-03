// v0.12.1 — inspect short functions and their explicit control-flow exits.
// Read-only selected-function Ghidra post-script; never rewrites program bytes.
// @category DLLAnalyzer
import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.Address;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.Instruction;
import ghidra.program.model.listing.InstructionIterator;
import ghidra.program.model.pcode.PcodeOp;
import java.io.BufferedWriter;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Paths;
import java.util.ArrayList;
import java.util.HashSet;
import java.util.List;
import java.util.Locale;
import java.util.Set;

public class ExportShortWrapperSemantics extends GhidraScript {
    private static final String SCHEMA="dll_analyzer_short_wrapper_v121_v1";
    private static final int MAX_CHAIN=4;
    private static String q(String value) {
        if (value==null) return "null";
        StringBuilder s=new StringBuilder("\"");
        for (char c:value.toCharArray()) {
            if (c=='\\' || c=='\"') s.append('\\').append(c);
            else if (c=='\n') s.append("\\n");
            else if (c=='\r') s.append("\\r");
            else if (c < 32) s.append(' ');
            else s.append(c);
        }
        return s.append('"').toString();
    }
    private String rva(Address where) {
        if (where==null || !where.isMemoryAddress()) return null;
        long delta=where.subtract(currentProgram.getImageBase());
        if (delta<0) return null;
        return "0x"+Long.toHexString(delta).toUpperCase(Locale.ROOT);
    }
    private String rva(Function f) {return f==null?null:rva(f.getEntryPoint());}
    private static String array(List<String> names) {
        StringBuilder b=new StringBuilder("[");
        for (String v:names) {if (b.length()>1)b.append(',');b.append(q(v));}
        return b.append(']').toString();
    }
    private class Shape {
        boolean complete=true, call=false, jump=false, memoryStore=false, indirect=false, ret=false, unknownOp=false;
        boolean directUnconditional=false, onlyPassThroughPrefix=true;
        int instructions=0, jumpCount=0, returnCount=0;
        String directTarget=null, kind="UNRESOLVED";
        String pathStatus="UNKNOWN";
        void observe(Instruction ins) {
            instructions++;
            String mn=ins.getMnemonicString().toUpperCase(Locale.ROOT);
            boolean instructionCall=mn.startsWith("CALL") || mn.equals("LCALL");
            boolean instructionJump=mn.equals("JMP") || mn.equals("JMPQ") || mn.equals("LJMP") || ins.getFlowType().isJump();
            boolean instructionReturn=mn.startsWith("RET") || mn.equals("IRET") || mn.equals("IRETQ");
            if (instructionCall) call=true;
            if (instructionJump) {
                jump=true;jumpCount++;
                if (ins.getFlowType().isComputed()) indirect=true;
                Address[] flows=ins.getFlows();
                if (!ins.getFlowType().isConditional() && flows!=null && flows.length==1) {
                    directUnconditional=true;
                    directTarget=rva(flows[0]);
                    if (directTarget==null) indirect=true;
                } else {
                    indirect=true;
                }
            }
            if (instructionReturn) {
                ret=true;returnCount++;
            }
            if (instructionCall || instructionJump || instructionReturn) {
                // Terminal flow instruction doesn't count as a modifying prefix.
            } else if (!(mn.equals("NOP") || mn.equals("ENDBR64") || mn.equals("ENDBR32"))) {
                onlyPassThroughPrefix=false;
            }
            for (PcodeOp op:ins.getPcode()) {
                if (op.getOpcode()==PcodeOp.STORE) memoryStore=true;
                if (op.getOpcode()==PcodeOp.CALLIND || op.getOpcode()==PcodeOp.BRANCHIND)
                    indirect=true;
                if (op.getOpcode()==PcodeOp.CALLOTHER) unknownOp=true;
            }
        }
        void finish(Function f) {
            if (!complete) {kind="UNRESOLVED";pathStatus="EXPORT_INCOMPLETE";return;}
            if (instructions>=8) {kind="LONG_FUNCTION";pathStatus="NOT_SHORT";return;}
            if (jump && jumpCount==1 && directUnconditional && directTarget!=null && !indirect && !call && !ret
                  && onlyPassThroughPrefix && !memoryStore && !unknownOp) {
                kind="PURE_DIRECT_JUMP";pathStatus="DIRECT_PASS_THROUGH";
            } else if (jump && directUnconditional && directTarget!=null && !indirect) {
                kind="DIRECT_JUMP_WITH_SETUP";pathStatus="MAY_CHANGE_ARGUMENTS";
            } else if (indirect) {
                kind="INDIRECT_TRANSFER";pathStatus="UNRESOLVED_INDIRECT_TARGET";
            } else if (call && ret && !jump) {
                kind="CALL_RETURN";pathStatus="CALL_MAY_CHANGE_BEHAVIOR";
            } else if (ret && returnCount==1 && !call && !jump && !memoryStore && !unknownOp) {
                kind="TERMINAL_NO_TRANSFER";pathStatus="DIRECT_RETURN_NO_CALL_OR_STORE";
            } else {
                kind="COMPLEX_SHORT";pathStatus="BEHAVIOR_UNDETERMINED";
            }
        }
    }
    private Shape inspect(Function f) {
        Shape s=new Shape();
        try {
            InstructionIterator iterator=currentProgram.getListing().getInstructions(f.getBody(),true);
            while (iterator.hasNext()) {
                monitor.checkCancelled();
                s.observe(iterator.next());
            }
        } catch (Exception e) {
            s.complete=false;
        }
        s.finish(f);
        return s;
    }
    private String serialize(Function start) throws Exception {
        Shape initial=inspect(start);
        List<String> chain=new ArrayList<>();
        chain.add(rva(start));
        Set<String> seen=new HashSet<>();seen.add(rva(start));
        Shape shape=initial;
        Function cur=start;
        boolean chainComplete=initial.complete;
        String path=initial.pathStatus;
        for (int i=0;i<MAX_CHAIN && chainComplete && shape.kind.equals("PURE_DIRECT_JUMP");i++) {
            Address dst;
            try {
                String t=shape.directTarget;
                dst=currentProgram.getImageBase().add(Long.parseUnsignedLong(t.substring(2),16));
            } catch (Exception e) {chainComplete=false;path="BAD_TARGET";break;}
            Function next=currentProgram.getFunctionManager().getFunctionAt(dst);
            if (next==null) {chainComplete=false;path="TARGET_NOT_FUNCTION_ENTRY";break;}
            String nr=rva(next);
            if (nr==null || seen.contains(nr)) {chainComplete=false;path="CYCLIC_OR_NONLOCAL_TRANSFER";break;}
            seen.add(nr);chain.add(nr);
            cur=next;shape=inspect(cur);
            if (!shape.complete) {chainComplete=false;path="ENDPOINT_EXPORT_INCOMPLETE";break;}
            path=shape.kind.equals("PURE_DIRECT_JUMP")?"DIRECT_PASS_THROUGH":"ENDPOINT_FOUND";
        }
        if (shape.kind.equals("PURE_DIRECT_JUMP") && chain.size()>MAX_CHAIN) {
            chainComplete=false;path="MAX_CHAIN_DEPTH";
        }
        // Pure jumps through a chain of short stubs preserve the original entry
        // RVA: callers can intentionally reference a wrapper instead of its body.
        StringBuilder out=new StringBuilder("{");
        out.append("\"schema\":").append(q(SCHEMA));
        out.append(",\"rva\":").append(q(rva(start)));
        out.append(",\"instruction_count\":").append(initial.instructions);
        out.append(",\"kind\":").append(q(initial.kind));
        out.append(",\"complete\":").append(initial.complete);
        out.append(",\"has_call\":").append(initial.call);
        out.append(",\"has_jump\":").append(initial.jump);
        out.append(",\"has_indirect_transfer\":").append(initial.indirect);
        out.append(",\"has_memory_store\":").append(initial.memoryStore);
        out.append(",\"has_unknown_op\":").append(initial.unknownOp);
        out.append(",\"has_return\":").append(initial.ret);
        out.append(",\"transfer_target_rva\":").append(q(initial.directTarget));
        out.append(",\"chain_rvas\":").append(array(chain));
        out.append(",\"endpoint_rva\":").append(q(rva(cur)));
        out.append(",\"chain_complete\":").append(chainComplete);
        out.append(",\"path_status\":").append(q(path));
        return out.append('}').toString();
    }
    @Override
    protected void run() throws Exception {
        String[] args=getScriptArgs();
        if (args.length!=2 || currentProgram==null)
            throw new IllegalArgumentException("Expected output JSONL and RVA text file");
        int count=0;
        Set<String> seen=new HashSet<>();
        try (BufferedWriter out=Files.newBufferedWriter(Paths.get(args[0]),StandardCharsets.UTF_8)) {
            for (String text:Files.readAllLines(Paths.get(args[1]),StandardCharsets.UTF_8)) {
                monitor.checkCancelled();
                String name=text.trim();
                if (name.isEmpty())continue;
                if (!name.matches("(?i)0x[0-9a-f]+"))
                    throw new IllegalArgumentException("Invalid function RVA: "+name);
                long offset=Long.parseUnsignedLong(name.substring(2),16);
                Address addr=currentProgram.getImageBase().add(offset);
                Function f=currentProgram.getFunctionManager().getFunctionAt(addr);
                if (f==null || !seen.add(rva(f)))
                    throw new IllegalArgumentException("No unique function entry at "+name);
                out.write(serialize(f));out.newLine();count++;
            }
        }
        if (count==0)throw new IllegalArgumentException("No selected wrapper functions");
        println("SHORT_WRAPPER_OK:"+count);
    }
}
