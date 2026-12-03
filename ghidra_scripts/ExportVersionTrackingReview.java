// Export independent Ghidra Version Tracking correlator matches as a CSV diagnostic.
// @category DLLAnalyzer
// GUI or headless via -process <known_project_name> -postScript. Programs must be in
// the *same* open Ghidra project and should already be analyzed.
// Read-only: does NOT accept matches or copy symbols/markup, save a VT session,
// or modify either program. The temporary VT session exists only during execution.
import java.io.*;
import java.nio.charset.StandardCharsets;
import java.nio.file.*;
import java.util.*;

import ghidra.app.script.GhidraScript;
import ghidra.framework.model.DomainFile;
import ghidra.feature.vt.api.correlator.program.*;
import ghidra.feature.vt.api.db.VTSessionDB;
import ghidra.feature.vt.api.main.*;
import ghidra.feature.vt.api.util.VTOptions;
import ghidra.program.model.address.AddressSetView;
import ghidra.program.model.listing.Program;

public class ExportVersionTrackingReview extends GhidraScript {
    private Program known;
    private Program target;

    @Override
    public void cleanup(boolean success) {
        if (known != null) known.release(this);
        if (target != null) target.release(this);
        super.cleanup(success);
    }

    private static String esc(String s) {
        if (s == null) s = "";
        return "\"" + s.replace("\"", "\"\"").replace("\r", " ").replace("\n", " ") + "\"";
    }

    private static String rva(Program program, ghidra.program.model.address.Address address) {
        long offset = address.subtract(program.getImageBase());
        if (offset < 0) throw new IllegalArgumentException("Negative RVA: " + address);
        return "0x" + Long.toHexString(offset).toUpperCase(Locale.ROOT);
    }

    @Override
    public void run() throws Exception {
        String[] args = getScriptArgs();
        if (isRunningHeadless()) {
            if (args.length != 5) {
                throw new IllegalArgumentException("Headless: <output.csv> <known_project_name> <target_project_name> <known_MD5> <target_MD5>");
            }
            if (state.getProject() == null) throw new IllegalStateException("Headless Ghidra project is missing");
            DomainFile knownFile = state.getProject().getProjectData().getFile("/" + args[1]);
            DomainFile targetFile = state.getProject().getProjectData().getFile("/" + args[2]);
            if (knownFile == null || targetFile == null) throw new IllegalStateException("VT project programs not found");
            known = (Program) knownFile.getDomainObject(this, false, false, monitor);
            target = (Program) targetFile.getDomainObject(this, false, false, monitor);
        }
        else {
            known = askProgram("Select KNOWN/source DLL (same version as the TOML)");
            if (known == null) return;
            target = askProgram("Select TARGET/destination DLL");
            if (target == null) return;
        }
        if (known == target) throw new IllegalArgumentException("Choose two distinct project programs");
        String knownMd5 = known.getExecutableMD5();
        String targetMd5 = target.getExecutableMD5();
        if (knownMd5 == null || knownMd5.trim().isEmpty() ||
                targetMd5 == null || targetMd5.trim().isEmpty()) {
            throw new IllegalStateException("Both programs must have executable MD5 metadata");
        }
        if (isRunningHeadless() && (!knownMd5.equalsIgnoreCase(args[3]) ||
                !targetMd5.equalsIgnoreCase(args[4]))) {
            throw new IllegalStateException("VT pair MD5 mismatch: wrong or swapped Ghidra programs");
        }
        File output = isRunningHeadless() ? new File(args[0]) :
                askFile("Choose output Version Tracking CSV", "Save");
        if (output == null) return;
        Path dest = output.toPath();
        Path partial = Paths.get(dest.toString() + ".partial");
        if (dest.getParent() != null) Files.createDirectories(dest.getParent());
        if (Files.exists(partial)) throw new IOException("Remove unfinished export: " + partial);

        // GhidraScript.executeNormal() opens an automatic transaction on the
        // current CodeBrowser program.  VTSessionDB synchronizes its destination
        // program with the VT session and refuses to do so while a transaction
        // is active.  Everything above is read-only, so finish only the
        // transaction owned by this script before constructing the VT session.
        if (currentProgram != null && currentProgram.getCurrentTransactionInfo() != null) {
            end(true);
        }
        if (known.getCurrentTransactionInfo() != null ||
                target.getCurrentTransactionInfo() != null ||
                known.isLocked() || target.isLocked()) {
            throw new IllegalStateException(
                "The selected source/destination program is still busy or locked. " +
                "Wait for Auto Analysis to finish, close other tools using these " +
                "programs, and retry. No project/cache deletion is needed.");
        }
        VTSession session = new VTSessionDB("DLLAnalyzer_v09_temporary_review", known, target, this);
        int transaction = session.startTransaction("Read-only diagnostic correlators");
        boolean complete = false;
        int total = 0;
        try {
            AddressSetView sourceAddresses = known.getMemory().getLoadedAndInitializedAddressSet();
            AddressSetView targetAddresses = target.getMemory().getLoadedAndInitializedAddressSet();
            VTProgramCorrelatorFactory[] factories = new VTProgramCorrelatorFactory[] {
                new ExactMatchBytesProgramCorrelatorFactory(),
                new ExactMatchInstructionsProgramCorrelatorFactory(),
                new ExactMatchMnemonicsProgramCorrelatorFactory()
            };
            try (BufferedWriter w = Files.newBufferedWriter(partial, StandardCharsets.UTF_8,
                    StandardOpenOption.CREATE_NEW, StandardOpenOption.WRITE)) {
                w.write("source_md5,target_md5,correlator,source_rva,target_rva,similarity,confidence\n");
                for (VTProgramCorrelatorFactory factory : factories) {
                    monitor.checkCancelled();
                    VTOptions opts = factory.createDefaultOptions();
                    VTProgramCorrelator correlator = factory.createCorrelator(
                            known, sourceAddresses, target, targetAddresses, opts);
                    VTMatchSet matches = correlator.correlate(session, monitor);
                    int count = 0;
                    for (VTMatch match : matches.getMatches()) {
                        monitor.checkCancelled();
                        // Function matches only. In particular, do not export data labels.
                        if (known.getFunctionManager().getFunctionAt(match.getSourceAddress()) == null ||
                                target.getFunctionManager().getFunctionAt(match.getDestinationAddress()) == null) {
                            continue;
                        }
                        w.write(esc(knownMd5.toLowerCase(Locale.ROOT)) + "," +
                                esc(targetMd5.toLowerCase(Locale.ROOT)) + "," +
                                esc(factory.getName()) + "," +
                                esc(rva(known, match.getSourceAddress())) + "," +
                                esc(rva(target, match.getDestinationAddress())) + "," +
                                esc(String.valueOf(match.getSimilarityScore())) + "," +
                                esc(String.valueOf(match.getConfidenceScore())) + "\n");
                        count++;
                        total++;
                    }
                    println("VT_EXPORT: " + factory.getName() + ": " + count + " function pairs");
                }
            }
            Files.move(partial, dest, StandardCopyOption.REPLACE_EXISTING);
            complete = true;
            println("VT_EXPORT_OK: " + total + " matches; " + dest);
            println("No programs, symbols or VT sessions were saved/modified.");
        } finally {
            session.endTransaction(transaction, complete);
            session.release(this);
            if (!complete) printerr("VT export incomplete: " + partial);
        }
    }
}
