INDEPENDENT QUALITY FIXTURE (ordinary toy functions)

1. In a Windows Visual Studio Developer Command Prompt, run build_windows.bat.
   This creates two ordinary DLLs with known function names and different source layouts.
2. Inspect export symbols in Ghidra and record verified function-entry RVAs.
3. Build a reference TOML for the first DLL using the known source RVAs and valid signatures.
4. Run DLL Analyzer on both files. Keep all outputs diagnostic only.
5. Copy ground_truth.example.json and REPLACE the placeholder with actual verified
   section IDs from the reference TOML and corresponding RVAs in the TARGET DLL.
   Do not label RVAs from the analyzer's own predictions as independent truth.
6. Evaluate offline, with no additional Ghidra run:
   py -3 quality_metrics.py --evidence results\\evidence_report.json --ground-truth truth.json --out results\\quality

The fixture covers similar math operations, reordered functions and compilation
optimizations. No ready-made RVA guesses are provided, because compiler/linker
versions change addresses. The metrics are meaningful ONLY for the labeled cases.
