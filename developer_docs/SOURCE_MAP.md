# Карта исходного кода

Индекс по фактическим файлам версии 1.0.0. Краткие описания в таблице взяты из заголовков модулей (поэтому часть на английском); перечислены реальные основные публичные имена, а не вымышленные API. Полный контракт смотрите в исходнике. Исторические имена и номера в файлах сохраняются для совместимости.

## Корень проекта

| Файл / каталог | Назначение |
|---|---|
| `rvatrace_gui.py` | Точка входа оконной сборки и startup smoke |
| `rvatrace_cli.py` | Точка входа CLI |
| `run_qt.bat`, `run_cli.bat` | Запуск исходников под Windows |
| `build.bat`, `packaging/build_windows.py`, `packaging/RVATrace.spec` | Сборка двух EXE с общим `_internal` |
| `configs/` | Примеры конфигураций CLI |
| `docs/`, `developer_docs/` | Раздельные руководства |
| `app/version.py` | Название, версия, Windows App ID |
| `app/paths.py` | Пути frozen/source |
| `app/local_setup.py` | Автообнаружение зависимостей и эталонов |
| `app/cli.py`, `app/cli_events.py`, `app/cli_operations.py` | CLI, события, экспорт/кэш |

## Ядро — `app/core/`

| Модуль | Назначение (по исходнику) | Публичные классы / функции (выборка) |
|---|---|---|
| `__init__.py` | DLL Analyzer package. | — |
| `analysis_control.py` | Cooperative cancellation and measured phase progress, scoped to one worker. | `AnalysisCancelled`, `AnalysisControl`, `active`, `current`, `checkpoint`, `phase`, `detail` … |
| `analyzer_app.py` | RVATrace computation and command-line entry point. | `load_location_hints`, `run_pair`, `main` |
| `batch_runner.py` | Sequential GUI batch orchestration, independent of the pair analyzer. | `run_batch` |
| `cache_engine.py` | Persistent, SHA-256-addressed Ghidra project and inventory cache. No modification of binaries or hook configuration; intended for offline change auditing. Compatible with v0.3-v0.5 flat analysis_cache/<sha>/ghidra_<id> l | `app_dir`, `resource_dir`, `sha256`, `find_headless`, `legacy_ghidra_cache_id`, `ghidra_build_fingerprint`, `ghidra_cache_id` … |
| `cache_manager.py` | Read-only inventory and conservative explicit deletion of generated cache units. | `linked`, `safe_chain`, `root_path`, `children`, `directory`, `metadata`, `measure` … |
| `pair_compare.py` | Aggregate comparison of independently analyzed DLLs, without hook configurations. | `compare_inventories`, `write_comparison` |
| `pe_validation.py` | Read-only validation of the reference TOML against the chosen known PE file. | `PEImage`, `validate_reference` |
| `pipeline_control.py` | Run isolation, option dependencies and transparent completion reporting. | `missing_dependencies`, `reserve_results`, `successful`, `stage_record`, `completion` |
| `process_control.py` | Bounded external process execution with streaming logs and tree cleanup. | `external_environment`, `external_popen`, `stop_tree`, `stream_process` |
| `reference_audit.py` | TOML-aware BSim matching, review-only CSV export (never a hook configuration). | `parse_reference`, `build_reference_audit` |

## Алгоритмы — `app/analysis/`

| Модуль | Назначение (по исходнику) | Публичные классы / функции (выборка) |
|---|---|---|
| `__init__.py` | DLL Analyzer package. | — |
| `adaptive_candidates.py` | v0.10.4: conservative candidates when a uniform local RVA shift is unavailable. Not an independent proof: VT / BSim and shape are correlated. The diagnostic reports alternatives and never silently overwrites the existing | `evaluate`, `write_adaptive`, `run_adaptive_review` |
| `argument_flow_call_audit.py` | v0.12.5: bounded P-code taint and direct CALL-site observational audit. No complete interprocedural equivalence, indirect-call completeness, or RVA approval is inferred. SHA-bound read-only exports. Only matches previous | `select_flow_requests`, `validate_snapshot`, `export_or_load`, `build_flow_audit`, `write_flow_reports` |
| `auto_location.py` | v0.10.4: known-binary-specific, evidence-bound source location diagnostics. No function-name heuristics. Ghidra's start classification is not ground truth: a disassembly fallthrough from a preceding *different* function  | `registry_path`, `old_registry_path`, `load_cached_overrides`, `persist_manual_overrides`, `infer_locations`, `write_location_review`, `run_auto_location` |
| `automatic_recovery.py` | v0.11.0 — bounded automatic RVA candidate discovery, decision and proxy validation. No manual candidate choice; never writes TOML. Crucially, a *selected* candidate is NOT described as semantically verified. Provisional  | `load_reports`, `resolve_inventories`, `discover`, `evaluate`, `write_reports`, `run_automatic_recovery`, `compare_external_reference` |
| `call_xref.py` | v0.9.6 read-only function XREF neighborhood review. New Ghidra exports are content addressed; original results and ranks are left intact. VT-derived, one-to-one exact-match pairs are *unverified reference anchors*, not p | `prepare_selected_xrefs`, `load_vt_anchors`, `compare_xrefs`, `build_xref_review`, `write_xref_review`, `run_xref_review` |
| `caller_first.py` | v0.13.0 caller-first RVA candidate recovery. Exact caller-site correspondence is additional static evidence, not semantic proof. No TOML writes; indirect dispatch excluded from this channel. All binary and script cache e | `vt_unique_pairs`, `verify_records`, `export_or_load`, `source_requests`, `target_caller_requests`, `caller_matches`, `audit` … |
| `candidate_engine.py` | v0.9.4 diagnostic candidate union and contrastive ranking. This is NOT ground truth, an address relocation API, or a confidence model. Never writes to the binaries or the user's TOML. All old candidates survive. | `evidence_digest`, `build_matching_review`, `write_matching_review` |
| `comparison_evidence.py` | DLL Analyzer v0.8.1: contrastive function matching diagnostics. Candidate RVAs are *not* verified function equivalents, ABI guarantees, or hook addresses. An interior reference pointer is never transferred by offset. | `build_evidence`, `write_evidence` |
| `context_diagnostics.py` | Contrastive evidence for candidate *review*, not automatic RVA relocation. String tokens and data-type tokens come from a Ghidra inventory, and contain hashes rather than raw string contents or global addresses. Referenc | `as_rva`, `reference_evidence`, `frequency_index`, `local_layout_evidence`, `rank_contrastive`, `rank_key`, `explain_difference` |
| `data_xref.py` | v0.9.7 read-only data references and potential function pointer arrays. Exports are keyed by exact binary, Ghidra build, exporter and selected RVAs. Candidate rankings are provisional diagnostics, never used to rewrite T | `prepare_selected_data`, `compare_data`, `build_data_review`, `write_data_review`, `run_data_review` |
| `deep_cfg.py` | v0.9.5 targeted read-only CFG review. Diagnostic rankings, not ground truth. Each export is keyed by binary SHA, Ghidra build, exporter code and ordered RVA set. A bad cache is never deleted or silently accepted. Origina | `normalized_rva`, `select_deep_targets`, `prepare_selected_export`, `compare_cfg`, `build_deep_review`, `write_deep_review`, `run_deep_review` |
| `deep_context_verify.py` | v0.10.12: targeted read-only decompiler context for structural RVA leads. A structural lead can be *corroborated* by non-position-based properties, including named external API calls, numeric field offsets, and literal t | `prepare_selection`, `validate_pcode_export`, `prepare_pcode_export`, `score_context`, `evaluate_context`, `write_context_review`, `run_deep_context` … |
| `deep_dataflow_matching.py` | v0.15.2 — three separately scored diagnostics, preserving ALL older reports. 1. VT-anchored ordered callsite argument + small-immediate profiles; 2. Whole-reachable-body, operation-specific P-code input-taint signatures; | `canonical_args`, `ordered_callsite_profile`, `operation_specific_pcode`, `wide_interface_table`, `build_report`, `write_reports`, `run` |
| `dispatch_resolver.py` | v0.15.8: an automatic, read-only Dispatch instruction-site resolver. Uses the same SHA-pair-bound VT and matching evidence as the ordinary Analyze Two DLLs action, plus narrow Ghidra instruction windows. Unlike generic i | `hx`, `ri`, `choose_dispatch`, `select_targets`, `reviewed_dispatch_choice`, `compare_windows`, `run` |
| `entry_argument_audit.py` | v0.12.4: conservative, SHA-verified entry-register audit for short tail transfers. A straight-line prefix can *observe* a read of the incoming R8/R9 register. It cannot establish that the read influences externally obser | `select_argument_requests`, `validate_snapshot`, `export_or_load`, `build_argument_audit`, `write_argument_reports` |
| `evidence_resolution.py` | v0.12.1 — evidence-aware, wrapper-aware RVA adjudication. This is NOT a proof of source-level semantic equivalence. It compares every observed rival, keeps uncertainty explicit, asks for selective Ghidra recovery of genu | `evaluate_resolution`, `write_resolution_reports` |
| `evidence_union.py` | v0.12.2 — immutable, SHA-verified union of targeted Ghidra evidence. A rerun must not discard a validated focused export made in an earlier run. Reports and decision statuses are not input evidence; only SHA-bound invent | `load_union` |
| `extended_rva_verification.py` | DLL Analyzer v0.15.4: targeted, read-only RVA verification ledger. Strictly distinguishes observed evidence, absent evidence and disproof. The report NEVER certifies semantic equivalence or writes TOML. The known binary  | `site_window_evidence`, `pair_windows`, `build_report`, `write_report`, `run` |
| `feature_validation.py` | Interpret reference RVAs using actual Ghidra function address sets. Function bodies can have gaps; do not infer containment from body_bytes alone. This is a read-only diagnostic mapping, NOT a relocation of interior poin | `locate_reference_rva`, `validate_inventory_features`, `alias_groups` |
| `focused_evidence.py` | v0.12.0 selective, read-only Ghidra evidence recovery. Focused snapshots are cached by DLL SHA, Ghidra build, script SHA and request list; they NEVER overwrite the original full inventory. A missing/partial snapshot is a | `merge_focused_inventory`, `export_focused` |
| `global_consistency.py` | v0.10.7: diagnostic layout evidence and global injective RVA assignment. This module never changes the accepted v0.10.6 proposals or a TOML file. A maximum-weight assignment is a *hypothesis*, not proof of equivalence. U | `evaluate`, `write_review`, `run_global_consistency` |
| `interface_owner_matching.py` | v0.15.3: ownership-oriented interface slot disambiguation + exact argument discrepancy audit. Independent of original matching decisions. This is static evidence, not ABI proof. Works offline on verified v0.15.2 data, wi | `windows_by_entry`, `distinct_anchor_pairs`, `examine_interface`, `build_report`, `write_report`, `run` |
| `interface_toml.py` | v0.15.9.1: wrapper-first, then full-run vtable selection and export. No inferred ABI/funcHash/fencepost and no automatic TOML mutation. A known, SHA-bound pair, verified old pointer slots, exact VT matches, and consensus | `parse_template`, `build_plan`, `write_plan`, `save_toml` |
| `interior_alignment.py` | v0.10.2: read-only instruction-boundary alignment diagnostics. The source RVA can lie *inside* a logical function even if Ghidra marks a function entry. Matching uses concrete instruction starts in local windows, not a c | `as_rva`, `select_interior_targets`, `validate_window_export`, `prepare_instruction_export`, `compare_interior_window`, `build_interior_review`, `write_interior_review` … |
| `joint_graph.py` | v0.10.6: graph-aware *diagnostic* reranking for ordinary RVA entries. Never turns a graph similarity into a verified address. Keep all previous proposals intact. Anchors come from stable local proposals only; unresolved  | `evaluate`, `write_review`, `run_joint_graph` |
| `local_alignment.py` | v0.10.0 local RVA alignment diagnostics. Read-only: VT 1:1 anchors -> local offset estimates -> review of *all* union candidates. Never rewrites TOML, never declares function equivalence proven. VT holdout reports intern | `hx`, `rv`, `make_anchors`, `AlignmentModel`, `build_segments`, `analyze_matching`, `vt_holdout_diagnostics` … |
| `multi_method_recovery.py` | DLL Analyzer v0.15.0 integrated, read-only five-way experimental RVA recovery. All five independent methods consume the SAME immutable input snapshot, not one another's ranked choices. Their observations remain unapprove | `rva`, `hx`, `read_json`, `csv_rows`, `finite`, `integer`, `pair_identity` … |
| `owner_flow_verify.py` | v0.10.15.1: corrected, bounded owner-flow diagnostics. This experiment compares all source owners against all target owners observed across the selected table set BEFORE considering which table each uses. Target owner ca | `norm`, `owner_requests`, `request_text`, `validate_owner_flow_export`, `prepare_owner_flow_export`, `overlap`, `evidence_score` … |
| `owner_recovery.py` | DLL Analyzer v0.10.14: recover static-table owners without table-derived identity. This module is strictly diagnostic. It never assumes that two table arrays are identical, never promotes a source-to-target function matc | `norm`, `build_inventory_index`, `recover_owner_mappings`, `compare_recovered_tables`, `write_owner_report`, `rerun_owner_recovery`, `run_owner_recovery_in_process` |
| `positional_verification.py` | v0.10.10: held-out, position-preserving pointer-run analysis (read-only). Input: completed v0.10.9 HF2 report, including actual observed run pairs and per-method VT / globally-unique semantic-hash relationships. No new G | `evaluate_positional`, `write_positional_report`, `run_positional_report` |
| `provenance_matching.py` | v0.15.1: three independent *new* discriminators over read-only Ghidra data. Never changes the existing v0.15.0 experimental outputs or the original TOML. Scores are observational only. A missing Ghidra pointer/xref/dataf | `call_argument_provenance`, `whole_cfg_pcode`, `interface_pointer_neighborhood`, `compare_one`, `build_report`, `write_reports`, `run` |
| `rva_challenge.py` | v0.11.1: evidence-level rival challenges and inventory-only masked controls. This is a second-stage conservative *automatic* verifier for selected RVAs. There is no human approval and no TOML writing. Every challenge con | `anchor_audit`, `blind_inventory_control`, `swapped_anchor_controls`, `evaluate_challenges`, `write_challenge_reports` |
| `short_call_targets.py` | v0.12.2 — SHA-validated, read-only Ghidra CALL target description. The fields do not establish function equivalence or rule out short rivals. In particular a Ghidra no-return attribute is only a fallible hint. | `select_call_requests`, `validate_snapshot`, `export_or_load`, `write_call_reports` |
| `short_transfer.py` | v0.12.3: auditable short-tail-transfer investigation, never RVA approval. The machine mnemonic, Ghidra's flow label, and actual redirection are separate observations. An x86 JMP that Ghidra labels CALL_TERMINATOR is stil | `select_transfer_requests`, `flow_from_mnemonic`, `validate_snapshot`, `export_or_load`, `build_transfer_audit`, `write_transfer_reports` |
| `short_wrapper.py` | v0.12.1 — SHA-bound short-function and tail-call investigation. A short function is NOT inherently a false RVA. The cached, read-only Ghidra snapshot describes how (or whether) control can leave its body. Direct-jump wra | `short_requests`, `validate_snapshot`, `export_or_load`, `write_wrapper_reports` |
| `strategy_fusion.py` | v0.14.0: candidate-level multi-strategy audit over *saved* RVA evidence. This is a deliberately conservative, read-only adjudicator. It routes all 17 unresolved groups to CALL / TABLE / CONTEXT strategies, audits *all* a | `load_inputs`, `candidate_evidence`, `analyze`, `write_reports`, `run_strategy_fusion` |
| `structural_recovery.py` | v0.10.5: conservative graph/context recovery for heavily rearranged binaries. The entire function inventory is searched when BSim/VT/sig return NO candidates. A result here is *only a ranked inspection lead*, never autom | `ri`, `hx`, `evaluate`, `write_review`, `run_structural_recovery` |
| `table_alignment.py` | v0.9.9 Hotfix 1: per-entry VT anchors, unique support and export auditing. No guessed address is written back to TOML, no confidence probability is emitted. | `select_table_targets`, `prepare_table_export`, `align_table_runs`, `build_table_review`, `write_table_review`, `run_table_review` |
| `table_crossvalidation.py` | v0.10.11: complete-source-run split-before-matching validation and competitor audit. Observations are derived from cached Ghidra pointer-run exports and complete function inventories. The source holdout partition is crea | `evaluate_crossvalidation`, `write_crossvalidation`, `run_crossvalidation`, `rerun_from_previous_results` |
| `table_family_verify.py` | v0.10.9 HF2: read-only, whole-pointer-run corroboration and reference coverage. Only examines *observed contiguous function-pointer runs* from the unchanged Ghidra ExportTableAlignment.java exporter. It does not assert t | `reconstruct_runs`, `fingerprint_index`, `compare_run_sequences`, `outside_run_diagnostics`, `evaluate_family`, `write_family_report`, `run_family_review` |
| `table_identity.py` | v0.10.9 Hotfix 1: pointer-run use-site corroboration (diagnostic). This does NOT recognise C++ vtables, prove method identity or modify a TOML. It separates exact pointer-slot references from the nearby-slot heuristic in | `number`, `sort_rva`, `slot_index`, `inspect_grouped_references`, `grouped_references`, `neighbor_alignment`, `compare_candidate` … |
| `table_structures.py` | v0.9.9 read-only grouping of inferred pointer arrays and repeated contexts. Consumes verified schema-2 Ghidra exports from table_alignment. Never labels an inferred pointer run as C++ vtable; no RTTI/type assertions and  | `build_structure_review`, `write_structure_review` |
| `table_usage_verify.py` | DLL Analyzer 0.10.13: non-destructive audit of static references to table arrays. Does not prove vtable identity, classify dynamic table registrations, validate an ABI, or automatically approve/emit an RVA. Relates indep | `rva`, `prepare_selection`, `validate_use_export`, `prepare_use_export`, `compare_table_pair`, `evaluate_usage`, `write_usage_report` … |
| `table_wide_rescue.py` | v0.10.11: independent SHA-256 cached targeted rescue of 128-slot-clipped runs. The old ExportTableAlignment.java and its cache remain UNCHANGED. Only incomplete target rows are re-exported by a new exporter with 512 slot | `reconstruct_wide_runs`, `validate_wide_jsonl`, `prepare_wide_export` |
| `usage_context.py` | v0.10.8: diagnostic use-site evidence for ordinary RVA candidates. Unlike code similarity, this gathers Ghidra references *to* a function and code references to its pointer-table slots / nearby table bases. No automatic  | `select_usage_groups`, `validate_usage_jsonl`, `prepare_usage_export`, `assess_use_sites`, `build_usage_review`, `write_usage_review`, `run_usage_review` |

## Мосты Ghidra — `app/ghidra/`

| Модуль | Назначение (по исходнику) | Публичные классы / функции (выборка) |
|---|---|---|
| `__init__.py` | DLL Analyzer package. | — |
| `abi_origin_export.py` | Targeted v0.15.7 Decompiler export from existing Ghidra projects. SHA-bound, read-only, only requested functions; decomp failures are evidence, not implicit exclusions. All experiment output lives in experimental_v157*. | `script_file`, `request_sets`, `load_saved`, `run_export` |
| `auto_bsim.py` | Automatic BSim H2 cache, generated once per target binary, queried per source pair. This is a read-only similarity diagnostic: no addresses are applied and no TOML is modified. On partial failures, keep artifacts for ins | `find_bsim`, `prepare_auto_bsim` |
| `bsim_bridge.py` | Strictly identified BSim evidence for the two-binary diagnostic report. No BSim score is interpreted as probability or allowed to change an RVA/ABI. | `load_bsim_json`, `annotate_bsim`, `load_selected_bsim_json` |
| `deep_dataflow_export.py` | v0.15.2 read-only additional targeted Ghidra export, separate from v0.15.0. Uses v0.15.0 request sets and strict SHA256-based projects. Never writes to v150_data, existing analysis_cache inventory files, or original TOML | `script_file`, `validate`, `load_saved`, `export_one`, `run_export` |
| `extended_owner_export.py` | v0.15.4 targeted Ghidra interface-owner evidence; strict SHA and bounded replay. | `request_sets`, `script_file`, `load_saved`, `run_export` |
| `external_bsim.py` | Headless BSim engine for an existing Ghidra database; CLI retained. | `resource_dir`, `find_headless`, `sha256`, `app_base_dir`, `get_project_cache`, `query_fingerprint`, `execute_ghidra` … |
| `interface_owner_export.py` | v0.15.3 targeted Ghidra interface-owner evidence; strict SHA and bounded replay. | `request_sets`, `script_file`, `load_saved`, `run_export` |
| `provenance_export.py` | v0.15.1 read-only additional targeted Ghidra export, separate from v0.15.0. Uses v0.15.0 request sets and strict SHA256-based projects. Never writes to v150_data, existing analysis_cache inventory files, or original TOML | `script_file`, `validate`, `load_saved`, `export_one`, `run_export` |
| `recovery_feature_export.py` | Read-only SHA-bound Ghidra shared export for the five v0.15.0 analyzers. | `atomic_json`, `script_dir`, `request_sets`, `export_side`, `run_export` |
| `targeted_decompiler_export.py` | Targeted v0.15.6 Decompiler export from existing Ghidra projects. SHA-bound, read-only, only requested functions; decomp failures are evidence, not implicit exclusions. All experiment output lives in experimental_v156*. | `script_file`, `request_sets`, `load_saved`, `run_export` |
| `vt_bridge.py` | Version Tracking evidence bridge (v0.9). Only accepts CSVs exported by ExportVersionTrackingReview.java. Requires matching per-binary MD5, uses original function-entry RVAs, keeps VT scores per correlator, and never crea | `md5_file`, `load_vt_csv`, `annotate_vt`, `annotate_global_conflicts` |
| `vt_cache.py` | Optional, persistent pair-specific VT export (experimental headless integration). A separate VT project is built once. Existing per-binary Ghidra projects remain unchanged. Never edits the original binaries/TOML and neve | `cache_paths`, `prepare_vt` |

## Отчёты и экспорт — `app/reports/`

| Модуль | Назначение (по исходнику) | Публичные классы / функции (выборка) |
|---|---|---|
| `__init__.py` | DLL Analyzer package. | — |
| `pattern_export.py` | Automatic output placement; the original plan exporters remain unchanged. | `destination`, `output_files`, `validate_destination`, `save_pattern` |
| `report.py` | Conservative reports about candidate matches from an existing H2 BSim database. | `save_csv`, `build_reports`, `selftest` |
| `report_layout.py` | Versioned report layout. Only explicitly marked result roots are routed. Ordinary paths (including cache, user inputs and legacy flat runs) stay ordinary pathlib paths. No files are moved and no global pathlib monkeypatc | `group_for`, `initialize_layout`, `report_root` |
| `result_storage.py` | Run-directory allocation and read-only selection of historical reports. | `allocate_run`, `read_object`, `result_state`, `select_run`, `historical_inputs`, `history_availability`, `verify_history` … |
| `review_dashboard.py` | Review model and CSV writer, independent of GUI. | `load_review`, `classify_item`, `summary_rows`, `write_review_csv` |
| `rva_export.py` | v0.10.3: explicitly approved, provenance-checked RVA/TOML export. Only proposal/review code, not a proof of semantic equivalence. A target signature is copied byte-for-byte from the selected target binary (retaining wild | `make_review`, `write_preview`, `approval_document`, `save_approvals`, `export_approved_toml` |
| `rva_final.py` | v0.15.8: pair-bound proposal ledger and opt-in full TOML export. The plan uses only the most recent, SHA-bound available outputs. It NEVER silently mixes source and target RVA. A valid full TOML requires ALL rows, verifi | `build_plan`, `format_full_export_confirmation`, `write_plan`, `save_full_toml` |

## Диагностика — `app/diagnostics/`

| Модуль | Назначение (по исходнику) | Публичные классы / функции (выборка) |
|---|---|---|
| `__init__.py` | DLL Analyzer package. | — |
| `abi_origin_audit.py` | v0.15.7: read-only source-role challenge + inferred ABI/caller witness audit. This module intentionally does not make 'verified RVA' claims from strings or compiler-inferred signatures. Every recorded observation is tied | `literal_strings`, `parameter_tokens`, `destructor_markers`, `vtable_rva`, `decomp_status`, `fileexists_origin`, `witness_counts` … |
| `data_quality.py` | Compare data-reference decisions only against independently known test addresses. | `evaluate_data_quality`, `save_data_quality` |
| `decompiler_audit.py` | v0.15.6 independently inspect seven controversial RVA groups. Four analyses run without reading each other's results. The saved Ghidra pseudocode/P-code is optional but its absence stays explicit. Never TOML. | `run_all` |
| `decompiler_audit_common.py` | Independent v0.15.6 decompiler review primitives. All context comes from the same SHA-validated pair. No module consumes another module's predictions, and decompiler text/metrics never imply proof of identity. | `compare_decomp`, `checked_source`, `checked_target`, `module_doc` |
| `decompiler_audit_fileexists.py` | Independent interface identity/decompilation audit: FileExists. | `run` |
| `decompiler_audit_flush.py` | Independent FlushToDisk decompiled control-flow, callsite and argument review. | `run` |
| `decompiler_audit_strong.py` | Independent side-effect/control-flow check for the three strongest leads. | `run` |
| `decompiler_audit_tickets.py` | Independent ticket interface slot and decompiler audit. | `run` |
| `deep_quality.py` | Ground-truth-only v0.9.5 review: compare among *selected* exportable candidates. Never infer labels from Ghidra, BSim, VT, function names or score itself. | `matching_hash`, `evaluate_deep_quality`, `save_deep_quality` |
| `diagnostic_availability.py` | Non-mutating preflight for diagnostic actions. Runners retain final validation. | `exports`, `cached_digest`, `AvailabilityProbe`, `availability` |
| `diagnostic_launch.py` | Presentation-only grouping and isolated copies for manual report checks. | `combine_actions`, `mode_availability`, `copy_pair`, `overwrite_message` |
| `independent_rva_audit.py` | v0.15.5: run five independent RVA audits, with per-module failure isolation. One shared, SHA-validated immutable snapshot. Each module computes its own observations and must not rely on another module's result. No TOML w | `atomic_json`, `write_csv`, `run_all` |
| `independent_rva_audit_common.py` | Shared immutable input snapshot for five separately evaluated v0.15.5 modules. No method consumes another method's predictions; all evidence is read-only and bound to the same binary pair. Missing data is exposed, never  | `common_context`, `group_name`, `response`, `export_present`, `ordered_rivals` |
| `independent_rva_audit_fileexists.py` | Module 1: FileExists vtable owner-site evidence and competing candidates. | `compare_sites`, `best_windows`, `run` |
| `independent_rva_audit_flush.py` | Module 3: exact CALL-site argument contradiction ledger for FlushToDisk. | `run` |
| `independent_rva_audit_global.py` | Module 5: all-46 global RVA consistency audit. No inferred correctness. | `check_consistency`, `run` |
| `independent_rva_audit_strong.py` | Module 4: challenge strong candidates against all their known rivals. | `run` |
| `independent_rva_audit_tickets.py` | Module 2: exact vtable-position matches vs shifted, wrong-index alternatives. | `table_comparison`, `run` |
| `matching_quality.py` | Side-by-side baseline vs v0.9.4, ONLY using independently known truth. | `evaluate_matching_quality`, `save_matching_quality` |
| `quality_metrics.py` | Optional, independent-ground-truth assessment of diagnostic ranking. No proxy labels: the user must provide independently established target RVAs. Never infer correctness from BSim/VT scores, names, or address proximity. | `evaluate`, `save_quality`, `main` |
| `table_quality.py` | Ground-truth-only evaluation of v0.9.8 table results. Tied or insufficient table candidates are an explicit abstention, not a win. | `evaluate_table_quality`, `save_table_quality` |
| `xref_quality.py` | Independent-ground-truth-only v0.9.6 XREF quality. No proxy labels from VT. | `evaluate_xref_quality`, `save_xref_quality` |

## Qt и адаптеры — `app/ui/`

| Модуль | Назначение (по исходнику) | Публичные классы / функции (выборка) |
|---|---|---|
| `__init__.py` | DLL Analyzer package. | — |
| `qt_backend.py` | Qt-independent operation adapter for the unchanged v0.20.0.1 engine. | `import_settings`, `Job`, `Request`, `prepare_request`, `AnalysisOperation` |
| `qt_branding.py` | Application icon and Windows taskbar identity; no analysis dependencies. | `prepare_windows_identity`, `configure_application` |
| `qt_cache_page.py` | Qt cache page, with background inventory and shared operation lock. | `CacheModel`, `CachePage` |
| `qt_cache_tools.py` | Pure cache presentation and worker functions; destructive operation uses legacy validation. | `human`, `date`, `visible_entries`, `related_entries`, `validate_selection`, `delete_worker`, `details` |
| `qt_diagnostic_runners.py` | Headless diagnostic runners ported from analyzer_app.gui. Computation and completion statistics retained; GUI callbacks replaced by synchronous worker events. The outer DiagnosticOperation owns the operation gate and can | `DiagnosticFailure`, `run_action` |
| `qt_diagnostic_tools.py` | Diagnostic snapshots and gated operation lifecycle (no Qt dependency). | `configured_values`, `snapshot_values`, `scan`, `report_spec`, `DiagnosticOperation` |
| `qt_diagnostics_page.py` | Native diagnostic page, independent folder selection and worker-only preflight. | `DiagnosticsPage` |
| `qt_dialogs.py` | Shared Qt notifications. Explicit Russian actions, plain selectable text and safe defaults. | `center_window`, `exec_centered`, `install_translations`, `notify_sound`, `MessageText`, `QMessageBox` |
| `qt_export.py` | Qt-independent export orchestration using the original validated exporters. | `contexts`, `availability`, `ExportJob`, `ExportOperation` |
| `qt_local_map.py` | Qt rendering of the original signed local-displacement map and navigation. | `Value`, `Bar`, `Canvas`, `QtLocalMap` |
| `qt_log_tools.py` | Log classification shared by live and historical views. | `important`, `historical_records` |
| `qt_log_view.py` | Реализация указанных функций; см. исходник. | `LogView` |
| `qt_main.py` | RVATrace — Qt interface. | `MainWindow`, `main` |
| `qt_manual_export.py` | Native modal manual RVA review. The legacy validation/export functions own writes. | `run_write`, `confirm_paths`, `ManualExport`, `open_manual` |
| `qt_paths.py` | Reusable path entry; validation and normalization use the legacy helpers. | `PathEdit` |
| `qt_read_tasks.py` | Read-only preparation for Qt. No widget calls or mutable UI references. | `LatestRead`, `saved_summary`, `read_history`, `read_export` |
| `qt_report_capture.py` | Pure Python presentation recorder for mechanically ported legacy formatters. No Tk objects, callbacks to a GUI, or global monkeypatching. A recorder is local to one report worker. Selection callbacks are evaluated agains | `Node`, `Var`, `Label`, `Button`, `Notebook`, `Table`, `Text` … |
| `qt_report_data.py` | Read-only native report projections, preserving legacy columns and filters. No Qt dependency; projections and preflight can be regression tested headlessly. | `SavedReport`, `load_saved`, `val`, `get`, `ratio`, `join`, `common` … |
| `qt_report_extra_data.py` | Remaining native report types and their pure presentation snapshots. | `project_extra`, `manual_boundary` |
| `qt_report_extra_windows.py` | Native Qt page layouts for the remaining report projections. | `ExtraPage`, `add_pages` |
| `qt_report_formatters.py` | Generated pure presentation formatters from the 0.20.0.1 legacy viewers. Original columns, values and selection details retained. Recorder objects are not GUI widgets; no Tk interpreter is created. The Qt view consumes s | `project_automatic_window`, `project_wrapper_window`, `project_call_window`, `project_transfer_window`, `project_argument_window`, `project_argument_flow_window`, `caller_first_project` … |
| `qt_report_text_data.py` | Read-only native Qt projections of the eight legacy table/text reports. Each column, summary, caution and detail formatter follows its corresponding legacy dashboard. No GUI objects or file mutations are used here. | `TextDashboard`, `family_detail`, `family_project`, `global_detail`, `global_project`, `positional_detail`, `positional_project` … |
| `qt_report_windows.py` | Native Qt saved report windows; workers prepare immutable report snapshots. | `ReportModel`, `ReportTable`, `ReportText`, `ReportWindow`, `ReportLoader` |
| `qt_results_page.py` | Qt results browser with staged native report viewers. | `ResultsPage` |
| `qt_results_tools.py` | Read-only Qt results snapshots. The legacy report rules remain the authority. | `page_status`, `PairSnapshot`, `RunSnapshot`, `snapshot` |
| `qt_settings_tools.py` | Toolkit-independent settings, dependency preview and protected cache paths. | `reset_values`, `preview`, `algorithm_tip`, `protected_cache_paths`, `restored_rect` |
| `qt_theme.py` | Application-wide live theme, including already open independent windows. | `current_theme`, `color`, `refresh_button_icon`, `system_is_dark`, `make_palette`, `native_titlebar`, `ThemeManager` … |
| `qt_theme_data.py` | Shared presentation palette. Does not import Qt or any analysis modules. | `normalize_mode`, `effective_mode`, `icon_dir`, `stylesheet`, `dark_svg`, `graph_color` |
| `qt_widgets.py` | Shared Qt presentation widgets. No analysis or storage logic. | `VisiblePageStack`, `read_only_menu`, `ReadOnlyText`, `LocalLineEdit` |

## Общие правила UI — `app/ui/shared/`

| Модуль | Назначение (по исходнику) | Публичные классы / функции (выборка) |
|---|---|---|
| `__init__.py` | DLL Analyzer package. | — |
| `algorithm_settings.py` | Presentation metadata and conservative previews of configured dependencies. | `blocked_options`, `reliability_warning` |
| `analysis_preflight.py` | Read-only preflight and presentation helpers. No cache writers or external tools. | `path_issues`, `inspect_cache`, `drop_path` |
| `diagnostic_inputs.py` | Shared diagnostic input snapshots. | `diagnostic_values`, `frozen_context` |
| `display_text.py` | Presentation-only cleanup. Never use for report names or stored records. | `display_text`, `display_stage`, `display_log` |
| `local_alignment_chart.py` | Toolkit-independent graph math and rendering protocol used by Qt. | `signed_hex`, `number`, `Segment`, `parse_segments`, `Axis`, `LocalMap` |
| `notification_messages.py` | Shared notification messages and OS sound. | `play_notification_sound`, `export_completion_notice` |
| `path_validation.py` | Shared path resolution and validation, independent of GUI. | `clean_path`, `resolve_path`, `validate_drop` |
| `preferences.py` | Versioned, allow-listed GUI preferences, separate from analysis results. | `preferences_path`, `load_preferences`, `save_preferences` |
| `report_presentation.py` | Pure report captions and metrics. | `pair_caption`, `report_metrics` |
| `report_table_tools.py` | Pure table sorting and TSV serialization. | `sort_key`, `tsv` |
| `result_summary.py` | Presentation helpers only. Export validation remains in the original exporters. | `read_summary`, `export_availability`, `summary_text` |
| `saved_results.py` | Shared saved-result selection, metadata and availability. | `detect_run`, `pair_description`, `ReportSpec`, `report_availability` |
| `ui_catalog.py` | Stable UI vocabulary. Keys are existing report paths and algorithm/action IDs; never rename stored data. | `algorithm_name`, `report_name`, `algorithm_reports`, `report_tip`, `diagnostic_name`, `diagnostic_tip`, `report_category` … |
| `window_geometry.py` | Pure window placement geometry. | `parse_geometry`, `format_geometry`, `fit_window`, `centered_rect` |

## Ресурсы и компоненты — `app/ui/qt_ui/`

| Модуль | Назначение (по исходнику) | Публичные классы / функции (выборка) |
|---|---|---|
| `__init__.py` | Инициализация пакета. | — |
| `components.py` | Reusable Qt widgets and layout helpers. | `button`, `label`, `column`, `row`, `card`, `scroll_page`, `mode_picker` … |

## Скрипты Ghidra

Скрипты запускаются из Headless; аргументы задаёт соответствующий Python-мост. Не переименовывайте файлы и не изменяйте форматы без проверки потребителей и кэша. В таблице — реальное начало комментария и Python-модули, где встречается имя файла (статические ссылки; динамические вызовы могут отсутствовать).

| Скрипт | Описание из заголовка | Ссылки в коде |
|---|---|---|
| `ExportAbiAndOriginV157.java` | DLL Analyzer v0.15.7: read-only source-role/ABI/caller witnesses. | `app/ghidra/abi_origin_export.py` |
| `ExportArgumentFlowCalls.java` | DLL Analyzer v0.12.5: read-only bounded P-code taint and direct-call-site observations. Not interprocedural equivalence. Indirect calls and paths beyond first transfer are unknown. | `app/analysis/argument_flow_call_audit.py` |
| `ExportCallerFirstEvidence.java` | DLL Analyzer v0.13.0: SHA-bound, read-only caller/callsite extraction. | `app/analysis/caller_first.py` |
| `ExportEntryArgumentUse.java` | v0.12.4 — read-only x64 entry-register prefix usage (not semantic equivalence). Captures P-code reads-before-writes for R8/R9 in the straight-line entry prefix. Absence of observations MUST  | `app/analysis/entry_argument_audit.py` |
| `ExportExperimentalDeepV152.java` | DLL Analyzer v0.15.2 — read-only whole-CFG register provenance and pointer-slot neighbors. | `app/ghidra/deep_dataflow_export.py` |
| `ExportExperimentalFeatures.java` | DLL Analyzer v0.15.0 — read-only shared experimental call/P-code evidence. | `app/ghidra/recovery_feature_export.py` |
| `ExportExperimentalProvenanceV151.java` | DLL Analyzer v0.15.1 — read-only whole-CFG register provenance and pointer-slot neighbors. | `app/ghidra/provenance_export.py` |
| `ExportFunctionInventory.java` | DLL Analyzer v0.8.1 — read-only inventory; reference features appended to schema 2. Script output is JSONL; fields from v0.6 are retained for backwards compatibility. | `app/core/cache_engine.py`, `app/ui/shared/analysis_preflight.py` |
| `ExportInstructionWindows.java` | DLL Analyzer v0.10.4: instruction windows and conservative split-boundary inspection. -postScript ExportInstructionWindows.java <output.jsonl> <selected_rvas.txt> | `app/analysis/interior_alignment.py` |
| `ExportInterfaceOwnerV153.java` | DLL Analyzer v0.15.3: bounded read-only interface-pointer and owner-reference probe. | `app/ghidra/interface_owner_export.py` |
| `ExportInterfaceOwnerV154.java` | DLL Analyzer v0.15.4: bounded read-only interface-pointer and owner-reference probe. | `app/ghidra/extended_owner_export.py` |
| `ExportOwnerFlow.java` | DLL Analyzer v0.10.15: targeted table-owner code/P-code context. Usage: -postScript ExportOwnerFlow.java <output.jsonl> <requests.txt> Request line: 0xOWNER_RVA\|0xSITE_RVA,0xSITE_RVA No tabl | `app/analysis/owner_flow_verify.py` |
| `ExportPcodeContext.java` | DLL Analyzer v0.10.12: targeted read-only decompiler and table-use evidence. Usage: -postScript ExportPcodeContext.java <output.jsonl> <requests.txt> Input line: 0xFUNCTION_RVA\|0xTABLE_START | `app/analysis/deep_context_verify.py` |
| `ExportRvaFocusedEvidence.java` | DLL Analyzer v0.8.1 — read-only inventory; reference features appended to schema 2. Script output is JSONL; fields from v0.6 are retained for backwards compatibility. | `app/analysis/focused_evidence.py`, `app/analysis/evidence_union.py` |
| `ExportSelectedCFG.java` | DLL Analyzer v0.9.5: read-only, targeted function / basic-block export. Run on an already analyzed cached project via -process -noanalysis -readOnly. Script args: <output.jsonl> <rvas.txt>. | `app/analysis/deep_cfg.py` |
| `ExportSelectedDataXrefs.java` | DLL Analyzer v0.9.7. Read-only targeted data references and pointer-array evidence. Headless: -postScript ExportSelectedDataXrefs.java <output.jsonl> <rvas.txt> | `app/analysis/data_xref.py` |
| `ExportSelectedXrefs.java` | DLL Analyzer v0.9.6: read-only incoming/outgoing function call neighborhood. Ghidra 12.1.x Headless: -process <program> -postScript ExportSelectedXrefs.java <out.jsonl> <rvas.txt> -noanalysi | `app/analysis/call_xref.py` |
| `ExportShortCallTargets.java` | v0.12.2 — read-only, targeted CALL-site investigation in short functions. This is descriptive only: Ghidra's no-return and function boundaries are hints. | `app/analysis/short_call_targets.py` |
| `ExportShortTransferFlow.java` | v0.12.3 — read-only selected x86/x64 tail-transfer/operand evidence. Instruction mnemonic takes precedence over Ghidra CALL_TERMINATOR for JMP. | `app/analysis/short_transfer.py` |
| `ExportShortWrapperSemantics.java` | v0.12.1 — inspect short functions and their explicit control-flow exits. Read-only selected-function Ghidra post-script; never rewrites program bytes. | `app/analysis/short_wrapper.py` |
| `ExportTableAlignment.java` | DLL Analyzer v0.9.8. Read-only contiguous pointer runs and data references. Headless: -postScript ExportTableAlignment.java <output.jsonl> <rvas.txt> | `app/analysis/table_wide_rescue.py`, `app/analysis/table_alignment.py`, `app/analysis/table_family_verify.py` |
| `ExportTableAlignmentWide.java` | DLL Analyzer v0.10.11. Targeted WIDE pointer-run rescue. Read-only. Headless: -postScript ExportTableAlignment.java <output.jsonl> <rvas.txt> | `app/analysis/table_wide_rescue.py` |
| `ExportTableUseContext.java` | DLL Analyzer v0.10.13: read-only, bounded static references to pointer tables. Usage: -postScript ExportTableUseContext.java <output.jsonl> <requests.txt> Request: 0xTABLE_START\|SLOT_COUNT ( | `app/analysis/table_usage_verify.py`, `app/analysis/owner_flow_verify.py` |
| `ExportTargetedDecompilerV156.java` | DLL Analyzer v0.15.6: bounded, read-only targeted decompiler evidence. Request line: 0xFUNCTION_RVA\|0xSITE_RVA,0xSITE_RVA | `app/ghidra/targeted_decompiler_export.py` |
| `ExportUsageSites.java` | DLL Analyzer v0.10.8: use sites of function entry and pointer-table slots. Ghidra 12.1.x: -postScript ExportUsageSites.java <out.jsonl> <requests.txt> Input: one line per function: 0xRVA\|0xS | `app/analysis/usage_context.py`, `app/analysis/table_identity.py` |
| `ExportVersionTrackingReview.java` | Export independent Ghidra Version Tracking correlator matches as a CSV diagnostic. GUI or headless via -process <known_project_name> -postScript. Programs must be in the *same* open Ghidra p | `app/ghidra/vt_cache.py`, `app/ghidra/vt_bridge.py`, `app/ui/shared/analysis_preflight.py` |
| `QueryBSimInventory.py` | Ghidra Headless / Jython 2.7. Read-only analysis; no changes to the binaries or BSim DB. Arguments: <output_json> <database_mv_db> [min_similarity] [max_per_function] | `app/ghidra/bsim_bridge.py`, `app/ghidra/external_bsim.py` |
| `QueryBSimSelected.py` | Read-only targeted BSim query. Source: known analyzed DLL; H2 database: target DLL. Args: <output_json> <target_db.mv.db> <source_rvas_json> <target_image_base_hex> <target_md5> [sim] [maxhi | `app/ghidra/auto_bsim.py`, `app/ui/shared/analysis_preflight.py` |
