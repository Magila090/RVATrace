"""Headless diagnostic runners ported from analyzer_app.gui. Computation and
completion statistics retained; GUI callbacks replaced by synchronous worker events.
The outer DiagnosticOperation owns the operation gate and cancellation context.
"""
import json, traceback
from pathlib import Path
from types import SimpleNamespace
from app.core.analyzer_app import (build_reference_audit, load_vt_csv, md5_file, annotate_vt,
    annotate_global_conflicts, write_evidence, run_positional_report, rerun_from_previous_results,
    rerun_deep_from_previous_results, rerun_table_usage_from_previous_results,
    rerun_owner_recovery, rerun_owner_flow, rescore_owner_flow_from_cache,
    run_automatic_recovery, display_text, report_root, inspect_cache)
from app.ui.shared.diagnostic_inputs import frozen_context

class DiagnosticFailure(Exception): pass

def run_action(key, values, post, truth_file_input=''):
    result = {}
    root = None
    def action_context(pair=None): return pair
    def busy(value): pass  # Gate and lifecycle owned by the outer operation.
    def ui_call(fn): fn()  # No Tk/Qt calls in worker.
    def start_diagnostic_worker(fn, note=None): fn()
    def fail(title, message, **_): raise DiagnosticFailure(str(title)+': '+str(message))
    dialogs = SimpleNamespace(showerror=fail, showwarning=fail)
    def diagnostic_complete(folder, filename, details='', status=None):
        result.update(folder=str(folder), filename=filename, details=str(details), status=status)
    def finish(summary=None,error=None,context=None):
        if error: raise DiagnosticFailure(error)
        diagnostic_complete(values['out'],'toml_audit.json',str(summary))
    def offline_audit(pair=None):
        inputs = action_context(pair)
        if inputs is None:
            return
        path = inputs['json'].get().strip()
        toml = inputs['toml'].get().strip()
        out = inputs['out'].get().strip()
        if not (path and toml and out):
            dialogs.showwarning('Не заполнено', 'Укажи готовый BSim JSON, TOML и папку результатов.')
            return
        busy(True)
        post('Проверяю сохранённый BSim JSON без Ghidra...')
    
        def worker():
            try:
                summary = build_reference_audit(path, toml, out)
                finish(summary=summary, context=inputs)
            except Exception as e:
                post(traceback.format_exc())
                finish(error=str(e), context=inputs)
        start_diagnostic_worker(worker)

    def offline_vt_review(pair=None):
        inputs = action_context(pair)
        if inputs is None:
            return
        vt_csv = inputs['vt'].get().strip()
        known = inputs['known'].get().strip()
        target = inputs['target'].get().strip()
        out = inputs['out'].get().strip()
        previous = report_root(out) / 'evidence_report.json'
        if not all((vt_csv, known, target, out)) or not previous.is_file():
            dialogs.showwarning('Недостаточно данных', 'Укажи обе DLL, VT CSV и папку с предыдущим evidence_report.json.')
            return
        busy(True)
        post('Сверяю VT с прежним отчётом без повторного анализа Ghidra...')
    
        def worker():
            try:
                evidence = json.loads(previous.read_text(encoding='utf-8'))
                maps, metrics = load_vt_csv(vt_csv, md5_file(known), md5_file(target))
                annotate_vt(evidence, maps, metrics)
                vt_out = report_root(out) / 'vt_review'
                annotate_global_conflicts(evidence)
                write_evidence(vt_out / 'evidence_report.json', vt_out / 'evidence_report.csv', evidence)
                post('Проверка готова: ' + str(vt_out))
    
                def complete():
                    busy(False)
                    diagnostic_complete(out, 'vt_review/evidence_report.json', 'Сверка с VT завершена: ' + str(vt_out))
                ui_call(complete)
            except Exception as exc:
                post(traceback.format_exc())
                finish(error=str(exc), context=inputs)
        start_diagnostic_worker(worker)

    def review_quality(pair=None):
        inputs = action_context(pair)
        if inputs is None:
            return
        from app.diagnostics.quality_metrics import save_quality
        out = report_root(inputs['out'].get().strip()).expanduser()
        evidence_file = out / 'evidence_report.json'
        if not evidence_file.is_file():
            dialogs.showwarning('Нет отчёта', 'Сначала создай evidence_report.json в папке результатов.')
            return
        truth_file = truth_file_input
        if not truth_file:
            return
        try:
            stats = save_quality(evidence_file, truth_file, out / 'quality_review')
            matching_file = out / 'matching_review.json'
            extra = ''
            if matching_file.is_file():
                from app.diagnostics.matching_quality import save_matching_quality
                comparison = save_matching_quality(evidence_file, matching_file, truth_file, out / 'quality_review')
                extra = '\nСопоставление Top-1: было {}, стало {}. Top-3: было {}, стало {}.'.format(comparison['baseline']['top1_correct'], comparison['v094']['top1_correct'], comparison['baseline']['top3_correct'], comparison['v094']['top3_correct'])
            deep_file = out / 'deep_review.json'
            if deep_file.is_file() and matching_file.is_file():
                from app.diagnostics.deep_quality import save_deep_quality
                dq = save_deep_quality(matching_file, deep_file, truth_file, out / 'quality_review')
                extra += '\nCFG: проверено {} сопоставимых случаев, Top-1 было {}, стало {}.'.format(dq['comparable_cases'], dq['prior_top1_correct_on_comparable'], dq['deep_top1_correct_on_comparable'])
            xref_file = out / 'xref_review.json'
            if xref_file.is_file() and matching_file.is_file():
                from app.diagnostics.xref_quality import save_xref_quality
                xq = save_xref_quality(matching_file, xref_file, truth_file, out / 'quality_review')
                extra += '\nXREF: проверено {} сопоставимых случаев, Top-1 было {}, стало {}.'.format(xq['comparable_cases'], xq['prior_top1_correct_on_comparable'], xq['xref_top1_correct_on_comparable'])
            data_file = out / 'data_review.json'
            if data_file.is_file() and matching_file.is_file():
                from app.diagnostics.data_quality import save_data_quality
                ds = save_data_quality(matching_file, data_file, truth_file, out / 'quality_review')
                extra += '\nData XREF: проверено {} сопоставимых случаев, Top-1 было {}, стало {}.'.format(ds['comparable_cases'], ds['prior_top1_correct_on_comparable'], ds['data_top1_correct_on_comparable'])
            table_file = out / 'table_review.json'
            if table_file.is_file() and matching_file.is_file():
                from app.diagnostics.table_quality import save_table_quality
                tq = save_table_quality(matching_file, table_file, truth_file, out / 'quality_review')
                extra += '\nТаблицы: независимых примеров {}, лидеров {}, ничьих/отказов {}; Top-1 на проверяемом подмножестве: было {}, стало {}.'.format(tq['cases'], tq['leader_cases'], tq['abstentions'], tq['baseline_top1_correct_on_leader_subset'], tq['table_top1_correct_on_leader_subset'])
        except Exception as exc:
            dialogs.showerror('Проверка качества', str(exc), parent=root)
            return
        diagnostic_complete(inputs['out'].get(), 'quality_review/quality_metrics.json', 'Проверено: {}. Правильных первых кандидатов: {}.\n{}'.format(stats['cases_evaluated'], stats['top1_correct'], extra))

    def recalc_positional_offline(pair=None):
        inputs = action_context(pair)
        if inputs is None:
            return
        folder = report_root(inputs['out'].get().strip())
        prior = folder / 'table_family_review.json'
        if not prior.is_file():
            dialogs.showwarning('Не найден отчёт', 'Укажи папку результатов Hotfix 2, в которой есть table_family_review.json.', parent=root)
            return
        try:
            old = json.loads(prior.read_text(encoding='utf-8'))
            summary_file = folder / 'analysis_summary.json'
            if summary_file.is_file():
                summary = json.loads(summary_file.read_text(encoding='utf-8'))
                if old.get('pair_identity') != {'known_sha256': summary['known']['sha256'], 'target_sha256': summary['target']['sha256']}:
                    raise ValueError('SHA-256 пары в table_family_review.json и analysis_summary.json не совпадают')
            result = run_positional_report(folder)
            diagnostic_complete(inputs['out'].get(), 'positional_review.json', 'Групп: {}  Кандидатов: {}  Структурных лидеров для проверки: {}.\nНикаких RVA в TOML не изменено.'.format(result['groups'], result['candidates'], result['review_leads']))
        except (OSError, ValueError, TypeError, KeyError) as exc:
            dialogs.showerror('Ошибка пересчёта', str(exc), parent=root)

    def recalc_crossvalidation(pair=None):
        inputs = action_context(pair)
        if inputs is None:
            return
        folder = report_root(inputs['out'].get().strip())
        if not (folder / 'analysis_summary.json').is_file():
            dialogs.showwarning('Нет исходного отчёта', display_text('Выбери папку результатов v0.10.10 с analysis_summary.json.'), parent=root)
            return
        ghidra = inputs['ghidra'].get().strip()
        if not ghidra:
            dialogs.showwarning('Не указан путь Ghidra', 'Укажи путь к установленной Ghidra для проверки fingerprint кэша.', parent=root)
            return
        busy(True)
        post('v0.10.11: пересчитываю из прежних проектов и кэшей. Если экспорт отсутствует, Ghidra его создаст.')
    
        def worker():
            try:
                result = rerun_from_previous_results(ghidra, folder, progress=post)
    
                def complete():
                    busy(False)
                    diagnostic_complete(inputs['out'].get(), 'table_crossvalidation_review.json', 'Групп: {}. Кандидатов: {}. Лидеров для проверки: {}.\nНикаких RVA в TOML не изменено.'.format(result['groups'], result['candidates'], result['review_leads']))
                ui_call(complete)
            except Exception as exc:
                post(traceback.format_exc())
                ui_call(lambda msg=str(exc): (busy(False), dialogs.showerror('Ошибка пересчёта', msg, parent=root)))
        start_diagnostic_worker(worker)

    def recalc_deep_context(pair=None):
        inputs = action_context(pair)
        if inputs is None:
            return
        folder = report_root(inputs['out'].get().strip())
        if not (folder / 'table_crossvalidation_review.json').is_file():
            dialogs.showwarning(display_text('Нет отчёта v0.10.11'), 'Выбери папку с table_crossvalidation_review.json и analysis_summary.json.', parent=root)
            return
        ghidra = inputs['ghidra'].get().strip()
        if not ghidra:
            dialogs.showwarning('Не указана Ghidra', 'Выбери путь Ghidra.', parent=root)
            return
        busy(True)
        post('v0.10.12: проверяю P-code выбранных функций и конкурентов; прежние кэши сохранены.')
    
        def worker():
            try:
                result = rerun_deep_from_previous_results(ghidra, folder, progress=post)
    
                def done():
                    busy(False)
                    diagnostic_complete(inputs['out'].get(), 'deep_context_review.json', 'Исследовано групп: {}. Функций новой DLL: {}.\nTOML не изменён.'.format(result['groups'], result['unique_target_functions']))
                ui_call(done)
            except Exception as exc:
                post(traceback.format_exc())
                ui_call(lambda msg=str(exc): (busy(False), dialogs.showerror(display_text('Ошибка v0.10.12'), msg, parent=root)))
        start_diagnostic_worker(worker)

    def recalc_table_usage(pair=None):
        inputs = action_context(pair)
        if inputs is None:
            return
        folder = report_root(inputs['out'].get().strip())
        if not (folder / 'table_crossvalidation_review.json').is_file():
            dialogs.showwarning(display_text('Нет данных v0.10.11'), 'Выбери старую папку результатов с table_crossvalidation_review.json.', parent=root)
            return
        ghidra = inputs['ghidra'].get().strip()
        if not ghidra:
            dialogs.showwarning('Не указана Ghidra', 'Выбери путь к Ghidra.', parent=root)
            return
        busy(True)
        post('v0.10.13: проверяю статические обращения к таблицам без полного анализа DLL.')
    
        def worker():
            try:
                result = rerun_table_usage_from_previous_results(ghidra, folder, progress=post)
    
                def finish_usage():
                    busy(False)
                    diagnostic_complete(inputs['out'].get(), 'table_usage_review.json', 'Проверено таблиц в новой DLL: {}. Пар таблиц: {}.\nНикаких RVA в TOML не изменено.'.format(result['tables_target'], result['table_pairs_tested']))
                ui_call(finish_usage)
            except Exception as exc:
                post(traceback.format_exc())
                ui_call(lambda msg=str(exc): (busy(False), dialogs.showerror(display_text('Ошибка v0.10.13'), msg, parent=root)))
        start_diagnostic_worker(worker)

    def recalc_owner_recovery(pair=None):
        inputs = action_context(pair)
        if inputs is None:
            return
        folder = report_root(inputs['out'].get().strip())
        if not (folder / 'table_usage_requests.json').is_file():
            dialogs.showwarning(display_text('Нет данных v0.10.13'), 'Выбери папку результатов с table_usage_requests.json и analysis_summary.json.', parent=root)
            return
        ghidra = inputs['ghidra'].get().strip()
        if not ghidra:
            dialogs.showwarning('Не указана Ghidra', 'Выбери путь к Ghidra.', parent=root)
            return
        busy(True)
        post('v0.10.14: сопоставляю владельцев таблиц по полным Ghidra-инвентарям...')
    
        def worker():
            try:
                result = rerun_owner_recovery(ghidra, folder, progress=post)
    
                def done():
                    busy(False)
                    diagnostic_complete(inputs['out'].get(), 'owner_recovery_review.json', 'Владельцев восстановлено: {} из {}. Новых без VT: {}.\nRVA и TOML не изменяются.'.format(result['recovered_owners'], result['unique_source_owners'], result['recovered_without_vt']))
                ui_call(done)
            except Exception as exc:
                post(traceback.format_exc())
                ui_call(lambda msg=str(exc): (busy(False), dialogs.showerror(display_text('Ошибка v0.10.14'), msg, parent=root)))
        start_diagnostic_worker(worker)

    def recalc_owner_flow(pair=None):
        inputs = action_context(pair)
        if inputs is None:
            return
        folder = report_root(inputs['out'].get().strip())
        if not (folder / 'table_usage_requests.json').is_file():
            dialogs.showwarning('Нет данных', 'Выбери прежнюю папку результатов с table_usage_requests.json.', parent=root)
            return
        ghidra = inputs['ghidra'].get().strip()
        if not ghidra:
            dialogs.showwarning('Нет Ghidra', 'Укажи путь к Ghidra.', parent=root)
            return
        busy(True)
        post('v0.10.15: анализирую двух владельцев и целевых конкурентов через P-code...')
    
        def worker():
            try:
                result = rerun_owner_flow(ghidra, folder, progress=post)
    
                def done():
                    busy(False)
                    diagnostic_complete(inputs['out'].get(), 'owner_flow_review.json', 'Исходных владельцев: {}. Целевых: {}. Лидеров по коду: {}.\nTOML и RVA не изменяются.'.format(result.get('source_owners'), result.get('target_owners'), result.get('owner_leads')))
                ui_call(done)
            except Exception as exc:
                post(traceback.format_exc())
                ui_call(lambda msg=str(exc): (busy(False), dialogs.showerror(display_text('Ошибка v0.10.15'), msg, parent=root)))
        start_diagnostic_worker(worker)

    def rescore_owner_flow(pair=None):
        inputs = action_context(pair)
        if inputs is None:
            return
        folder = report_root(inputs['out'].get().strip())
        required = ('analysis_summary.json', 'table_usage_requests.json', 'table_usage_review.json', 'owner_flow_review.json')
        if not all(((folder / f).is_file() for f in required)):
            dialogs.showwarning(display_text('Нет отчёта v0.10.15'), display_text('Выбери папку результатов v0.10.15 (181608), где есть owner_flow_review.json.'), parent=root)
            return
        busy(True)
        post('v0.10.15.1: пересчитываю владельцев из SHA-256 кэша без Ghidra...')
    
        def worker():
            try:
                result = rescore_owner_flow_from_cache(folder, progress=post)
    
                def done():
                    busy(False)
                    diagnostic_complete(inputs['out'].get(), 'owner_flow_recheck_review.json', 'Сравнимых пар владельцев: {}. Лидеров по коду: {}.\nСтарый отчёт v0.10.15 сохранён. TOML не меняется.'.format(result.get('comparable_owner_pairs'), result.get('owner_leads')))
                ui_call(done)
            except Exception as exc:
                post(traceback.format_exc())
                ui_call(lambda msg=str(exc): (busy(False), dialogs.showerror(display_text('Ошибка пересчёта v0.10.15.1'), msg, parent=root)))
        start_diagnostic_worker(worker)

    def offline_automatic_recovery(focused=False, wrappers=False, calls=False, transfers=False, arguments=False, flow=False, pair=None):
        inputs = action_context(pair)
        if inputs is None:
            return
        folder = report_root(inputs['out'].get().strip())
        if not all(((folder / f).is_file() for f in ('matching_review.json', 'adaptive_review.json', 'joint_graph_review.json'))):
            dialogs.showwarning('Не хватает отчётов', 'Выбери старую папку результатов, где есть matching/adaptive/joint_graph JSON.', parent=root)
            return
        ghidra = inputs['ghidra'].get().strip() if focused or wrappers or calls or transfers or arguments or flow else None
        if (focused or wrappers or calls or transfers or arguments or flow) and (not ghidra):
            dialogs.showwarning('Не указана Ghidra', 'Для адресного доэкспорта выбери папку Ghidra.', parent=root)
            return
        busy(True)
        cache_root = inputs['cache'].get().strip() or None
        stage = ' и поток аргументов/места вызова через Ghidra' if flow else ' и R8/R9 исходных и целевых функций через Ghidra' if arguments else ' и короткие обёртки через Ghidra' if wrappers else ' и JMP/операнды через Ghidra' if transfers else ' и неполные признаки через Ghidra' if focused else ' из кэша'
        post('v0.12.5: проверяю конкурентов{}...'.format(stage))
    
        def worker():
            try:
                result = run_automatic_recovery(folder, inventory_paths=(None, None), cache_root=cache_root, progress=post, focused_ghidra=ghidra if focused else None, wrapper_ghidra=ghidra if wrappers else None, call_ghidra=ghidra if calls else None, transfer_ghidra=ghidra if transfers else None, argument_ghidra=ghidra if arguments else None, flow_ghidra=ghidra if flow else None)
    
                def done():
                    busy(False)
                    diagnostic_complete(inputs['out'].get(), 'argument_flow_review.json' if flow else 'entry_argument_review.json' if arguments else 'short_transfer_review.json' if transfers else 'short_call_review.json' if calls else 'short_wrapper_review.json' if wrappers else 'automatic_recovery_review.json', 'Нерешённых групп: {}. Сильных гипотез v0.12.2: {}.\nИнвентари: {}. Всего конкурентов: {}.\nКоротких функций: {} ({}).\nОбъединённых RVA: {}. CALL: {} ({}).\nПроверок R8/R9: {}; возможных рисков: {}.\nПоток аргументов: {}; ненулевых прямых вызовов: {}.\nTOML и Dispatch не изменены.'.format(result['pending_groups'], result['v120_guarded_hypotheses'], result['inventory_mode'], result['v120_competitor_rows'], result['v121_short_wrapper_count'], result['v121_short_wrapper_export'], result['v122_union_rows'], result['v122_call_count'], result['v122_call_export'], result['v124_argument_comparisons'], result['v124_argument_risks'], result['v125_flow_comparisons'], result['v125_flow_nonzero_calls']))
                ui_call(done)
            except Exception as exc:
                post(traceback.format_exc())
                ui_call(lambda msg=str(exc): (busy(False), dialogs.showerror(display_text('Ошибка v0.12.5'), msg, parent=root)))
        start_diagnostic_worker(worker)

    def run_caller_first_gui(pair=None):
        inputs = action_context(pair)
        if inputs is None:
            return
        folder = report_root(inputs['out'].get().strip())
        cache = inputs['cache'].get().strip()
        ghidra = inputs['ghidra'].get().strip()
        if not (folder / 'automatic_recovery_review.json').is_file():
            dialogs.showwarning('Нужны старые результаты', 'Выбери папку с automatic_recovery_review.json и VT CSV.', parent=root)
            return
        if not cache or not ghidra:
            dialogs.showwarning('Нужны Ghidra и кэш', 'Укажи общий SHA-256 analysis_cache и Ghidra.', parent=root)
            return
        busy(True)
        post('v0.13.0: сопоставляю все 17 функций по соответствующим CALL...')
    
        def worker():
            try:
                from app.analysis.caller_first import run_caller_first
                result = run_caller_first(folder, cache_root=cache, ghidra_home=ghidra, progress=post)
    
                def done():
                    busy(False)
                    diagnostic_complete(inputs['out'].get(), 'caller_first_review.json', 'Нерешённых групп: {}. Новых защищённых гипотез по CALL: {}.\nИнвентари: {}. Пар уникальных VT-опор: {}.\nTOML и Dispatch не изменялись.'.format(result['pending_groups'], result['new_guarded_caller_hypotheses'], result['mode'], result['vt_unique_caller_pairs']))
                ui_call(done)
            except Exception as exc:
                post(traceback.format_exc())
                ui_call(lambda msg=str(exc): (busy(False), dialogs.showerror('Ошибка Caller-First', msg, parent=root)))
        start_diagnostic_worker(worker)

    def run_strategy_fusion_gui(pair=None):
        inputs = action_context(pair)
        if inputs is None:
            return
        folder = report_root(inputs['out'].get().strip())
        if not (folder / 'caller_first_review.json').is_file():
            dialogs.showwarning(display_text('Нужны результаты v0.13.0'), display_text('Скопируй папку результатов v0.13.0, содержащую caller_first_review.json, automatic_recovery_review.json, table_crossvalidation_review.json и evidence_resolution_all_rivals.csv. Полный анализ DLL не требуется.'), parent=root)
            return
        busy(True)
        post('v0.14.0: объединяю CALL, таблицы, код и все альтернативы (без Ghidra)...')
    
        def worker():
            try:
                from app.analysis.strategy_fusion import run_strategy_fusion
                result = run_strategy_fusion(folder)
    
                def done():
                    busy(False)
                    diagnostic_complete(inputs['out'].get(), 'strategy_fusion_review.json', 'Проверено групп: {pending_groups}; кандидатов: {candidate_rows}.\nГипотез CALL (ранее): {retained_caller}; CALL (новые): {new_multichannel_call}; табличных: {new_table_cohorts}.\nКоллизий: {global_collisions}; опасных замен слотов: {same_family_decoys_passing}.\nTOML не изменён. Это НЕ доказанная функциональная эквивалентность.'.format(**result))
                ui_call(done)
            except Exception as exc:
                post(traceback.format_exc())
                ui_call(lambda msg=str(exc): (busy(False), dialogs.showerror('Ошибка Strategy Fusion', msg, parent=root)))
        start_diagnostic_worker(worker)

    def experimental_v150_run(pair=None):
        inputs = action_context(pair)
        if inputs is None:
            return
        import threading, traceback
        from pathlib import Path
        folder = report_root(inputs['out'].get().strip())
        if not (folder / 'strategy_fusion_review.json').is_file():
            dialogs.showwarning(display_text('Нужны результаты v0.14.0'), display_text('Выбери скопированную папку с результатами v0.14.0.'), parent=root)
            return
        ghidra = inputs['ghidra'].get().strip()
        cache = inputs['cache'].get().strip()
        busy(True)
        None
        post('v0.15.0: исследую RVA пятью независимыми методами...')
    
        def worker():
            try:
                from app.analysis.multi_method_recovery import run as run_experiment
                from app.ghidra.recovery_feature_export import run_export
                feature_dir = None
                if ghidra and cache:
                    exported = run_export(folder, ghidra, cache, progress=post)
                    feature_dir = exported['data_dir']
                result = run_experiment(folder, features_dir=feature_dir)
    
                def success():
                    busy(False)
                    None
                    summary = result['summary']
                    diagnostic_complete(inputs['out'].get(), 'experimental_v150/experimental_v150_review.json', 'Нерешённых групп: {}; проверено кандидатов: {}.\nВыделенных статических наблюдений по методам: {}.\nTOML не изменён.'.format(summary['pending_groups'], summary['candidate_pairs'], str(summary['per_method'])))
                ui_call(success)
            except Exception as exc:
                post(traceback.format_exc())
                ui_call(lambda msg=str(exc): (busy(False), None, dialogs.showerror(display_text('v0.15.0 — ошибка'), msg, parent=root)))
        start_diagnostic_worker(worker)

    def experimental_v151_run(pair=None):
        inputs = action_context(pair)
        if inputs is None:
            return
        import threading, traceback
        from pathlib import Path
        folder = report_root(inputs['out'].get().strip())
        if not (folder / 'strategy_fusion_review.json').is_file():
            dialogs.showwarning('Нужны старые результаты', display_text('Выбери КОПИЮ папки результатов v0.15.0.'), parent=root)
            return
        ghidra = inputs['ghidra'].get().strip()
        cache = inputs['cache'].get().strip()
        busy(True)
        None
        post('v0.15.1: собираю новые данные по вызовам, P-code и таблицам...')
    
        def worker():
            try:
                from app.ghidra.provenance_export import run_export
                from app.analysis.provenance_matching import run as run_experiment
                path = None
                if ghidra and cache:
                    exported = run_export(folder, ghidra, cache, progress=post)
                    path = exported['folder']
                else:
                    path = str(folder / 'experimental_v151_data')
                outcome = run_experiment(folder, features_dir=path)
    
                def success():
                    busy(False)
                    None
                    summary = outcome['summary']
                    diagnostic_complete(inputs['out'].get(), 'experimental_v151/experimental_v151_review.json', 'Нерешённых функций: {}; конкурентов: {}.\nПроверки: {}.\nРезультаты сохранены отдельно. TOML не изменён.'.format(summary['pending_groups'], summary['candidate_pairs'], summary['strategies']))
                ui_call(success)
            except Exception as error:
                post(traceback.format_exc())
                ui_call(lambda msg=str(error): (busy(False), None, dialogs.showerror(display_text('Ошибка v0.15.1.1'), msg, parent=root)))
        start_diagnostic_worker(worker)

    def experimental_v152_run(pair=None):
        inputs = action_context(pair)
        if inputs is None:
            return
        from pathlib import Path
        import threading, traceback
        folder = report_root(inputs['out'].get().strip())
        if not (folder / 'strategy_fusion_review.json').is_file():
            dialogs.showwarning('Нужны прежние результаты', display_text('Выбери КОПИЮ папки результатов v0.15.1.1 с прежними JSON/CSV.'), parent=root)
            return
        ghidra = inputs['ghidra'].get().strip()
        cache = inputs['cache'].get().strip()
        busy(True)
        None
        post('v0.15.2: сопоставляю места CALL, P-code с операциями и расширенные таблицы...')
    
        def worker():
            try:
                from app.ghidra.deep_dataflow_export import run_export
                from app.analysis.deep_dataflow_matching import run as run_experiment
                data = None
                if ghidra and cache:
                    data = run_export(folder, ghidra, cache, progress=post)['folder']
                result = run_experiment(folder, features_dir=data)
    
                def done():
                    busy(False)
                    None
                    info = result['summary']
                    diagnostic_complete(inputs['out'].get(), 'experimental_v152/experimental_v152_review.json', 'Групп: {}; пар: {}.\nНовые данные Ghidra: {}.\nРезультаты: {}.\nTOML не менялся, автоматических утверждений нет.'.format(info['pending_groups'], info['candidate_pairs'], info['new_ghidra_export_available'], info['strategies']))
                ui_call(done)
            except Exception as ex:
                post(traceback.format_exc())
                ui_call(lambda msg=str(ex): (busy(False), None, dialogs.showerror(display_text('Ошибка v0.15.2'), msg, parent=root)))
        start_diagnostic_worker(worker)

    def experimental_v153_run(pair=None):
        inputs = action_context(pair)
        if inputs is None:
            return
        from pathlib import Path
        import threading, traceback
        folder = report_root(inputs['out'].get().strip())
        if not (folder / 'experimental_v152_data' / 'experimental_deep_v152_known.jsonl').is_file():
            dialogs.showwarning(display_text('Нужны результаты v0.15.2'), display_text('Выбери КОПИЮ папки результатов v0.15.2 с experimental_v152_data.'), parent=root)
            return
        ghidra = inputs['ghidra'].get().strip()
        cache = inputs['cache'].get().strip()
        busy(True)
        None
        post('v0.15.3: проверяю реальные слоты интерфейсов и различия аргументов CALL...')
    
        def worker():
            try:
                from app.analysis.interface_owner_matching import run as run_experiment
                data = None
                if ghidra and cache:
                    from app.ghidra.interface_owner_export import run_export
                    data = run_export(folder, ghidra, cache, progress=post)['folder']
                result = run_experiment(folder, features_dir=data)
    
                def done():
                    busy(False)
                    None
                    diagnostic_complete(inputs['out'].get(), 'experimental_v153/experimental_v153_review.json', 'Групп: {groups}, кандидатов: {candidate_pairs}.\nНовые owner-данные Ghidra: {owner_ghidra_export_present}.\nРазличающих табличных лидеров: {distinct_slot_leads}.\nАвтоматических подтверждений: 0, TOML не изменён.'.format(**result))
                ui_call(done)
            except Exception as exc:
                post(traceback.format_exc())
                ui_call(lambda msg=str(exc): (busy(False), None, dialogs.showerror(display_text('Ошибка v0.15.3'), msg, parent=root)))
        start_diagnostic_worker(worker)

    def experimental_v154_run(use_ghidra=False, pair=None):
        inputs = action_context(pair)
        if inputs is None:
            return
        import threading, traceback
        folder = report_root(inputs['out'].get().strip())
        if not (folder / 'experimental_v153' / 'experimental_v153_review.json').is_file():
            dialogs.showwarning(display_text('Нужны результаты v0.15.3'), display_text('Выбери КОПИЮ результатов v0.15.3, включая experimental_v152_data и experimental_v153_data.'), parent=root)
            return
        ghidra = inputs['ghidra'].get().strip()
        cache = inputs['cache'].get().strip()
        if use_ghidra and (not ghidra or not cache):
            dialogs.showwarning('Требуется Ghidra и кэш', 'Укажи прежнюю Ghidra и analysis_cache. Полный анализ DLL не нужен.', parent=root)
            return
        busy(True)
        None
        None
        post('v0.15.4: проверяю 7 RVA, таблицы и точные смещения инструкций владельцев...')
    
        def worker():
            try:
                from app.analysis.extended_rva_verification import run as analyze
                data = None
                if use_ghidra:
                    from app.ghidra.extended_owner_export import run_export
                    data = run_export(folder, ghidra, cache, progress=post)['folder']
                result = analyze(folder, features_dir=data)
    
                def done():
                    busy(False)
                    None
                    None
                    diagnostic_complete(inputs['out'].get(), 'experimental_v154/experimental_v154_review.json', 'Групп: {groups}; RVA-пар: {candidate_pairs}.\nСовпадений инструкций владельцев таблиц: {owner_site_matches}.\nРасширенный Ghidra-экспорт: {enhanced_ghidra_export}.\nПодтверждений RVA: 0; TOML не изменён.'.format(**result))
                ui_call(done)
            except Exception as exc:
                post(traceback.format_exc())
    
                def failed(msg=str(exc)):
                    busy(False)
                    None
                    None
                    dialogs.showerror(display_text('Ошибка v0.15.4'), msg, parent=root)
                ui_call(failed)
        start_diagnostic_worker(worker)

    def experimental_v155_run(refresh_owners=False, pair=None):
        inputs = action_context(pair)
        if inputs is None:
            return
        import threading, traceback
        folder = report_root(inputs['out'].get().strip())
        if not (folder / 'strategy_fusion_review.json').is_file():
            dialogs.showwarning('Нужны предыдущие результаты', display_text('Выбери полную КОПИЮ папки results v0.15.4, включая experimental_v152_data и experimental_v154_data.'), parent=root)
            return
        ghidra = inputs['ghidra'].get().strip()
        cache = inputs['cache'].get().strip()
        if refresh_owners and (not ghidra or not cache):
            dialogs.showwarning('Ghidra не указана', 'Для адресного экспорта выбери прежнюю Ghidra и analysis_cache. Полный анализ DLL не нужен.', parent=root)
            return
        busy(True)
        None
        None
        post('v0.15.5: запускаю пять независимых проверок RVA...')
    
        def task():
            try:
                if refresh_owners:
                    from app.ghidra.extended_owner_export import run_export
                    run_export(folder, ghidra, cache, progress=post)
                from app.diagnostics.independent_rva_audit import run_all
                result = run_all(folder, progress=post)
    
                def done():
                    busy(False)
                    None
                    None
                    status = result['module_statuses']
                    diagnostic_complete(inputs['out'].get(), 'experimental_v155/suite_review.json', 'Сводка: ' + result['status'] + '\n' + '\n'.join((k + ': ' + v for k, v in status.items())) + '\n\nАвтоподтверждений и изменений TOML: 0.', status=result.get('status'))
                ui_call(done)
            except Exception as exc:
                post(traceback.format_exc())
    
                def failed(message=str(exc)):
                    busy(False)
                    None
                    None
                    dialogs.showerror(display_text('Ошибка v0.15.5'), message, parent=root)
                ui_call(failed)
        start_diagnostic_worker(task)

    def experimental_v156_run(export_ghidra=False, pair=None):
        inputs = action_context(pair)
        if inputs is None:
            return
        import threading, traceback
        folder = report_root(inputs['out'].get().strip())
        if not (folder / 'experimental_v155' / 'suite_review.json').is_file():
            dialogs.showwarning(display_text('Нужны результаты v0.15.5'), display_text('Выбери КОПИЮ полной папки результатов v0.15.5 (включая experimental_v154_data).'), parent=root)
            return
        ghidra = inputs['ghidra'].get().strip()
        cache = inputs['cache'].get().strip()
        if export_ghidra and (not ghidra or not cache):
            dialogs.showwarning('Нужны Ghidra и analysis_cache', 'Для нового адресного экспорта выбери ранее использованные Ghidra и analysis_cache.', parent=root)
            return
        busy(True)
        None
        None
        post('v0.15.6: собираю адресную декомпиляцию и независимые отчёты...')
    
        def task():
            try:
                if export_ghidra:
                    from app.ghidra.targeted_decompiler_export import run_export
                    run_export(folder, ghidra, cache, progress=post)
                from app.diagnostics.decompiler_audit import run_all
                report = run_all(folder, progress=post)
    
                def done():
                    busy(False)
                    None
                    None
                    diagnostic_complete(inputs['out'].get(), 'experimental_v156/suite_review.json', 'Статус: ' + report['status'] + '\n' + 'Декомпилировано: ' + str(report['decompiled_functions']) + '/' + str(report['requested_functions']) + '\n' + '\n'.join((k + ': ' + v for k, v in report['module_statuses'].items())) + '\n\nАвтоматических подтверждений RVA и изменений TOML: 0.', status=report.get('status'))
                ui_call(done)
            except Exception as exc:
                post(traceback.format_exc())
    
                def failed(message=str(exc)):
                    busy(False)
                    None
                    None
                    dialogs.showerror(display_text('Ошибка v0.15.6'), message, parent=root)
                ui_call(failed)
        start_diagnostic_worker(task)

    def experimental_v157_run(export_ghidra=False, pair=None):
        inputs = action_context(pair)
        if inputs is None:
            return
        import threading, traceback
        folder = report_root(inputs['out'].get().strip())
        if not (folder / 'experimental_v156' / 'suite_review.json').is_file():
            dialogs.showwarning(display_text('Нужна полная v0.15.6'), display_text('Выбери КОПИЮ результатов v0.15.6 вместе с experimental_v156_data и experimental_v154.'), parent=root)
            return
        ghidra = inputs['ghidra'].get().strip()
        cache = inputs['cache'].get().strip()
        if export_ghidra and (not ghidra or not cache):
            dialogs.showwarning('Нужна Ghidra и analysis_cache', 'Для адресного экспорта укажи ту же Ghidra и analysis_cache.', parent=root)
            return
        busy(True)
        None
        None
        post('v0.15.7: проверяю происхождение FileExists и ABI/места вызовов...')
    
        def worker():
            try:
                if export_ghidra:
                    from app.ghidra.abi_origin_export import run_export
                    run_export(folder, ghidra, cache, progress=post)
                from app.diagnostics.abi_origin_audit import run_all
                report = run_all(folder, progress=post)
    
                def done():
                    busy(False)
                    None
                    None
                    diagnostic_complete(inputs['out'].get(), 'experimental_v157/suite_review.json', 'Статус: ' + report['status'] + '\n' + 'Новый ABI экспорт Ghidra: ' + str(report['new_abi_export_present']) + '\n' + '\n'.join((k + ': ' + v for k, v in report['modules'].items())) + '\n\nНовых подтверждений RVA и изменений TOML: 0.', status=report.get('status'))
                ui_call(done)
            except Exception:
                post(traceback.format_exc())
    
                def failed(message=traceback.format_exc()):
                    busy(False)
                    None
                    None
                    dialogs.showerror(display_text('Ошибка v0.15.7'), message[-3000:], parent=root)
                ui_call(failed)
        start_diagnostic_worker(worker)

    pair=frozen_context(values)
    if key=='cache':
        result.update(details=inspect_cache({k:v for k,v in values.items() if k not in ('out','export_format')})+'\nЭто предварительная проверка; полный контроль выполняется при анализе.')
    elif key=='export':
        from app.reports.rva_export import make_review, write_preview
        folder=report_root(values['out']); review=make_review(values['toml'],values['known'],values['target'],folder)
        write_preview(review,folder);result.update(folder=values['out'],review=review)
    elif key in ('recovery','focused','wrappers','calls','transfers','arguments','flow'):
        offline_automatic_recovery(pair=pair,**({key:True} if key!='recovery' else {}))
    elif key in ('independent_offline','independent_refresh','decompile_offline','decompile_fresh','abi_offline','abi_fresh','references_offline','references_fresh'):
        runner={'independent':experimental_v155_run,'decompile':experimental_v156_run,'abi':experimental_v157_run,'references':experimental_v154_run}[key.split('_')[0]]
        runner(not key.endswith('_offline'),pair=pair)
    else:
        runners={'bsim':offline_audit,'vt':offline_vt_review,'quality':review_quality,
            'positional':recalc_positional_offline,'crossvalidation':recalc_crossvalidation,
            'deep_context':recalc_deep_context,'table_usage':recalc_table_usage,
            'owner_recovery':recalc_owner_recovery,'owner_flow':recalc_owner_flow,'owner_score':rescore_owner_flow,
            'caller':run_caller_first_gui,'fusion':run_strategy_fusion_gui,'experimental':experimental_v150_run,
            'provenance':experimental_v151_run,'cfg':experimental_v152_run,'owners':experimental_v153_run}
        runners[key](pair)
    if not result:raise DiagnosticFailure('Проверка не вернула отчёт.')
    return result
