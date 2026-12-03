import json, time, shutil, importlib
from pathlib import Path
from collections import defaultdict
import pytest
import app.ui.qt_diagnostic_tools as t
import app.ui.qt_diagnostic_runners as r
from app.diagnostics.diagnostic_availability import RULES
from app.diagnostics.diagnostic_launch import MODES
from app.core.cache_manager import OperationGate
from app.core.analysis_control import checkpoint
from app.reports.report_layout import report_root, initialize_layout
from app.ui.qt_backend import DEFAULTS

class Values(dict):
    def __missing__(self,key):return 0

MODULE_PATHS={'adaptive_candidates': 'app.analysis.adaptive_candidates', 'argument_flow_call_audit': 'app.analysis.argument_flow_call_audit', 'auto_location': 'app.analysis.auto_location', 'automatic_recovery': 'app.analysis.automatic_recovery', 'call_xref': 'app.analysis.call_xref', 'caller_first': 'app.analysis.caller_first', 'candidate_engine': 'app.analysis.candidate_engine', 'comparison_evidence': 'app.analysis.comparison_evidence', 'context_diagnostics': 'app.analysis.context_diagnostics', 'data_xref': 'app.analysis.data_xref', 'deep_cfg': 'app.analysis.deep_cfg', 'deep_context_verify': 'app.analysis.deep_context_verify', 'dispatch_v158': 'app.analysis.dispatch_resolver', 'entry_argument_audit': 'app.analysis.entry_argument_audit', 'evidence_resolution': 'app.analysis.evidence_resolution', 'evidence_union': 'app.analysis.evidence_union', 'experimental_v15': 'app.analysis.multi_method_recovery', 'experimental_v151': 'app.analysis.provenance_matching', 'experimental_v152': 'app.analysis.deep_dataflow_matching', 'experimental_v153': 'app.analysis.interface_owner_matching', 'experimental_v154': 'app.analysis.extended_rva_verification', 'feature_validation': 'app.analysis.feature_validation', 'focused_evidence': 'app.analysis.focused_evidence', 'global_consistency': 'app.analysis.global_consistency', 'interface_toml_v159': 'app.analysis.interface_toml', 'interior_alignment': 'app.analysis.interior_alignment', 'joint_graph': 'app.analysis.joint_graph', 'local_alignment': 'app.analysis.local_alignment', 'owner_flow_verify': 'app.analysis.owner_flow_verify', 'owner_recovery': 'app.analysis.owner_recovery', 'positional_verification': 'app.analysis.positional_verification', 'rva_challenge': 'app.analysis.rva_challenge', 'short_call_targets': 'app.analysis.short_call_targets', 'short_transfer': 'app.analysis.short_transfer', 'short_wrapper': 'app.analysis.short_wrapper', 'strategy_fusion': 'app.analysis.strategy_fusion', 'structural_recovery': 'app.analysis.structural_recovery', 'table_alignment': 'app.analysis.table_alignment', 'table_crossvalidation': 'app.analysis.table_crossvalidation', 'table_family_verify': 'app.analysis.table_family_verify', 'table_identity': 'app.analysis.table_identity', 'table_structures': 'app.analysis.table_structures', 'table_usage_verify': 'app.analysis.table_usage_verify', 'table_wide_rescue': 'app.analysis.table_wide_rescue', 'usage_context': 'app.analysis.usage_context', 'analysis_control': 'app.core.analysis_control', 'analyzer_app': 'app.core.analyzer_app', 'batch_runner': 'app.core.batch_runner', 'cache_engine': 'app.core.cache_engine', 'cache_manager': 'app.core.cache_manager', 'pair_compare': 'app.core.pair_compare', 'pe_validation': 'app.core.pe_validation', 'pipeline_control': 'app.core.pipeline_control', 'process_control': 'app.core.process_control', 'reference_audit': 'app.core.reference_audit', 'data_quality': 'app.diagnostics.data_quality', 'deep_quality': 'app.diagnostics.deep_quality', 'diagnostic_availability': 'app.diagnostics.diagnostic_availability', 'diagnostic_launch': 'app.diagnostics.diagnostic_launch', 'experimental_v155': 'app.diagnostics.independent_rva_audit', 'experimental_v155_common': 'app.diagnostics.independent_rva_audit_common', 'experimental_v155_fileexists': 'app.diagnostics.independent_rva_audit_fileexists', 'experimental_v155_flush': 'app.diagnostics.independent_rva_audit_flush', 'experimental_v155_global': 'app.diagnostics.independent_rva_audit_global', 'experimental_v155_strong': 'app.diagnostics.independent_rva_audit_strong', 'experimental_v155_tickets': 'app.diagnostics.independent_rva_audit_tickets', 'experimental_v156': 'app.diagnostics.decompiler_audit', 'experimental_v156_common': 'app.diagnostics.decompiler_audit_common', 'experimental_v156_fileexists': 'app.diagnostics.decompiler_audit_fileexists', 'experimental_v156_flush': 'app.diagnostics.decompiler_audit_flush', 'experimental_v156_strong': 'app.diagnostics.decompiler_audit_strong', 'experimental_v156_tickets': 'app.diagnostics.decompiler_audit_tickets', 'experimental_v157': 'app.diagnostics.abi_origin_audit', 'matching_quality': 'app.diagnostics.matching_quality', 'quality_metrics': 'app.diagnostics.quality_metrics', 'table_quality': 'app.diagnostics.table_quality', 'xref_quality': 'app.diagnostics.xref_quality', 'auto_bsim': 'app.ghidra.auto_bsim', 'bsim_bridge': 'app.ghidra.bsim_bridge', 'experimental_export_v15': 'app.ghidra.recovery_feature_export', 'experimental_export_v151': 'app.ghidra.provenance_export', 'experimental_export_v152': 'app.ghidra.deep_dataflow_export', 'experimental_export_v153': 'app.ghidra.interface_owner_export', 'experimental_export_v154': 'app.ghidra.extended_owner_export', 'experimental_export_v156': 'app.ghidra.targeted_decompiler_export', 'experimental_export_v157': 'app.ghidra.abi_origin_export', 'legacy_bsim': 'app.ghidra.external_bsim', 'vt_bridge': 'app.ghidra.vt_bridge', 'vt_cache': 'app.ghidra.vt_cache', 'pattern_export': 'app.reports.pattern_export', 'report': 'app.reports.report', 'report_layout': 'app.reports.report_layout', 'result_storage': 'app.reports.result_storage', 'review_dashboard': 'app.reports.review_dashboard', 'rva_export': 'app.reports.rva_export', 'rva_final_v158': 'app.reports.rva_final', 'qt_backend': 'app.ui.qt_backend', 'qt_cache_page': 'app.ui.qt_cache_page', 'qt_cache_tools': 'app.ui.qt_cache_tools', 'qt_diagnostic_runners': 'app.ui.qt_diagnostic_runners', 'qt_diagnostic_tools': 'app.ui.qt_diagnostic_tools', 'qt_diagnostics_page': 'app.ui.qt_diagnostics_page', 'qt_dialogs': 'app.ui.qt_dialogs', 'qt_export': 'app.ui.qt_export', 'qt_local_map': 'app.ui.qt_local_map', 'qt_log_tools': 'app.ui.qt_log_tools', 'qt_log_view': 'app.ui.qt_log_view', 'qt_main': 'app.ui.qt_main', 'qt_manual_export': 'app.ui.qt_manual_export', 'qt_paths': 'app.ui.qt_paths', 'qt_read_tasks': 'app.ui.qt_read_tasks', 'qt_report_capture': 'app.ui.qt_report_capture', 'qt_report_data': 'app.ui.qt_report_data', 'qt_report_extra_data': 'app.ui.qt_report_extra_data', 'qt_report_extra_windows': 'app.ui.qt_report_extra_windows', 'qt_report_legacy_formatters': 'app.ui.qt_report_formatters', 'qt_report_text_data': 'app.ui.qt_report_text_data', 'qt_report_windows': 'app.ui.qt_report_windows', 'qt_results_page': 'app.ui.qt_results_page', 'qt_results_tools': 'app.ui.qt_results_tools', 'qt_settings_tools': 'app.ui.qt_settings_tools', 'qt_theme': 'app.ui.qt_theme', 'qt_theme_data': 'app.ui.qt_theme_data', 'qt_widgets': 'app.ui.qt_widgets', 'dashboard_tools': 'app.ui.shared.analysis_preflight', 'gui_algorithms': 'app.ui.shared.algorithm_settings', 'gui_diagnostics': 'app.ui.shared.diagnostic_inputs', 'gui_notifications': 'app.ui.shared.notification_messages', 'gui_paths': 'app.ui.shared.path_validation', 'gui_preferences': 'app.ui.shared.preferences', 'gui_results': 'app.ui.shared.saved_results', 'gui_summary': 'app.ui.shared.result_summary', 'gui_text': 'app.ui.shared.display_text', 'gui_window': 'app.ui.shared.window_geometry', 'local_alignment_chart': 'app.ui.shared.local_alignment_chart', 'report_presentation': 'app.ui.shared.report_presentation', 'report_table_tools': 'app.ui.shared.report_table_tools', 'ui_catalog': 'app.ui.shared.ui_catalog', 'qt_ui': 'app.ui.qt_ui'}

@pytest.fixture

def setup(tmp_path):
    folder=tmp_path/'pair';folder.mkdir();root=initialize_layout(folder)
    ident={'known_sha256':'a','target_sha256':'b'}
    for path in set(x for names in RULES.values() for x in names)|{'evidence_report.json','analysis_summary.json'}:
        p=root/path;p.parent.mkdir(parents=True,exist_ok=True);p.write_text(json.dumps({'pair_identity':ident,'known':{'sha256':'a'},'target':{'sha256':'b'}}))
    values={k:str(tmp_path/k) for k in ('known','target','toml','json','vt','ghidra','cache','hints','db','interface_toml')};values['out']=str(folder)
    return folder,root,values

def test_catalog():
    assert len(t.KEYS)==len(set(t.KEYS))==33
    assert set(t.KEYS)==set(RULES)
    assert sum(len(g) for _,g in t.GROUPS)==29 and len(t.COMBINED)==4
    assert set(t.COPY_KEYS)=={key for _,_,*keys in MODES.values() for key in keys}

def test_all_runners(setup,monkeypatch):
    folder,root,values=setup;calls=[]
    out=Values(status='OK',module_statuses={'a':'OK'},modules={'a':'OK'},strategies={},per_method={},folder=str(root),data_dir=str(root),baseline={'top1_correct':1,'top3_correct':1},v094={'top1_correct':1,'top3_correct':1})
    out.update({k:0 for k in ('pending_groups','candidate_rows','retained_caller','new_multichannel_call','new_table_cohorts','global_collisions','same_family_decoys_passing','groups','candidate_pairs','owner_ghidra_export_present','distinct_slot_leads','owner_site_matches','enhanced_ghidra_export')})
    out['summary']=Values(out)
    def stub(name):
        def invoke(*args,**kwargs):calls.append((name,args,kwargs));return out
        return invoke
    for name in ('build_reference_audit','run_positional_report','rerun_from_previous_results','rerun_deep_from_previous_results','rerun_table_usage_from_previous_results','rerun_owner_recovery','rerun_owner_flow','rescore_owner_flow_from_cache','run_automatic_recovery'):monkeypatch.setattr(r,name,stub(name))
    monkeypatch.setattr(r,'inspect_cache',lambda ctx:'OK')
    monkeypatch.setattr(r,'md5_file',lambda p:'abc');monkeypatch.setattr(r,'load_vt_csv',lambda *a:({},{}))
    for name in ('annotate_vt','annotate_global_conflicts','write_evidence'):monkeypatch.setattr(r,name,lambda *a:None)
    for module,fn in [('caller_first','run_caller_first'),('strategy_fusion','run_strategy_fusion'),('quality_metrics','save_quality'),('matching_quality','save_matching_quality'),('deep_quality','save_deep_quality'),('xref_quality','save_xref_quality'),('data_quality','save_data_quality'),('table_quality','save_table_quality')]:monkeypatch.setattr(importlib.import_module(MODULE_PATHS[module]),fn,stub(module))
    for ver in ('15','151','152','153','154','155','156','157'):
        module=importlib.import_module(MODULE_PATHS['experimental_v'+ver]);fn='run_all' if ver in ('155','156','157') else 'run';monkeypatch.setattr(module,fn,stub('run'+ver))
        if ver!='155':monkeypatch.setattr(importlib.import_module(MODULE_PATHS['experimental_export_v'+ver]),'run_export',stub('export'+ver))
    from app.reports import rva_export
    monkeypatch.setattr(rva_export,'make_review',lambda *a:{'rows':[]});monkeypatch.setattr(rva_export,'write_preview',lambda *a:None)
    expected={'bsim':'toml_audit.json','vt':'vt_review/evidence_report.json','quality':'quality_review/quality_metrics.json','owner_score':'owner_flow_recheck_review.json','focused':'automatic_recovery_review.json'}
    from app.ui.shared.ui_catalog import DIAGNOSTICS
    for key in t.KEYS:
        calls.clear();result=r.run_action(key,values,lambda *_:None,'truth.json')
        if key=='cache':assert 'OK' in result['details']
        elif key=='export':assert 'review' in result
        else:
            assert result['filename']==expected.get(key,DIAGNOSTICS[key][0]),key
            assert result['folder']==str(folder)
        if key in ('recovery','focused','wrappers','calls','transfers','arguments','flow'):
            assert len(calls)==1
            fields={'focused':'focused_ghidra','wrappers':'wrapper_ghidra','calls':'call_ghidra','transfers':'transfer_ghidra','arguments':'argument_ghidra','flow':'flow_ghidra'}
            for k,name in fields.items():assert bool(calls[0][2][name])==(key==k)
        if key in t.COPY_KEYS:assert any(name.startswith('export') for name,_,_ in calls)==(not key.endswith('_offline'))

def inputs(tmp):return (dict(DEFAULTS),{},tmp,{},False)

def wait(op):
    op.thread.join(10);assert not op.alive()
    messages=[]
    while not op.events.empty():messages.append(op.events.get())
    return messages[-1][1]

def test_copy_and_gate(setup,tmp_path,monkeypatch):
    folder,root,values=setup;vt=root/'vt_demo.csv';vt.write_text('VT');values['vt']=str(vt)
    monkeypatch.setattr(t,'snapshot_values',lambda *a:dict(values));monkeypatch.setattr(t,'availability',lambda *a,**kw:(True,'OK'))
    lock=tmp_path/'lock'
    def runner(key,v,post,truth):
        assert v['out']!=str(folder);assert Path(v['vt']).is_relative_to(v['out']);assert Path(v['vt']).read_text()=='VT'
        with pytest.raises(RuntimeError):OperationGate(lock).acquire()
        report_root(v['out']).joinpath('strategy_fusion_review.json').write_text('changed');return {'details':'OK'}
    op=t.DiagnosticOperation('independent_offline','single',folder,inputs(tmp_path),copy=True,runner=runner,gate=OperationGate(lock));op.start();result=wait(op);assert result['status']=='OK';assert result['copy'];assert (root/'strategy_fusion_review.json').read_text()!='changed';assert (report_root(result['copy'])/'strategy_fusion_review.json').read_text()=='changed'
    gate=OperationGate(lock);gate.acquire();gate.release()

def test_cancel_and_preflight(setup,tmp_path,monkeypatch):
    folder,root,values=setup;monkeypatch.setattr(t,'snapshot_values',lambda *a:values);monkeypatch.setattr(t,'availability',lambda *a,**kw:(False,'missing'))
    def fail(*a):raise AssertionError('runner should not be called')
    op=t.DiagnosticOperation('positional','single',folder,inputs(tmp_path),runner=fail,gate=OperationGate(tmp_path/'lock'));op.start();assert wait(op)['error']=='missing'
    monkeypatch.setattr(t,'availability',lambda *a,**kw:(True,''))
    def runner(*a):
        for i in range(500):time.sleep(.002);checkpoint()
        return {}
    op=t.DiagnosticOperation('positional','single',folder,inputs(tmp_path),runner=runner,gate=OperationGate(tmp_path/'lock'));op.start();op.cancel();assert wait(op)['status']=='CANCELLED'

def test_scan_pair_independent(setup,tmp_path):
    folder,root,values=setup
    root,data=t.scan(folder,None,inputs(tmp_path));assert root==folder and len(data)==1
    assert data[0][4]['positional'][0];assert not data[0][4]['cache'][0]
    root,data=t.scan(None,None,inputs(tmp_path));assert root is None and len(data)==1 and not any(ok for ok,_ in data[0][4].values())
    assert t.report_spec('owner_flow_recheck_review.json').gate=='owner_flow_recheck'
    assert t.report_spec('vt_review/evidence_report.json').manual
