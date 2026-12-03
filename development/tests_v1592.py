"""Integration regressions: options, actual run_pair orchestration, process failures."""
import csv,json,sys,os
from pathlib import Path
from unittest.mock import patch
import pytest
import app.core.analyzer_app as app
from app.core.cache_engine import execute,atomic_json,sha256
from app.core.pipeline_control import OPTIONS,missing_dependencies,stage_record,reserve_results
from app.analysis.strategy_fusion import MANDATORY,run_strategy_fusion
from tests_v06 import make_pe,make_fake_headless
from app.ghidra.vt_bridge import md5_file


def test_empty_rivals_is_valid_and_corrupt_headers_rejected(tmp_path):
    pair={'known_sha256':'a'*64,'target_sha256':'b'*64}
    base={'source_rva':'0x1000','best_rva':'0x2000','names':['A'],'decision':'BASELINE_PRESERVED_PROVISIONAL'}
    for name in MANDATORY:
        items=[base] if name in ('automatic_recovery_review.json','caller_first_review.json') else []
        atomic_json(tmp_path/name,{'pair_identity':pair,'items':items})
    ledger=tmp_path/'evidence_resolution_all_rivals.csv'
    ledger.write_text('source_rva,rva,complete,rare_count,shape_similarity\n')
    report=run_strategy_fusion(tmp_path)
    assert report['baseline_provisional_groups']==1 and report['pending_groups']==0
    ledger.write_text('source_rva,rva\n')
    with pytest.raises(ValueError,match='schema'):run_strategy_fusion(tmp_path)


def test_dependencies_and_statuses():
    selected=dict.fromkeys(OPTIONS,False)
    assert missing_dependencies(selected)=={}
    selected['automatic_recovery']=True
    assert set(missing_dependencies(selected)['automatic_recovery'])=={'adaptive_candidates','joint_graph'}
    selected['local_alignment']=True
    assert 'local_alignment' in missing_dependencies(selected)
    assert 'local_alignment' not in missing_dependencies(selected,True)
    assert stage_record(False,{'status':'failed'})['status']=='DISABLED'
    assert stage_record(True,{'status':'skipped','reason':'no_ambiguous_entries'})['status']=='NO_WORK'
    assert stage_record(True,None)['status']=='BLOCKED'


@pytest.mark.parametrize('code,marker,ok',[("print('OK')",'OK',True),("print('OK'); raise SystemExit(3)",'OK',False),
    ("print('nothing')",'OK',False),("print('REPORT SCRIPT ERROR: problem'); print('OK')",'OK',False),
    ("print('BSIM_ANALYZER_ERROR: problem'); print('OK')",'OK',False)])
def test_process_failures(tmp_path,code,marker,ok):
    args=([sys.executable,'-c',code],tmp_path/'test.log',lambda _:None,marker)
    if ok:execute(*args,timeout=5)
    else:
        with pytest.raises(RuntimeError):execute(*args,timeout=5)
    assert (tmp_path/'test.log').is_file()


def test_process_timeout(tmp_path):
    with pytest.raises(RuntimeError,match='превышено'):
        execute([sys.executable,'-u','-c',"import time; print('start'); time.sleep(30)"],tmp_path/'timeout.log',lambda _:None,timeout=2)
    assert 'start' in (tmp_path/'timeout.log').read_text()


@pytest.fixture
def run_setup(tmp_path,monkeypatch):
    if os.name=='nt':pytest.skip('The synthetic headless fixture uses a POSIX shebang')
    make_fake_headless(tmp_path/'ghidra')
    known,target=tmp_path/'known.dll',tmp_path/'target.dll'
    make_pe(known,0xaa);make_pe(target,0xbb)
    import struct
    for pe in (known,target):
        raw=bytearray(pe.read_bytes());struct.pack_into('<I',raw,0x98+0xf0+36,0x60000020);pe.write_bytes(raw)
    reference=tmp_path/'reference.toml'
    reference.write_text('[0x0001]\nname="Alpha"\nrva="0x1000"\nsig="48 89 ?? AA"\n')
    monkeypatch.setenv('FAKE_GHIDRA_CALLS',str(tmp_path/'calls.log'))
    out=tmp_path/'results';cache=tmp_path/'cache'
    vt=tmp_path/'manual.csv'
    vt.write_text('source_md5,target_md5,correlator,source_rva,target_rva,similarity,confidence\n'+
        md5_file(known)+','+md5_file(target)+',Exact Function Instructions,0x1000,0x1000,1,1\n')
    def run(opts=None,**extra):
        flags={param:bool((opts or {}).get(k,False)) for k,param in OPTIONS.items()}
        return app.run_pair(tmp_path/'ghidra',known,target,reference,out,cache,progress=lambda _:None,**flags,**extra)
    return run,out,tmp_path,vt,{'known_sha256':sha256(known),'target_sha256':sha256(target)}


def test_real_base_run_all_off_cache_and_isolation(run_setup):
    run,out,root,vt,pair=run_setup
    first=run()
    assert first['result_dir']==str(out)
    assert first['interface_toml_v159']=={'status':'NEEDS_SOURCE_INTERFACE_TEMPLATE'}
    assert first['pipeline']['stages']['interface_toml_v159']['status']=='NO_WORK'
    assert not (out/'interface_v159_review.json').exists()
    assert first['pipeline']['stages']['dispatch']['status']=='DISABLED'
    for key in OPTIONS:
        if key=='late_pipeline':continue
        assert first['pipeline']['stages'][key]['status']=='DISABLED',key
    (out/'strategy_fusion_review.json').write_text('stale')
    second=run()
    fresh=Path(second['result_dir'])
    assert fresh!=out and not (fresh/'strategy_fusion_review.json').exists()
    assert (out/'strategy_fusion_review.json').read_text()=='stale'
    assert second['known']['cached_project'] and second['target']['cached_project']
    assert (root/'calls.log').read_text().splitlines()==['import','import','process','process']
    assert (fresh/'pipeline_status.json').is_file()


# Stubs mimic only stage outputs, not the run_pair decision logic.
STUBS={
 'deep_cfg':('run_deep_review',4,'deep_review.json'),
 'call_xrefs':('run_xref_review',4,'xref_review.json'),
 'data_xrefs':('run_data_review',4,'data_review.json'),
 'table_alignment':('run_table_review',4,'table_review.json'),
 'local_alignment':('run_local_review',2,'local_alignment_review.json'),
 'adaptive_candidates':('run_adaptive_review',2,'adaptive_review.json'),
 'structural_recovery':('run_structural_recovery',4,'structural_recovery_review.json'),
 'joint_graph':('run_joint_graph',5,'joint_graph_review.json'),
 'global_consistency':('run_global_consistency',2,'global_consistency_review.json'),
 'usage_context':('run_usage_review',5,'usage_review.json'),
 'table_identity':('run_table_identity_review',5,'table_identity_review.json'),
 'table_family':('run_family_review',6,'table_family_review.json'),
 'positional_alignment':('run_positional_report',0,'positional_review.json'),
 'crossvalidation':('run_crossvalidation',8,'table_crossvalidation_review.json'),
 'deep_context':('run_deep_context',4,'deep_context_review.json'),
 'table_usage':('run_table_usage',4,'table_usage_review.json'),
 'owner_recovery':('run_owner_recovery_in_process',4,'owner_recovery_review.json'),
 'owner_flow':('run_owner_flow',6,'owner_flow_review.json'),
 'interior_alignment':('run_interior_review',5,'interior_review.json'),
 'automatic_recovery':('run_automatic_recovery',0,'automatic_recovery_review.json'),
}


def install_stubs(monkeypatch,pair,seen):
    def stage(key,index,report):
        def invoke(*args,**kwargs):
            seen.append(key);folder=Path(args[index]);atomic_json(folder/report,{'pair_identity':pair,'items':[]})
            if key=='automatic_recovery':
                atomic_json(folder/'evidence_resolution_review.json',{'pair_identity':pair,'items':[]})
                (folder/'evidence_resolution_all_rivals.csv').write_text('source_rva,rva,complete,rare_count,shape_similarity\n')
            return {'status':'ok','files':[report]}
        return invoke
    for key,(name,index,report) in STUBS.items():monkeypatch.setattr(app,name,stage(key,index,report))
    def location(*args,**kwargs):
        seen.append('auto_location');atomic_json(Path(args[4])/'auto_location_review.json',{'pair_identity':pair,'items':[]});return {},{'status':'ok','files':[]}
    monkeypatch.setattr(app,'run_auto_location',location)
    monkeypatch.setattr('app.analysis.table_usage_verify.prepare_selection',lambda payload:{'known_requests':[],'target_requests':[]})
    monkeypatch.setattr(app,'prepare_use_export',lambda *args,**kw:({},{}))
    def caller(out,**kwargs):
        seen.append('caller');atomic_json(Path(out)/'caller_first_review.json',{'pair_identity':pair,'items':[]});return {}
    def fusion(out):
        seen.append('fusion');atomic_json(Path(out)/'strategy_fusion_review.json',{'pair_identity':pair,'groups':[]});return {}
    monkeypatch.setattr('app.analysis.caller_first.run_caller_first',caller)
    monkeypatch.setattr('app.analysis.strategy_fusion.run_strategy_fusion',fusion)
    def dispatch(*args,**kwargs):
        seen.append('dispatch');return {'status':'NO_DISPATCH_IN_REFERENCE','selected_rva':None}
    monkeypatch.setattr('app.analysis.dispatch_resolver.run',dispatch)
    # The user-selected VT and BSim providers are independent.
    def auto_vt(*args,**kwargs):
        seen.append('auto_vt');return vt_path[0],{}
    vt_path=[]
    monkeypatch.setattr(app,'prepare_vt',auto_vt)
    def bsim(*args,**kwargs):
        seen.append('auto_bsim');p=Path(args[7])/'auto.json';p.write_text('{}')
        return p,{},dict(database_cache_hit=True,query_cache_hit=True,database_file='fake',query_file='fake',accepted_hits=0,queried_source_functions=0)
    monkeypatch.setattr(app,'prepare_auto_bsim',bsim)
    monkeypatch.setattr(app,'annotate_bsim',lambda *a,**kw:None)
    return vt_path


def test_selected_all_and_each_off(run_setup,monkeypatch):
    run,out,root,vt,pair=run_setup
    seen=[];vt_path=install_stubs(monkeypatch,pair,seen);vt_path.append(vt)
    selected=dict.fromkeys(OPTIONS,True)
    first=run(selected)
    expected=set(STUBS)|{'auto_location','auto_vt','auto_bsim','caller','fusion','dispatch'}
    assert set(seen)==expected,first['pipeline']
    assert not [k for k in STUBS if first['pipeline']['stages'][k]['status']!='OK'], first['pipeline']
    assert all(first['pipeline']['stages'][label]['status']=='NO_WORK' for label in ('v0.15.0','v0.15.1','v0.15.2','v0.15.3','v0.15.4'))
    for key in OPTIONS:
        seen.clear();choices={**selected,key:False}
        report=run(choices)
        if key=='late_pipeline':
            assert not {'caller','fusion'}.intersection(seen)
            assert report['pipeline']['stages']['caller_first_v158']['status']=='DISABLED'
        else:
            assert key not in seen,key
            assert report['pipeline']['stages'][key]['status']=='DISABLED',key
    # Independent analyses must continue if a prerequisite fails.
    def fail(*args,**kwargs):raise RuntimeError('simulated joint failure')
    monkeypatch.setattr(app,'run_joint_graph',fail)
    seen.clear();report=run(selected)
    assert report['pipeline']['stages']['joint_graph']['status']=='FAILED'
    assert report['pipeline']['stages']['automatic_recovery']['status']=='BLOCKED'
    assert 'deep_cfg' in seen and 'dispatch' in seen
    assert report['pipeline']['status']=='PARTIAL'


def test_optional_vt_and_bsim_failures_continue(run_setup,monkeypatch):
    run,out,root,vt,pair=run_setup
    def fail(*args,**kwargs):raise RuntimeError('simulated failure')
    monkeypatch.setattr(app,'prepare_vt',fail)
    monkeypatch.setattr(app,'prepare_auto_bsim',fail)
    report=run({'auto_vt':True,'auto_bsim':True,'local_alignment':True})
    stages=report['pipeline']['stages']
    assert stages['auto_vt']['status']==stages['auto_bsim']['status']=='FAILED'
    assert stages['local_alignment']['status']=='BLOCKED' and stages['base_analysis']['status']=='OK'


def test_late_chain_pending_and_failed_stage(run_setup,monkeypatch):
    run,out,root,vt,pair=run_setup
    seen=[];install_stubs(monkeypatch,pair,seen).append(vt)
    def fusion(out):
        atomic_json(Path(out)/'strategy_fusion_review.json',{'pair_identity':pair,'groups':[
            {'source_rva':hex(v),'status':'DIRECT_CALL_REVIEW'} for v in (0x61F6F0,0x72C7A0,0x82C680)]})
        return {}
    monkeypatch.setattr('app.analysis.strategy_fusion.run_strategy_fusion',fusion)
    names=('15','151','152','153','154')
    order=[]
    exporters=('recovery_feature_export','provenance_export','deep_dataflow_export','interface_owner_export','extended_owner_export')
    analyzers=('multi_method_recovery','provenance_matching','deep_dataflow_matching','interface_owner_matching','extended_rva_verification')
    for name, exporter, analyzer in zip(names, exporters, analyzers):
        def export(*args,n=name,**kwargs):order.append('export'+n);return {'data_dir':str(args[0])}
        def analyze(*args,n=name,**kwargs):order.append('analyze'+n);return {}
        monkeypatch.setattr('app.ghidra.'+exporter+'.run_export',export)
        monkeypatch.setattr('app.analysis.'+analyzer+'.run',analyze)
    report=run(dict.fromkeys(OPTIONS,True))
    assert order==[prefix+n for n in names for prefix in ('export','analyze')]
    assert all(v['status']=='OK' for v in report['targeted_rva_v158']['stages'].values())
    def fail(*a,**kw):raise RuntimeError('targeted exporter failed')
    monkeypatch.setattr('app.ghidra.provenance_export.run_export',fail);order.clear()
    report=run(dict.fromkeys(OPTIONS,True))
    assert order==['export15','analyze15']
    stages=report['targeted_rva_v158']['stages']
    assert stages['v0.15.1']['status']=='FAILED' and stages['v0.15.2']['status']=='BLOCKED'
