"""Regression tests for actual saved-plan exporters and phase log delivery."""
import json, queue, time
from pathlib import Path
import pytest
from app.core.cache_manager import OperationGate
from app.ui.qt_export import ExportOperation, contexts, availability
from app.ui.qt_log_tools import important
from app.ui.qt_backend import AnalysisOperation
from app.core.analysis_control import PHASES, phase, detail
from app.reports.report_layout import initialize_layout, report_root
from tests_qt_backend_v2100 import collect
from app.reports.pattern_export import destination, output_files

@pytest.fixture(params=['functions','interfaces'])
def prepared(request):
    fmt=request.param
    if fmt=='functions':
        from tests_v158 import ExportTestsV158
        from app.reports.rva_final import build_plan,write_plan,save_full_toml as exporter
        f=ExportTestsV158();f.setUp();f.dispatch()
        values=dict(known=str(f.k),target=str(f.t),toml=str(f.ref),out=str(f.out),interface_toml='',vt='')
        plan=build_plan(f.ref,f.k,f.t,f.out)
    else:
        from tests_v159 import InterfaceExportTests
        from app.analysis.interface_toml import build_plan,write_plan,save_toml as exporter
        f=InterfaceExportTests();f.setUp()
        values=dict(known=str(f.known),target=str(f.target),toml=str(f.regular),out=str(f.out),interface_toml=str(f.template),vt=str(f.vt))
        plan=build_plan(f.known,f.target,f.regular,f.template,f.out,f.vt)
    try:
        assert plan['summary']['safe_to_write'];write_plan(plan)
        p=Path(values['out'])/'analysis_summary.json';s=json.loads(p.read_text());s['pipeline']={'status':'OK'};s['final_rva_v158' if fmt=='functions' else 'interface_toml_v159']=plan['summary'];p.write_text(json.dumps(s))
        yield fmt,values,plan,exporter
    finally:f.doCleanups()

def run_export(v,fmt,tmp_path,yes=True,historical=True):
    op=ExportOperation(v['out'],{'single':v},[('single',fmt)],historical,OperationGate(tmp_path/'gate'))
    op.start();events=[]
    try:
        while True:
            kind,data=op.events.get(timeout=10);events.append((kind,data))
            if kind=='confirm':op.answer(yes)
            if kind=='finished':break
    finally:
        if op.alive():op.answer(False)
        op.thread.join(10)
    assert not op.alive();return events,data

def test_real_history_export_identical(prepared,tmp_path):
    fmt,v,plan,exporter=prepared;root=Path(v['out']);ref=tmp_path/'reference.toml';exporter(plan,ref,approved=True)
    before={p:p.read_bytes() for p in root.rglob('*') if p.is_file()}
    assert availability(v,fmt)[0]
    events,(outcomes,paths)=run_export(v,fmt,tmp_path)
    assert outcomes[0].endswith(': OK'),outcomes
    dest=destination(root,'single',fmt,plan['pair_identity']['target_sha256'])
    assert [p.read_bytes() for p in output_files(dest)]==[p.read_bytes() for p in output_files(ref)]
    assert all(p.read_bytes()==b for p,b in before.items())
    times=[p.stat().st_mtime_ns for p in output_files(dest)]
    events,(outcomes,paths)=run_export(v,fmt,tmp_path)
    assert outcomes[0].endswith(': OK') and [p.stat().st_mtime_ns for p in output_files(dest)]==times
    assert any('Файлы уже существуют' in data[1] for k,data in events if k=='confirm')

def test_cancel_and_sha_mismatch(prepared,tmp_path):
    fmt,v,plan,_=prepared;events,(outcomes,paths)=run_export(v,fmt,tmp_path,False)
    assert outcomes[0].endswith(': отменён') and not paths
    assert not (Path(v['out'])/'pattern').exists()
    with Path(v['target']).open('ab') as f:f.write(b'changed')
    events,(outcomes,paths)=run_export(v,fmt,tmp_path)
    assert 'SHA-256' in outcomes[0] and not paths and not any(k=='confirm' for k,_ in events)

def test_fresh_export(prepared,tmp_path):
    fmt,v,plan,_=prepared;events,(outcomes,paths)=run_export(v,fmt,tmp_path,historical=False)
    assert outcomes[0].endswith(': OK'),outcomes
    assert len(paths)==2 and all(Path(p).is_file() for p in paths)

def test_phase_events_not_coalesced(tmp_path,monkeypatch):
    from tests_qt_backend_v2100 import request as make_request
    req=make_request(tmp_path,monkeypatch)
    def runner(*args,progress,**kwargs):
        initialize_layout(args[-1]);phase(PHASES[0]);detail('detail');phase(PHASES[1]);phase(PHASES[2]);progress('technical line');return {'result_dir':args[-1],'pipeline':{'status':'OK'}}
    op=AnalysisOperation(req,runner,OperationGate(tmp_path/'gate'));op.start();events,result=collect(op)
    lines=[v for k,v in events if k=='phase_log'];assert len(lines)==6
    assert all(important(x) for x in lines)
    raw=(report_root(result['folder'])/'execution.log').read_text();assert all(x in raw for x in lines)
    assert 'technical line' in raw and not important('technical line')

def test_independent_batch_contexts(tmp_path):
    root=tmp_path/'batch';root.mkdir();(root/'steamclient').mkdir();(root/'steamui').mkdir()
    vals=contexts({'steamclient.known':'a.dll','steamui.known':'b.dll','steamclient.toml':'a.toml','steamui.toml':'b.toml'},{'steamclient.target':'c.dll','steamui.target':'d.dll'},root,True,tmp_path,False)
    assert vals['steamclient']['known']==str(tmp_path/'a.dll') and vals['steamui']['target']==str(tmp_path/'d.dll')
    with pytest.raises(ValueError):contexts({}, {}, root,False,tmp_path)

def test_batch_same_hash_partial_and_namespace(prepared,tmp_path):
    import shutil
    fmt,v,plan,_=prepared;root=tmp_path/'batch';root.mkdir()
    values={}
    for slot in ('steamclient','steamui'):
        shutil.copytree(v['out'],root/slot);values[slot]={**v,'out':str(root/slot)}
    op=ExportOperation(root,values,[('steamclient',fmt),('steamui',fmt)],True,OperationGate(tmp_path/'gate'));op.start()
    confirms=0
    try:
        while True:
            kind,data=op.events.get(timeout=10)
            if kind=='confirm':confirms+=1;op.answer(confirms==1)
            if kind=='finished':break
    finally:
        if op.alive():op.answer(False)
        op.thread.join(10)
    outcomes,paths=data;assert confirms==2 and outcomes[0].endswith(': OK') and outcomes[1].endswith(': отменён'),outcomes
    assert len(paths)==2 and all(Path(p).is_file() for p in paths)
    assert Path(paths[0]).name.startswith('steamclient_')
    assert not destination(root,'steamui',fmt,plan['pair_identity']['target_sha256'],True).exists()
