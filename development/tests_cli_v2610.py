"""Real shared export, cache safety and CLI parser integration (no Qt/Ghidra)."""
import io
import json
import shutil
from pathlib import Path
import pytest
from app import cli
from app.cli_operations import export_results,cache_command,request_inputs
from app.core.cache_manager import OperationGate
from app.reports.pattern_export import destination,output_files
from tests_qt_main_v2110 import prepared
from tests_cache_manager import populate
from tests_cli_v2600 import fixtures,single,parse


def test_real_cli_export(prepared,tmp_path):
    fmt,v,plan,exporter=prepared
    ref=tmp_path/'reference.toml';exporter(plan,ref,approved=True)
    out=io.StringIO();err=io.StringIO()
    dest=destination(v['out'],'single',fmt,plan['pair_identity']['target_sha256'])
    before={p:p.read_bytes() for p in Path(v['out']).rglob('*') if p.is_file()}
    assert export_results(v['out'],fmt,{'single':v},stdout=out,stderr=err)==0,err.getvalue()
    assert [p.read_bytes() for p in output_files(dest)]==[p.read_bytes() for p in output_files(ref)]
    assert all(p.read_bytes()==b for p,b in before.items())
    times=[p.stat().st_mtime_ns for p in output_files(dest)]
    assert export_results(v['out'],fmt,{'single':v},stdout=out,stderr=err)==5
    assert export_results(v['out'],fmt,{'single':v},True,stdout=out,stderr=err)==0
    assert times==[p.stat().st_mtime_ns for p in output_files(dest)]
    with Path(v['target']).open('ab') as f:f.write(b'changed')
    assert export_results(v['out'],fmt,{'single':v},True,stdout=out,stderr=err)==5
    assert 'SHA-256' in out.getvalue()


def test_batch_export(prepared,tmp_path):
    fmt,v,plan,_=prepared;root=tmp_path/'batch';root.mkdir()
    vals={}
    for slot in ('steamclient','steamui'):
        shutil.copytree(v['out'],root/slot);vals[slot]=v
    (root/'batch_summary.json').write_text('{"status":"OK"}')
    out=io.StringIO();err=io.StringIO()
    assert export_results(root,fmt,vals,stdout=out,stderr=err)==0,err.getvalue()
    for s in vals:
        assert all(p.is_file() for p in output_files(destination(root,s,fmt,plan['pair_identity']['target_sha256'],True)))


def test_both_skips_missing_interface(prepared,tmp_path):
    fmt,v,plan,_=prepared
    if fmt!='functions':pytest.skip('functions fixture only')
    p=Path(v['out'])/'analysis_summary.json';data=json.loads(p.read_text());data['interface_toml_v159']={'status':'NEEDS_SOURCE_INTERFACE_TEMPLATE'};p.write_text(json.dumps(data))
    out=io.StringIO();err=io.StringIO()
    assert export_results(v['out'],'both',{'single':v},stdout=out,stderr=err)==0
    assert 'Пропуск' in err.getvalue()
    assert export_results(v['out'],'interfaces',{'single':v},stdout=out,stderr=err)==5


def test_cache_preview_remove_clear(tmp_path,monkeypatch):
    root=tmp_path/'cache';p,db,vt,q,c=populate(root)
    monkeypatch.setattr('app.cli_operations.application_root',lambda:tmp_path/'app')
    rel=p.relative_to(root).as_posix();out=io.StringIO();err=io.StringIO()
    def run(action,*args):return cache_command(parse('cache',action,'--cache',str(root),*args),stdout=out,stderr=err)
    assert run('list')==0 and rel in out.getvalue()
    assert run('info')==0 and run('verify')==0
    assert run('remove',rel)==0 and p.exists()
    assert run('remove',rel,'--yes','--protect',str(p/'DLLAnalysis.rep'/'db'))==1 and p.exists()
    assert run('remove',rel,'unknown','--yes')==1 and p.exists()
    assert run('remove',rel,'--yes')==0 and not p.exists()
    assert run('clear')==0 and db.exists()
    assert run('clear','--yes')==0 and not any(x.exists() for x in (db,vt,q,c))
    assert (root/'unknown'/'keep.json').is_file() and (root/'source_location_overrides').is_dir()


def test_cache_respects_lock_and_gui_settings(tmp_path,monkeypatch):
    from app.ui.shared.preferences import save_preferences
    root=tmp_path/'cache';p,db,*_=populate(root)
    app=tmp_path/'app';app.mkdir()
    save_preferences(app/'qt_settings.json',{'db':str(db/'target_functions.mv.db')})
    before=(app/'qt_settings.json').read_bytes()
    monkeypatch.setattr('app.cli_operations.application_root',lambda:app)
    out=io.StringIO();err=io.StringIO()
    args=parse('cache','clear','--cache',str(root),'--yes')
    gate=OperationGate();gate.acquire()
    try:assert cache_command(args,stdout=out,stderr=err)==1 and p.exists()
    finally:gate.release()
    assert cache_command(args,stdout=out,stderr=err)==0 and db.exists() and not p.exists()
    assert (app/'qt_settings.json').read_bytes()==before


def test_automatic_export_config_and_status(tmp_path,monkeypatch):
    fixtures(tmp_path);monkeypatch.chdir(tmp_path)
    p=tmp_path/'config.json';p.write_text(json.dumps({'export':'both','overwrite':True}))
    seen=[]
    def fake(request,log,**kw):seen.append(kw);return 0
    monkeypatch.setattr(cli,'execute',fake)
    assert cli.main(single()+['--config',str(p)])==0 and seen[-1]=={'export_mode':'both','overwrite':True}
    assert cli.main(single()+['--config',str(p),'--export','none'])==0 and seen[-1]['export_mode']=='none'
    p.write_text('{"export":"bad"}');assert cli.main(single()+['--config',str(p)])==2


@pytest.mark.parametrize('status,expected', [('OK',0),('PARTIAL',4),('FAILED',1),('CANCELLED',130)])
def test_automatic_export_only_after_success(tmp_path,monkeypatch,status,expected):
    import queue
    fixtures(tmp_path);req,_,_=cli.build_request(parse(*single()),tmp_path)
    class Operation:
        def __init__(self,request):self.events=queue.Queue()
        def start(self):self.events.put(('finished',dict(status=status,folder=str(tmp_path),summary={})))
        def alive(self):return False
    calls=[]
    monkeypatch.setattr(cli,'export_results',lambda *a,**k:calls.append(a) or 0)
    assert cli.execute(req,operation_factory=Operation,stdout=io.StringIO(),stderr=io.StringIO(),export_mode='both')==expected
    assert bool(calls)==(status=='OK')
    if calls:assert calls[0][2]==request_inputs(req)
