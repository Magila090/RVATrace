import io
import json
import subprocess
import sys
from pathlib import Path
import pytest
from app import cli
from app.cli_events import EventWriter
from app.cli_operations import export_results
from app.core.analysis_control import phase, PHASES, detail, checkpoint
from app.core.cache_manager import OperationGate
from app.reports.report_layout import initialize_layout, report_root
from app.ui.qt_backend import AnalysisOperation
from tests_cli_v2600 import fixtures, parse, single, batch
from tests_cache_manager import populate
from tests_qt_main_v2110 import prepared

ROOT=Path(__file__).resolve().parent.parent
def records(raw):
    data=[json.loads(line) for line in raw.splitlines()]
    assert all(d['schema_version']==1 and d['sequence']==i+1 for i,d in enumerate(data))
    return data

@pytest.mark.parametrize('args,code', [(['--version'],0),(['--help'],0),(['analyze'],2),(['bad'],2),(['analyze','--list-algorithms'],0)])
def test_machine_process(tmp_path,args,code):
    proc=subprocess.run([sys.executable,str(ROOT/'rvatrace_cli.py'),*args,'--json'],cwd=tmp_path,capture_output=True,text=True)
    assert proc.returncode==code
    events=records(proc.stdout)
    assert events[-1]['event']=='completed' and events[-1]['exit_code']==code
    assert sum(e['event']=='completed' for e in events)==1
    if '--version' in args:assert events[0]['version']=='1.0.0'
    if '--list-algorithms' in args:assert len(next(e for e in events if e['event']=='algorithms')['options'])==25

@pytest.mark.parametrize('double',[False,True])
@pytest.mark.parametrize('mapped',[0,1])
def test_actual_worker_events(tmp_path,double,mapped):
    fixtures(tmp_path); req,_,_=cli.build_request(parse(*(batch() if double else single())),tmp_path)
    def runner(*args,progress,**kwargs):
        folder=initialize_layout(args[-1]);phase(PHASES[0]);detail(('Проверка',.5),True);phase(PHASES[1]);progress('test log')
        data={'result_dir':str(folder),'pipeline':{'status':'OK'},'final_rva_v158':{'mapped':mapped,'total':1,'safe_to_write':bool(mapped)}}
        (report_root(folder)/'analysis_summary.json').write_text(json.dumps(data));return data
    def factory(r):return AnalysisOperation(r,runner,OperationGate(tmp_path/'gate'))
    stream=io.StringIO();err=io.StringIO()
    result=cli.execute(req,operation_factory=factory,stdout=err,stderr=err,event=EventWriter(stream))
    assert result==(0 if mapped else 4)
    ev=records(stream.getvalue());prog=[e for e in ev if e['event']=='progress']
    assert prog[-1]['percent']==100 and any(e['detail_fraction']==.5 for e in prog)
    assert all(a['percent']<=b['percent'] for a,b in zip(prog,prog[1:]))
    assert set(ev[-1]['pairs'])=={j.slot for j in req.jobs}
    assert all(p['rva']['mapped']==mapped for p in ev[-1]['pairs'].values())
    assert 'test log' not in stream.getvalue()


def test_export_events(prepared):
    fmt,v,_,_=prepared;stream=io.StringIO();text=io.StringIO()
    code=export_results(v['out'],fmt,{'single':v},stdout=text,stderr=text,event=EventWriter(stream))
    assert code==0
    e=records(stream.getvalue());assert e[0]['event']=='export_started' and e[-1]['event']=='export_completed'
    assert len(e[-1]['files'])==2 and all(Path(p).is_file() for p in e[-1]['files'])
    assert export_results(v['out'],fmt,{'single':v},stdout=text,stderr=text,event=EventWriter(io.StringIO()))==5


def test_cache_json_and_codes(tmp_path,capsys,monkeypatch):
    root=tmp_path/'cache';p,*_=populate(root)
    monkeypatch.setattr('app.cli_operations.application_root',lambda:tmp_path/'app')
    assert cli.main(['cache','list','--cache',str(root),'--json'])==0
    ev=records(capsys.readouterr().out); assert any(e['event']=='cache_entry' for e in ev)
    assert cli.main(['--json','cache','remove','--cache',str(root),'unknown','--yes'])==6
    ev=records(capsys.readouterr().out);assert ev[-1]['exit_code']==6 and p.exists()
    assert cli.main(['cache','clear','--cache',str(root),'--json'])==0
    ev=records(capsys.readouterr().out);assert next(e for e in ev if e['event']=='cache_selection')['dry_run'] and p.exists()


def test_cancel_cooperative(tmp_path):
    import queue
    fixtures(tmp_path);req,_,_=cli.build_request(parse(*single()),tmp_path)
    class Events:
        def __init__(self):self.calls=0
        def get(self,timeout):
            self.calls+=1
            if self.calls==1:raise KeyboardInterrupt
            return 'finished',{'status':'CANCELLED','folder':'','summary':{}}
    class Operation:
        def __init__(self,r):self.events=Events();self.cancelled=False
        def start(self):pass
        def cancel(self):self.cancelled=True
        def alive(self):return False
    s=io.StringIO();err=io.StringIO()
    assert cli.execute(req,operation_factory=Operation,stdout=err,stderr=err,event=EventWriter(s))==130
    assert [e['event'] for e in records(s.getvalue())]==['cancel_requested','analysis_completed']


def test_stdout_isolated(tmp_path,capsys,monkeypatch):
    fixtures(tmp_path);monkeypatch.chdir(tmp_path)
    def fake(*a,**kw):
        print('accidental human stdout');kw['event']('progress',percent=50);return 0
    monkeypatch.setattr(cli,'execute',fake)
    assert cli.main(single()+['--json'])==0
    out,err=capsys.readouterr();assert 'accidental human stdout' in err
    assert [e['event'] for e in records(out) if e['event']!='warning']==['started','progress','completed']
