import json, threading, time
from pathlib import Path
import pytest
from app.ui.qt_backend import DEFAULTS, prepare_request, import_settings, AnalysisOperation, SLOTS
from app.ui.shared.preferences import save_preferences
from app.core.analysis_control import checkpoint, phase, PHASES
from app.reports.report_layout import initialize_layout, report_root
from app.core.cache_manager import OperationGate
from app.core.pipeline_control import OPTIONS


def request(tmp_path,monkeypatch,double=False):
    settings=dict(DEFAULTS,ghidra='g',cache='cache',single_results_base='results',batch_results_base='batch',toml='source.toml')
    main={}
    for slot in ('single',*SLOTS):
        old=tmp_path/(slot+'_old.dll');new=tmp_path/(slot+'_new.dll');old.write_bytes(slot.encode());new.write_bytes(slot.encode()+b'new')
        main[slot+'.target']=str(new)
        if slot=='single':main['single.known']=str(old)
        else:settings[slot+'.known']=str(old);settings[slot+'.toml']=slot+'.toml'
    monkeypatch.setattr('app.ui.qt_backend.path_issues',lambda *_:[])
    return prepare_request(settings,main,double,tmp_path)[0]

def collect(op):
    op.thread.join(5);assert not op.alive()
    events=[]
    while not op.events.empty():events.append(op.events.get_nowait())
    assert sum(k=='finished' for k,v in events)==1
    assert events[-1][0]=='finished'
    return events,events[-1][1]

@pytest.mark.parametrize('double',[False,True])
@pytest.mark.parametrize('state',['OK','PARTIAL','FAILED'])
def test_real_adapter_flow(tmp_path,monkeypatch,double,state):
    req=request(tmp_path,monkeypatch,double);calls=[];main=threading.get_ident()
    def runner(*args,progress,**kwargs):
        assert threading.get_ident()!=main
        folder=Path(args[-1]);assert folder.is_dir() and not list(folder.iterdir())
        calls.append((args,kwargs));out=initialize_layout(folder)
        phase(PHASES[0]);progress('sample log')
        if state=='FAILED':raise RuntimeError('sample failure')
        data={'result_dir':str(folder),'pipeline':{'status':state}}
        (out/'analysis_summary.json').write_text(json.dumps(data));return data
    op=AnalysisOperation(req,runner,OperationGate(tmp_path/'gate'));op.start();events,result=collect(op)
    assert result['status']==state
    folder=Path(result['folder']);assert folder.parent==Path(req.base)
    assert len(calls)==(2 if double else 1)
    for call,job in zip(calls,req.jobs):
        assert call[0][:4]==job.values and call[1]==job.kwargs
        assert all(call[1][v]==DEFAULTS[k] for k,v in OPTIONS.items())
        assert call[1]['grouped_results'] is True
    assert 'sample log' in (report_root(folder)/'execution.log').read_text()
    if double:assert json.loads((folder/'batch_summary.json').read_text())['status']==state
    elif state=='FAILED':assert (folder/'pipeline_failure.json').is_file()
    op2=AnalysisOperation(req,runner,OperationGate(tmp_path/'gate'));op2.start();_,second=collect(op2);assert second['folder']!=result['folder']

@pytest.mark.parametrize('double',[False,True])
def test_cooperative_stop(tmp_path,monkeypatch,double):
    req=request(tmp_path,monkeypatch,double);ready=threading.Event();calls=[]
    def runner(*args,progress,**kwargs):
        calls.append(args);initialize_layout(args[-1]);ready.set()
        while True:checkpoint();time.sleep(.005)
    gate=OperationGate(tmp_path/'gate');op=AnalysisOperation(req,runner,gate);op.start()
    assert ready.wait(3)
    op.cancel();events,result=collect(op);assert result['status']=='CANCELLED';assert len(calls)==1
    folder=Path(result['folder'])
    if double:assert json.loads((folder/'batch_summary.json').read_text())['pairs']['steamui']['status']=='NOT_STARTED'
    else:assert json.loads((folder/'pipeline_status.json').read_text())['status']=='CANCELLED'
    gate.acquire();gate.release()

def test_import_preserves_old_relative_paths(tmp_path):
    old=tmp_path/'old'/'settings.json';save_preferences(old,dict(DEFAULTS,cache='./cache',ghidra='g',**{'steamclient.known':'known.dll'}));before=old.read_bytes()
    loaded=import_settings(old);assert loaded['cache']==str(old.parent/'cache');assert loaded['steamclient.known']==str(old.parent/'known.dll');assert old.read_bytes()==before
    assert 'single.known' not in loaded and 'steamui.target' not in loaded

def test_validation_and_dependencies(tmp_path,monkeypatch):
    seen=[]
    def issues(ctx,base):seen.append(ctx);return ['Новая DLL: не указан файл','BSim: нет']
    monkeypatch.setattr('app.ui.qt_backend.path_issues',issues)
    settings=dict(DEFAULTS,auto_vt=False,vt='',local_alignment=True)
    req,errors,warnings=prepare_request(settings,{},False,tmp_path)
    assert errors and 'Новая DLL' in errors[0]
    assert any('BSim' in x for x in warnings) and any('local_alignment' in x for x in warnings)
    assert req.jobs[0].kwargs['auto_vt'] is False

def test_operation_lock(tmp_path,monkeypatch):
    req=request(tmp_path,monkeypatch);path=tmp_path/'gate';locked=OperationGate(path);locked.acquire()
    try:
        op=AnalysisOperation(req,lambda *a:None,OperationGate(path))
        with pytest.raises(RuntimeError):op.start()
        assert not Path(req.base).exists()
    finally:locked.release()
