"""Headless regression of latest-only reads, historical data and export readiness."""
import json,time,threading
from pathlib import Path
import pytest
from app.ui.qt_read_tasks import LatestRead,read_history,read_export
from app.reports.report_layout import initialize_layout

def settle(task):
    seen=[];until=time.monotonic()+5
    while task.active and time.monotonic()<until:
        r=task.poll()
        if r is not None:seen.append(r)
        time.sleep(.005)
    assert not task.active
    return seen

def test_read_latest_only():
    task=LatestRead();release=threading.Event();calls=[]
    def work(n):
        calls.append(n)
        if n==1:assert release.wait(3)
        return n
    task.submit(work,1);task.submit(work,2);task.submit(work,3);release.set()
    assert settle(task)==[(3,None)] and calls==[1,3]

def test_read_invalidation():
    task=LatestRead();task.submit(lambda:'old');task.invalidate();assert settle(task)==[]
    def fail():raise ValueError('invalid')
    task.submit(fail);assert settle(task)==[(None,'invalid')]

def test_saved_history(tmp_path):
    root=initialize_layout(tmp_path);(root/'analysis_summary.json').write_text(json.dumps({'target':{'name':'sample.dll'},'pipeline':{'status':'OK'}}));(root/'execution.log').write_text('[12:00:00] custom log\n',encoding='utf8')
    folder,text,pairs,records=read_history(tmp_path,False)
    assert folder==tmp_path and not pairs and 'custom log' in records[0][0] and records[0][1]
    with pytest.raises(ValueError):read_history(tmp_path,True)

def test_export_snapshot(tmp_path,monkeypatch):
    import app.ui.qt_read_tasks as m
    monkeypatch.setattr(m,'contexts',lambda *args:{'single':{'out':str(tmp_path)}})
    monkeypatch.setattr(m,'availability',lambda v,f,h:(f=='functions','reason'))
    key=('folder',False,True,{},{});formats=(('single','functions'),('single','interfaces'),('steamclient','functions'))
    returned,values,valid=read_export(key,{},{},tmp_path,False,tmp_path,True,formats)
    assert returned==key and valid=={('single','functions'):(True,'reason'),('single','interfaces'):(False,'reason'),('steamclient','functions'):(False,'Нет отчёта анализа')}

def test_source_changes():
    src=Path(__file__).parent.parent.joinpath('app/ui/qt_main.py').read_text(encoding='utf8')
    assert "label('Реальный анализ'" not in src and "label('DLL Analyzer','brand')" not in src
    assert "self.diagnostics_page.set_folder(payload,bool(self.current_mode),allocated=True)" in src
