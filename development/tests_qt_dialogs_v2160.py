"""Headless source audit for the live interface, plus optional real Qt dialog integration."""
import ast,importlib.util
from pathlib import Path
import pytest
ROOT=Path(__file__).resolve().parent.parent
LIVE=('qt_main','qt_cache_page','qt_diagnostics_page','qt_results_page','qt_paths','qt_manual_export','qt_report_windows','qt_report_extra_windows','qt_local_map')

def test_no_native_message_box_in_live_pages():
    calls=0
    for name in LIVE:
        tree=ast.parse((ROOT/'app/ui'/(name+'.py')).read_text(encoding='utf-8'))
        for node in ast.walk(tree):
            if isinstance(node,ast.ImportFrom) and node.module=='PySide6.QtWidgets':assert all(a.name!='QMessageBox' for a in node.names),name
            if isinstance(node,ast.Call) and isinstance(node.func,ast.Attribute) and isinstance(node.func.value,ast.Name) and node.func.value.id=='QMessageBox':calls+=1
    assert calls>=40

def test_live_pages_use_local_search_fields():
    for name in ('qt_main','qt_cache_page','qt_report_windows','qt_local_map'):
        tree=ast.parse((ROOT/'app/ui'/(name+'.py')).read_text(encoding='utf-8'))
        calls=[n.func.id for n in ast.walk(tree) if isinstance(n,ast.Call) and isinstance(n.func,ast.Name)]
        assert 'QLineEdit' not in calls and 'LocalLineEdit' in calls,name

def test_close_defers_completion_in_both_polls():
    for name in ('qt_main','qt_diagnostics_page'):
        tree=ast.parse((ROOT/'app/ui'/(name+'.py')).read_text(encoding='utf-8'))
        poll=next(n for n in ast.walk(tree) if isinstance(n,ast.FunctionDef) and n.name=='poll')
        assert any(isinstance(n,ast.If) and '_close_question' in ast.unparse(n.test) and 'terminal' in ast.unparse(n.test) for n in ast.walk(poll)),name

def test_qt_dialog_integration(tmp_path):
    if importlib.util.find_spec('PySide6') is None:pytest.skip('PySide6 not installed')
    import os,sys,subprocess
    env=dict(os.environ);env.setdefault('QT_QPA_PLATFORM','offscreen')
    result=subprocess.run([sys.executable,'-m','development.qt_dialog_test'],cwd=ROOT,env=env,capture_output=True,text=True,timeout=45)
    assert result.returncode==0,result.stdout+'\n'+result.stderr
