"""No dependency on the removed GUI, including dynamically used diagnostics."""
import ast
from pathlib import Path
import subprocess
import sys

ROOT=Path(__file__).parent.parent
def test_no_removed_toolkit_imports():
    for file in ROOT.rglob('*.py'):
        if any(x.startswith('.') or x=='__pycache__' for x in file.relative_to(ROOT).parts):continue
        for node in ast.walk(ast.parse(file.read_bytes())):
            names=[a.name for a in node.names] if isinstance(node,ast.Import) else [node.module or ''] if isinstance(node,ast.ImportFrom) else []
            assert not any(n.split('.')[0] in ('tkinter','tkinterdnd2','_tkinter') for n in names), file
    for name in ('run_legacy.bat','build_exe.bat','gui_style.py','gui_scroll.py','gui_log.py','qt_ui/prototype.py'):
        assert not (ROOT/name).exists()

def test_headless_imports_without_toolkit():
    code='''
import sys, importlib.abc
class Block(importlib.abc.MetaPathFinder):
    def find_spec(self,fullname,path=None,target=None):
        if fullname.split('.')[0] in ('tkinter','tkinterdnd2','_tkinter'):
            raise AssertionError('Unexpected legacy toolkit import: '+fullname)
sys.meta_path.insert(0,Block())
from app.core import analyzer_app; from app.ghidra import external_bsim as legacy_bsim; from app.ui import qt_backend; from app.ui import qt_diagnostic_runners; from app.ui import qt_diagnostic_tools
from app.ui import qt_report_data; from app.ui import qt_report_extra_data; from app.ui import qt_report_text_data; from app.ui import qt_export; from app.ui import qt_results_tools
from app.ui import qt_cache_tools; from app.ui import qt_settings_tools; from app.ui import qt_read_tasks; from app.ui import qt_theme_data
from app.ui.qt_results_tools import SPECS
from app.diagnostics.diagnostic_availability import RULES
from app.core.pipeline_control import OPTIONS
assert len(SPECS)==40 and len(RULES)==33 and len(OPTIONS)==25
'''
    p=subprocess.run([sys.executable,'-c',code],cwd=ROOT,capture_output=True,text=True,timeout=30)
    assert p.returncode==0,p.stderr
