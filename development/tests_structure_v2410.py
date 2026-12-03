"""Regression checks for package paths and unchanged entry-point contracts."""
import ast
import importlib
from pathlib import Path
import subprocess
import sys
from app.paths import application_root, ghidra_scripts_dir
from app.core import cache_engine
from app.ghidra import external_bsim as legacy_bsim
from app.ui.qt_theme_data import BASE, icon_dir, stylesheet
from app.diagnostics import independent_rva_audit as experimental_v155, decompiler_audit as experimental_v156

ROOT=Path(__file__).resolve().parent.parent
def test_roots_independent_of_cwd(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    assert application_root()==ROOT==cache_engine.app_dir()==legacy_bsim.app_base_dir()
    assert ghidra_scripts_dir()==ROOT/'ghidra_scripts'==cache_engine.resource_dir()==legacy_bsim.resource_dir()
    assert BASE==ROOT/'app/ui/qt_ui'
    assert len(list(ghidra_scripts_dir().glob('*.java')))==26
    assert len(list(ghidra_scripts_dir().glob('*.py')))==2
    for theme in ('light','dark'):
        assert len(list(icon_dir(theme).glob('*.svg')))==16
        assert stylesheet(theme)

def test_dynamic_modules_and_exporter_paths():
    tree=ast.parse((ROOT/'app/core/analyzer_app.py').read_text(encoding='utf8'))
    stages=next(ast.literal_eval(n.value) for n in ast.walk(tree) if isinstance(n,ast.Assign) and any(isinstance(t,ast.Name) and t.id=='stages' for t in n.targets))
    assert len(stages)==5
    for _,e,a in stages:
        assert callable(importlib.import_module(e).run_export)
        assert callable(importlib.import_module(a).run)
    for suite in (experimental_v155,experimental_v156):
        for _,name in suite.MODULES:
            assert callable(importlib.import_module(name).run)
    for suffix, name in (('15', 'recovery_feature_export'), ('151', 'provenance_export'), ('152', 'deep_dataflow_export'), ('153', 'interface_owner_export'), ('154', 'extended_owner_export'), ('156', 'targeted_decompiler_export'), ('157', 'abi_origin_export')):
        module=importlib.import_module('app.ghidra.'+name)
        if suffix=='15':assert (module.script_dir()/'ExportExperimentalFeatures.java').is_file()
        else:assert module.script_file().is_file()

def test_cli_and_startup_script():
    result=subprocess.run([sys.executable,'-m','app.core.analyzer_app','--help'],cwd=ROOT,capture_output=True,text=True,timeout=30)
    assert result.returncode==0,result.stderr
    assert '--interface-toml' in result.stdout
    launcher=(ROOT/'run_qt.bat').read_text()
    assert '-m app.ui.qt_main' in launcher
    assert 'app\\ui\\qt_ui\\requirements.txt' in launcher

def test_no_flat_imports():
    modules={p.stem for p in (ROOT/'app').rglob('*.py') if p.name!='__init__.py'}|{'qt_ui'}
    for p in (ROOT/'app').rglob('*.py'):
        for node in ast.walk(ast.parse(p.read_text(encoding='utf8'))):
            names=([a.name for a in node.names] if isinstance(node,ast.Import) else [node.module or ''] if isinstance(node,ast.ImportFrom) and not node.level else [])
            assert not any(n.split('.')[0] in modules for n in names),(p,names)
