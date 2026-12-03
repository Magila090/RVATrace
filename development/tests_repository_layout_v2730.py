"""Repository layout and unfrozen local setup integration."""
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys

from tests_local_setup_v2710 import setup
from tests_packaging_v2700 import ROOT, build

LOCAL_DIRS = ('dependencies/ghidra', 'dependencies/jdk', 'reference/dll',
              'reference/toml/client', 'reference/toml/ui', 'reference/toml/ipc')


def test_source_tree_keeps_empty_folders():
    for name in LOCAL_DIRS:
        folder = ROOT / name
        assert folder.is_dir()
        assert (folder / '.gitkeep').is_file()
    assert not (ROOT / 'developer_docs/history').exists()


def test_repository_readme_relative_links():
    text = (ROOT / 'README.md').read_text(encoding='utf-8')
    links = re.findall(r'\]\(([^)]+)\)', text) + re.findall(r'(?:href|src)="([^"]+)"', text)
    for link in links:
        if '://' not in link:
            assert (ROOT / link).is_file(), link
    assert '```mermaid' in text


def test_real_source_root_discovery_outside_cwd(tmp_path):
    # Copy only source and fixture inputs, then import it in a fresh Python process.
    root = setup(tmp_path / 'source tree')
    shutil.copytree(ROOT / 'app', root / 'app', ignore=shutil.ignore_patterns('__pycache__', '*.pyc'))
    caller = tmp_path / 'another cwd'; caller.mkdir()
    env = dict(os.environ, PYTHONPATH=str(root), PYTHONDONTWRITEBYTECODE='1')
    env.pop('GHIDRA_HOME', None)
    script = '''
from pathlib import Path
from app import paths, local_setup, cli
from app.ui.qt_backend import DEFAULTS
from app.ui.shared.path_validation import resolve_path
import os, sys
root = Path(sys.argv[1])
assert not getattr(sys, 'frozen', False)
assert paths.application_root() == root
assert local_setup.bundled_ghidra() == root/'dependencies/ghidra'
assert local_setup.bundled_jdk() == root/'dependencies/jdk'
d = local_setup.gui_defaults(DEFAULTS)
assert d['ghidra'] == './dependencies/ghidra'
assert d['steamclient.known'] == './reference/dll/steamclient64.dll'
assert d['steamui.known'] == './reference/dll/SteamUI.dll'
assert d['steamclient.interface_toml'].endswith('.toml')
assert local_setup.local_reference('steamui')['known'] == root/'reference/dll/SteamUI.dll'
assert local_setup.ghidra_environment([str(root/'dependencies/ghidra/support/analyzeHeadless.bat')], {})['JAVA_HOME'] == str(root/'dependencies/jdk')
assert Path.cwd() != root
'''
    subprocess.run([sys.executable, '-c', script, str(root)], cwd=caller, env=env, check=True, timeout=30)


def test_packaging_copies_local_data_only(tmp_path):
    source = tmp_path / 'source'; source.mkdir()
    for name in ('ghidra_scripts', 'configs', 'docs', 'app/ui/qt_ui'):
        shutil.copytree(ROOT / name, source / name)
    shutil.copy2(ROOT/'README.md', source/'README.md')
    for name in LOCAL_DIRS:
        d = source/name; d.mkdir(parents=True, exist_ok=True)
        (d/'local-example.txt').write_bytes(name.encode())
        (d/'.gitkeep').touch()
        (d/'nested').mkdir()
        (d/'nested/license.txt').write_text('fixture license')
    for name in ('analysis_cache', 'results', 'results_batch', 'developer_docs', 'development'):
        d = source/name; d.mkdir()
        (d/'private-example.txt').write_text('must not ship')
    (source/'qt_settings.json').write_text('{}')
    dest = tmp_path/'release'; dest.mkdir()
    build.copy_editable_resources(source, dest)
    for name in LOCAL_DIRS:
        assert (dest/name/'local-example.txt').read_bytes() == name.encode()
        assert (dest/name/'nested/license.txt').read_text() == 'fixture license'
        assert not (dest/name/'.gitkeep').exists()
    assert not (dest/'README.md').exists()
    assert (dest/'README.txt').read_bytes() == (source/'docs/README.txt').read_bytes()
    assert not list(dest.rglob('private-example.txt'))
    assert not (dest/'qt_settings.json').exists()


def test_packaging_missing_and_empty_local_dirs(tmp_path):
    source = tmp_path / 'source'; source.mkdir()
    for name in ('ghidra_scripts', 'configs', 'docs', 'app/ui/qt_ui'):
        shutil.copytree(ROOT / name, source / name)
    empty = source / LOCAL_DIRS[0]; empty.mkdir(parents=True)
    (empty / '.gitkeep').touch()
    dest = tmp_path / 'release'; dest.mkdir()
    build.copy_editable_resources(source, dest)
    for name in LOCAL_DIRS:
        assert (dest/name).is_dir() and not list((dest/name).iterdir())
    assert (empty/'.gitkeep').exists()
    assert not (source/LOCAL_DIRS[1]).exists()
