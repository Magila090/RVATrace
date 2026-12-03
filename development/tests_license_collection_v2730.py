"""License collection must preserve upstream bytes and report gaps."""
from pathlib import Path
from types import SimpleNamespace
import importlib.metadata
import json
from tests_packaging_v2700 import build, ROOT


def test_collect_original_license_files(tmp_path):
    home = tmp_path / 'python'; home.mkdir()
    (home/'LICENSE.txt').write_bytes(b'original python\r\n')
    packages = tmp_path/'packages'; packages.mkdir()
    entries = [Path('dist-1.0.dist-info/licenses/LGPL-3.0.txt'), Path('pkg/NOTICE'),
               Path('pkg/unrelated.py'), Path('../outside/LICENSE.txt')]
    for entry in entries[:3]:
        path = packages/entry; path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(b'original\r\n')
    def distribution(name):
        if name == 'PyInstaller':
            raise importlib.metadata.PackageNotFoundError(name)
        return SimpleNamespace(version='1.0', files=entries, locate_file=lambda p:packages/p)
    bundle = tmp_path/'release'; bundle.mkdir()
    report = build.collect_licenses(bundle, distribution=distribution, python_home=home)
    dest=bundle/'docs/licenses/collected'
    assert (dest/'Python/LICENSE.txt').read_bytes()==b'original python\r\n'
    for name in ('PySide6-Essentials','shiboken6','pyinstaller-hooks-contrib'):
        assert len(report['packages'][name]['files'])==2
        for entry in entries[:2]:
            assert (dest/name/entry).read_bytes()==b'original\r\n'
        assert not (dest/name/'pkg/unrelated.py').exists()
    assert 'PyInstaller' not in report['packages']
    assert any('PyInstaller' in x for x in report['warnings'])
    assert json.loads((dest/'inventory.json').read_text())==report
    assert str(tmp_path) not in (dest/'inventory.json').read_text()


def test_empty_license_inventory_reports_missing(tmp_path):
    bundle=tmp_path/'release';bundle.mkdir()
    report=build.collect_licenses(bundle, distribution=lambda _:SimpleNamespace(version='1.0',files=None),python_home=tmp_path/'missing')
    assert len(report['warnings'])==5
    assert report['python_license_files']==[]
    assert all(not x['files'] for x in report['packages'].values())


def test_general_license_files_are_copied(tmp_path):
    dest=tmp_path/'release';dest.mkdir();build.copy_editable_resources(ROOT,dest)
    for n in ('GPL-2','GPL-3','LGPL-3','Apache-2.0'):
        f=f'docs/licenses/{n}.txt'
        assert (dest/f).read_bytes()==(ROOT/f).read_bytes()
    assert not (dest/'developer_docs/RELEASE_LICENSES.md').exists()
