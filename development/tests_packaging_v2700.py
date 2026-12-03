import importlib.util
import json
import os
from pathlib import Path
import struct
import sys
import types
import pytest
from app import paths
from app.core import process_control

ROOT = Path(__file__).resolve().parent.parent
spec = importlib.util.spec_from_file_location('build_windows_helper', ROOT/'packaging/build_windows.py')
build = importlib.util.module_from_spec(spec); spec.loader.exec_module(build)


def test_frozen_resources_external_and_relocatable(tmp_path, monkeypatch):
    target = tmp_path/'moved application'; target.mkdir()
    cwd = tmp_path/'caller'; cwd.mkdir(); monkeypatch.chdir(cwd)
    monkeypatch.setattr(sys, 'frozen', True, raising=False)
    monkeypatch.setattr(sys, 'executable', str(target/'RVATrace-CLI.exe'))
    monkeypatch.setattr(sys, '_MEIPASS', str(target/'_internal'), raising=False)
    build.copy_editable_resources(ROOT,target)
    assert paths.application_root() == target
    assert paths.ghidra_scripts_dir() == target/'ghidra_scripts'
    assert paths.qt_resource_dir() == target/'resources/qt_ui'
    originals = sorted((ROOT/'ghidra_scripts').iterdir())
    assert len(originals) == 28
    assert all(p.read_bytes() == (paths.ghidra_scripts_dir()/p.name).read_bytes() for p in originals)
    for n in ('branding/rvatrace.ico','style.qss','catalog.json','icons/copy.svg','icons_dark/copy.svg'):
        assert (paths.qt_resource_dir()/n).is_file()
    assert not list(target.rglob('*.pyc'))
    assert not (target/'qt_settings.json').exists()
    assert not (target/'analysis_cache').exists()
    assert not (target/'results').exists()
    for n in ('single','batch'):
        cfg=json.loads((target/'configs'/f'{n}.example.json').read_text())
        assert (target/'configs'/cfg['cache']).resolve()==target/'analysis_cache'


def test_source_roots_unchanged():
    assert paths.application_root() == ROOT
    assert paths.qt_resource_dir() == ROOT/'app/ui/qt_ui'


def test_build_rejects_non_windows(monkeypatch):
    monkeypatch.setattr(sys,'platform','linux')
    with pytest.raises(SystemExit, match='Windows'):build.main()


def test_pe_subsystem(tmp_path):
    p=tmp_path/'sample.exe';raw=bytearray(256);raw[:2]=b'MZ';struct.pack_into('<I',raw,0x3c,0x80);raw[0x80:0x84]=b'PE\0\0'
    for n in (2,3):
        struct.pack_into('<H',raw,0x80+24+68,n);p.write_bytes(raw);assert build.pe_subsystem(p)==n
    p.write_bytes(b'bad')
    with pytest.raises(ValueError):build.pe_subsystem(p)


@pytest.mark.parametrize("with_base", [False, True])
def test_spec_two_exes_shared_collect(monkeypatch, tmp_path, with_base):
    from zipfile import ZipFile
    monkeypatch.setattr(sys, "path", list(sys.path))
    calls=[]
    fake=types.ModuleType('PyInstaller.utils.hooks');fake.collect_submodules=lambda p:[p+'.example']
    monkeypatch.setitem(sys.modules,'PyInstaller.utils.hooks',fake)
    def factory(kind):
        def make(*a,**kw):
            obj=types.SimpleNamespace(pure=[],scripts=[],binaries=[],datas=[])
            if kind=='Analysis' and with_base:
                base=tmp_path/'base_library.zip'
                count=sum(c[0]=='Analysis' for c in calls)
                with ZipFile(base,'w') as archive:
                    archive.writestr('common.pyc',b'common')
                    archive.writestr(('gui' if count==0 else 'cli')+'.pyc',b'example')
                obj.datas=[('base_library.zip',str(base),'DATA')]
            calls.append((kind,a,kw,obj));return obj
        return make
    namespace={'SPECPATH':str(ROOT/'packaging'),'workpath':str(tmp_path)}
    namespace.update({k:factory(k) for k in ('Analysis','PYZ','EXE','COLLECT')})
    exec(compile((ROOT/'packaging/RVATrace.spec').read_text(),'RVATrace.spec','exec'),namespace)
    exes=[c for c in calls if c[0]=='EXE'];collect=[c for c in calls if c[0]=='COLLECT']
    assert [c[2]['name'] for c in exes]==['RVATrace','RVATrace-CLI']
    assert [c[2]['console'] for c in exes]==[False,True]
    assert all(c[2]['exclude_binaries'] and c[2]['contents_directory']=='_internal' for c in exes)
    assert len(collect)==1 and collect[0][1][:2]==tuple(c[3] for c in exes)
    analyses=[c for c in calls if c[0]=='Analysis']
    assert 'PySide6.QtSvg' in analyses[0][2]['hiddenimports'] and 'PySide6' in analyses[1][2]['excludes']
    assert len({c[2]['name'] for c in calls if c[0]=='PYZ'})==2
    if with_base:
        a,b=[c[3].datas[0][1] for c in analyses];assert a==b
        with ZipFile(a) as archive:
            assert set(archive.namelist())=={'common.pyc','gui.pyc','cli.pyc'}


def test_external_environment_preserves_java(tmp_path):
    bundle=tmp_path/'internal'; java=tmp_path/'jdk/bin'; another=tmp_path/'internal-other'
    raw={'PATH':os.pathsep.join(map(str,[bundle,bundle/'qt',java,another])),'JAVA_HOME':str(java.parent)}
    env=process_control.external_environment(bundle,raw)
    assert env['PATH']==os.pathsep.join(map(str,[java,another])) and env['JAVA_HOME']==raw['JAVA_HOME']
    assert raw['PATH']!=env['PATH']


@pytest.mark.parametrize('fails',[False,True])
def test_frozen_windows_external_launch_restores_dll_directory(tmp_path,monkeypatch,fails):
    import ctypes
    calls=[];bundle=tmp_path/'internal'
    monkeypatch.setattr(sys,'platform','win32')
    monkeypatch.setattr(sys,'frozen',True,raising=False)
    monkeypatch.setattr(sys,'_MEIPASS',str(bundle),raising=False)
    def set_directory(value):calls.append(value);return 1
    monkeypatch.setattr(ctypes,'windll',types.SimpleNamespace(kernel32=types.SimpleNamespace(SetDllDirectoryW=set_directory)),raising=False)
    def popen(cmd,**kwargs):
        calls.append('launch')
        assert str(bundle) not in kwargs['env']['PATH']
        if fails:raise OSError('failed')
        return 'process'
    monkeypatch.setattr(process_control.subprocess,'Popen',popen)
    if fails:
        with pytest.raises(OSError,match='failed'):process_control.external_popen(['external'],env={'PATH':str(bundle)})
    else:assert process_control.external_popen(['external'],env={'PATH':str(bundle)})=='process'
    assert calls==[None,'launch',str(bundle)]
