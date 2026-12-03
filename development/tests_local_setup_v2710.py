import hashlib
import os
import shutil
from pathlib import Path
import pytest
from app import local_setup, cli
from app.ui.qt_backend import DEFAULTS, prepare_request
from tests_cli_v2600 import fixtures, parse
from tests_cli_v2630 import TEMPLATE
from tests_packaging_v2700 import build, ROOT


def setup(root):
    fixtures(root)
    g=root/'dependencies/ghidra/support';g.mkdir(parents=True);(g/'analyzeHeadless.bat').touch();(g/'bsim.bat').touch()
    j=root/'dependencies/jdk/bin';j.mkdir(parents=True);(j/'java.exe').touch();(j/'javac.exe').touch()
    for slot,(name,role),src in zip(local_setup.ROLES,local_setup.ROLES.values(),('old.dll','old2.dll')):
        dll=root/'reference/dll'/name;dll.parent.mkdir(parents=True,exist_ok=True);shutil.copyfile(root/src,dll)
        digest=hashlib.sha256(dll.read_bytes()).hexdigest()
        dest=root/'reference/toml'/role/(digest+'.toml');dest.parent.mkdir(parents=True,exist_ok=True);shutil.copyfile(root/'ref.toml',dest)
        if slot=='steamclient':
            ipc=root/'reference/toml/ipc'/(digest+'.toml');ipc.parent.mkdir(parents=True);ipc.write_text(TEMPLATE)
    return root


def test_local_pair_and_move(tmp_path):
    root=setup(tmp_path/'old home');d=local_setup.gui_defaults(dict(DEFAULTS,ghidra=''),root)
    assert d['ghidra']=='./dependencies/ghidra' and d['steamclient.known']=='./reference/dll/steamclient64.dll'
    assert d['steamclient.interface_toml'].endswith('.toml') and d['steamui.interface_toml']==''
    root=root.rename(tmp_path/'new home')
    req,errors,_=prepare_request(d,{'steamclient.target':'new.dll','steamui.target':'new2.dll'},True,root)
    assert not errors and all(Path(j.values[1]).is_relative_to(root) for j in req.jobs)
    assert local_setup.gui_defaults(dict(DEFAULTS,ghidra=''),root)==d


def test_hash_mismatch_not_guessed(tmp_path):
    root=setup(tmp_path);dll=root/'reference/dll/steamclient64.dll'
    with dll.open('ab') as f:f.write(b'changed')
    assert local_setup.local_reference('steamclient',root)=={}
    assert local_setup.local_reference('steamui',root)


def test_saved_settings_have_priority(tmp_path):
    root=setup(tmp_path);p=root/'qt_settings.json';d=dict(DEFAULTS,ghidra='')
    assert local_setup.startup_defaults(d,p,root)['steamclient.known']
    p.touch();assert local_setup.startup_defaults(d,p,root)==d
    assert local_setup.gui_defaults(dict(d,ghidra='explicit'),root)['ghidra']=='explicit'


def test_cli_auto_matches_gui(tmp_path,monkeypatch):
    root=setup(tmp_path/'app');caller=tmp_path/'caller';caller.mkdir()
    monkeypatch.setattr(local_setup,'application_root',lambda:root);monkeypatch.delenv('GHIDRA_HOME',raising=False)
    args=['batch','--client-target',str(root/'new.dll'),'--ui-target',str(root/'new2.dll')]
    req,_,_=cli.build_request(parse(*args),caller)
    expected,errors,_=prepare_request(local_setup.gui_defaults(dict(DEFAULTS,ghidra=''),root),{'steamclient.target':'new.dll','steamui.target':'new2.dll'},True,root)
    assert not errors and [j.values for j in req.jobs]==[j.values for j in expected.jobs]
    assert req.jobs[0].kwargs['interface_reference_toml']==expected.jobs[0].kwargs['interface_reference_toml']
    assert req.base==str(caller/'results_batch')
    with pytest.raises(cli.ParameterError):cli.build_request(parse(*args,'--client-known',str(root/'old.dll')),caller)
    explicit,_,_=cli.build_request(parse(*args,'--ghidra',str(root/'ghidra'),'--client-known',str(root/'old.dll'),'--client-reference',str(root/'ref.toml')),caller)
    assert explicit.jobs[0].values[0]==str(root/'ghidra') and explicit.jobs[0].kwargs['interface_reference_toml'] is None


def test_jdk_local_only(tmp_path):
    root=setup(tmp_path);env={'Path':'system','Java_Home':'external'}
    cmd=[str(root/'dependencies/ghidra/support/bsim.bat')]
    out=local_setup.ghidra_environment(cmd,env,root)
    assert out['JAVA_HOME']==str(root/'dependencies/jdk') and out['Path']==str(root/'dependencies/jdk/bin')+os.pathsep+'system'
    assert env=={'Path':'system','Java_Home':'external'}
    assert local_setup.ghidra_environment([str(root/'ghidra/support/analyzeHeadless.bat')],env,root) is env
    (root/'dependencies/jdk/bin/javac.exe').unlink()
    assert local_setup.ghidra_environment(cmd,env,root) is env


def test_packaging_docs_and_empty_dependencies(tmp_path):
    dest=tmp_path/'release';dest.mkdir();build.copy_editable_resources(ROOT,dest)
    for p in ('docs/README.md','docs/GETTING_STARTED.md','docs/CLI_GUIDE.md','docs/PORTABLE_GUIDE.md','configs/batch.local.example.json'):
        assert (dest/p).is_file()
    for p in ('dependencies/ghidra','dependencies/jdk','reference/dll','reference/toml/client','reference/toml/ui','reference/toml/ipc'):
        assert (dest/p).is_dir() and not list((dest/p).iterdir())
    assert not (dest/'PROJECT_HANDOFF.md').exists() and not (dest/'CLI_GUIDE.md').exists()
