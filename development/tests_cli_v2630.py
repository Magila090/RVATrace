"""Regression tests for the CLI audit fixes, without external Ghidra or Qt."""
import io
import json
from pathlib import Path
import shutil
import subprocess
import sys
import pytest
from app import cli
from app.cli_operations import export_results
from app.ui.shared.preferences import save_preferences
from tests_cli_v2600 import fixtures, single, batch, parse
from tests_cli_v2620 import records
from tests_cache_manager import populate
from tests_qt_main_v2110 import prepared
from tests_v159 import TEMPLATE

ROOT=Path(__file__).resolve().parent.parent
@pytest.mark.parametrize('args',[['--vers'],['analyze','--kn','x'],['analyze','--j'],['batch','--client-ref','x'],['export','--res','x'],['cache','clear','--y'],['cache','list','--ca','x'],['cache','remove','test','--ye']])
def test_exact_long_options(args):
    with pytest.raises(SystemExit) as exc:parse(*args)
    assert exc.value.code==2


def test_abbreviation_cannot_delete_cache(tmp_path):
    root=tmp_path/'cache';p,*_=populate(root)
    proc=subprocess.run([sys.executable,str(ROOT/'rvatrace_cli.py'),'cache','clear','--cache',str(root),'--y','--json'],capture_output=True,text=True)
    assert proc.returncode==2 and p.exists()
    assert records(proc.stdout)[-1]['exit_code']==2


@pytest.mark.parametrize('flag,name,content',[
    ('--known','bad.dll',b'not a PE'),
    ('--target','bad.dll',b'MZ'+b'\0'*254),
    ('--target','bad.dll',b'MZ'+b'\0'*58+b'\x00\x01\x00\x00'+b'\0'*192),
    ('--reference','bad.toml',b'[bad'),
    ('--interface-reference','bad.toml',b'[bad'),
    ('--interface-reference','bad.toml',b'[WrongTable]\nvalue=1'),
    ('--hints','bad.json',b'{invalid'),
    ('--hints','bad.json',b'{"0x1":"INVALID"}'),
    ('--bsim-json','bad.json',b'{invalid'),
    ('--bsim-json','bad.json',b'[]'),
    ('--bsim-json','bad.json',b'{"status":"ok","functions":[null]}'),
    ('--bsim-json','bad.json',b'{"status":"ok","functions":[{"matches":[false]}]}'),
])
def test_invalid_input_rejected_before_launch(tmp_path,monkeypatch,flag,name,content,capsys):
    fixtures(tmp_path);monkeypatch.chdir(tmp_path);(tmp_path/name).write_bytes(content)
    monkeypatch.setattr(cli,'execute',lambda *a,**k:pytest.fail('Analysis started despite invalid input'))
    assert cli.main(single()+[flag,name,'--json'])==3
    assert records(capsys.readouterr().out)[-1]['exit_code']==3
    assert not (tmp_path/'results').exists()


def test_optional_valid_inputs(tmp_path):
    fixtures(tmp_path)
    (tmp_path/'interfaces.toml').write_text(TEMPLATE)
    (tmp_path/'hints.json').write_text('{"0x1":"INSIDE_FUNCTION"}')
    (tmp_path/'bsim.json').write_text('{"status":"ok","functions":[]}')
    req,_,_=cli.build_request(parse(*single(),'--interface-reference','interfaces.toml','--hints','hints.json','--bsim-json','bsim.json'),tmp_path)
    assert req.jobs[0].kwargs['interface_reference_toml']==str(tmp_path/'interfaces.toml')


def test_override_and_duplicate_config(tmp_path,monkeypatch):
    fixtures(tmp_path);monkeypatch.chdir(tmp_path);cfg=tmp_path/'config.json'
    cfg.write_text('{"overwrite":true,"log":"verbose","interface_reference":null}')
    seen=[]
    monkeypatch.setattr(cli,'execute',lambda req,log,**kw:seen.append((log,kw)) or 0)
    assert cli.main(single()+['--config',str(cfg),'--normal','--no-overwrite'])==0
    assert seen[-1]==('normal',{'export_mode':'none','overwrite':False})
    for raw in ('{"overwrite":true,"overwrite":false}','{"unknown":{"x":1,"x":2}}','{"log":NaN}'):
        cfg.write_text(raw)
        assert cli.main(single()+['--config',str(cfg)])==2
    for flags in (['--normal','--quiet'],['--overwrite','--no-overwrite']):
        with pytest.raises(SystemExit):parse(*single(),*flags)


def test_cancelled_batch_null_folder(tmp_path):
    fixtures(tmp_path);req,_,_=cli.build_request(parse(*batch()),tmp_path)
    root=tmp_path/'run';root.mkdir();(root/'steamclient').mkdir()
    summary={'status':'CANCELLED','pairs':{'steamclient':{'status':'CANCELLED'},'steamui':{'status':'NOT_STARTED'}}}
    (root/'batch_summary.json').write_text(json.dumps(summary))
    pairs=cli.analysis_statistics(req,{'status':'CANCELLED','folder':str(root),'summary':summary})
    assert pairs['steamclient']['folder']==str(root/'steamclient')
    assert pairs['steamui']['folder'] is None
    assert pairs['steamui']['rva']['mapped'] is None


@pytest.mark.parametrize('manifest',['{','[]','{}','{"status":"bogus"}'])
def test_damaged_batch_is_rejected(prepared,tmp_path,manifest):
    fmt,v,_,_=prepared;root=tmp_path/'batch';root.mkdir()
    for slot in ('steamclient','steamui'):shutil.copytree(v['out'],root/slot)
    (root/'batch_summary.json').write_text(manifest)
    with pytest.raises(ValueError,match='batch_summary.json'):
        export_results(root,fmt,{s:v for s in ('steamclient','steamui')},stdout=io.StringIO(),stderr=io.StringIO())
    assert not (root/'pattern').exists()


def test_legacy_batch_without_manifest(prepared,tmp_path):
    fmt,v,_,_=prepared;root=tmp_path/'batch';root.mkdir()
    for slot in ('steamclient','steamui'):shutil.copytree(v['out'],root/slot)
    assert export_results(root,fmt,{s:v for s in ('steamclient','steamui')},stdout=io.StringIO(),stderr=io.StringIO())==0


def test_cache_listing_matches_removal_protection(tmp_path,monkeypatch,capsys):
    root=tmp_path/'cache';p,db,*_=populate(root);app=tmp_path/'app';app.mkdir()
    settings=app/'qt_settings.json';save_preferences(settings,{'db':str(db/'target_functions.mv.db')})
    original=settings.read_bytes();monkeypatch.setattr('app.cli_operations.application_root',lambda:app)
    def run(action,*args):
        assert cli.main(['cache',action,'--cache',str(root),'--json',*args])==0
        return records(capsys.readouterr().out)
    protect=['--protect',str(p/'DLLAnalysis.gpr')]
    listed=run('list',*protect);info=run('info',*protect);preview=run('clear',*protect)
    allowed={e['id'] for e in listed if e['event']=='cache_entry' and e['deletable']}
    assert db.relative_to(root).as_posix() not in allowed and p.relative_to(root).as_posix() not in allowed
    assert next(e for e in info if e['event']=='cache_summary')['deletable']==len(allowed)
    assert set(next(e for e in preview if e['event']=='cache_selection')['ids'])==allowed
    assert settings.read_bytes()==original and p.exists() and db.exists()


def test_invalid_preferences_fail_closed(tmp_path,monkeypatch,capsys):
    root=tmp_path/'cache';p,*_=populate(root);app=tmp_path/'app';app.mkdir()
    (app/'qt_settings.json').write_text('{invalid')
    monkeypatch.setattr('app.cli_operations.application_root',lambda:app)
    for action,flags in [('list',[]),('clear',['--yes'])]:
        assert cli.main(['cache',action,'--cache',str(root),'--json',*flags])==6
        assert records(capsys.readouterr().out)[-1]['exit_code']==6 and p.exists()


@pytest.mark.parametrize('command,name',[('analyze','single'),('batch','batch')])
def test_example_config_valid(command,name):
    path=ROOT/'configs'/f'{name}.example.json'
    config=cli.load_config(path,command)
    assert config['export']=='both' and config['overwrite'] is False
    assert all(key in config for key in ('ghidra','cache','output'))
    assert config['output']==str(ROOT/('results' if command=='analyze' else 'results_batch'))
