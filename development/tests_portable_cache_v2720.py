"""Offline cache relocation, version isolation, and legacy compatibility."""
import json
import os
from pathlib import Path
from unittest.mock import patch
import pytest
from app.core import cache_engine as c
from app.core.cache_manager import inventory
from app.analysis.focused_evidence import _verify_project
from app.analysis.short_wrapper import _projects
from app.analysis.evidence_union import load_union
from app.ghidra import external_bsim, vt_cache
from tests_v06 import make_fake_headless, make_pe
from tests_v091 import write_test_vt
from app.ghidra.vt_bridge import md5_file


def home(path, build='application.version=12.1.3\n'):
    make_fake_headless(path)
    if build is not None:
        (path/'Ghidra').mkdir()
        (path/'Ghidra/application.properties').write_text(build,encoding='utf-8')
    return path


def legacy(base,ghidra,sha,**overrides):
    folder=base/sha/('ghidra_'+c.legacy_ghidra_cache_id(ghidra));folder.mkdir(parents=True)
    (folder/'DLLAnalysis.gpr').write_text('known.dll');(folder/'DLLAnalysis.rep').mkdir()
    c.atomic_json(folder/'analysis_ok.json',dict({'dll_sha256':sha,'dll_name':'known.dll','cache_schema':2,'ghidra_build_fingerprint':c.ghidra_build_fingerprint(ghidra)},**overrides))
    return folder


@pytest.mark.skipif(os.name=='nt',reason='POSIX fake headless subprocess')
@pytest.mark.parametrize('schema', [1, 2])
def test_old_project_and_inventory_reused_after_move(tmp_path,monkeypatch,schema):
    old=home(tmp_path/'old');new=home(tmp_path/'new');cache=tmp_path/'cache';dll=tmp_path/'known.dll';make_pe(dll,0xAA)
    sha=c.sha256(dll);p=legacy(cache,old,sha,cache_schema=schema)
    calls=tmp_path/'calls';monkeypatch.setenv('FAKE_GHIDRA_CALLS',str(calls));out=tmp_path/'out';out.mkdir()
    before=(p/'analysis_ok.json').read_bytes()
    old_result=c.prepare_project(old,dll,cache,out,'known',lambda _:None)
    path,rows=c.prepare_inventory(old,old_result,out,'known',lambda _:None)
    log=[];new_result=c.prepare_project(new,dll,cache,out,'known',log.append)
    assert new_result['cached_project'] and Path(new_result['project_dir'])==p
    assert c.prepare_inventory(new,new_result,out,'known',log.append)==(path,rows)
    assert calls.read_text().splitlines()==['process']
    assert (p/'analysis_ok.json').read_bytes()==before
    assert any('совместимый старый кэш' in x for x in log)
    assert _verify_project(new,cache,sha)[0]==p and _projects(cache,sha,new)[0]==p
    assert external_bsim.get_project_cache(new,dll,cache)==(p,sha)
    assert inventory(cache).entries[0].status=='Маркер готовности'


@pytest.mark.skipif(os.name=='nt',reason='POSIX fake headless subprocess')
def test_new_build_and_relocation(tmp_path,monkeypatch):
    a=home(tmp_path/'a');b=home(tmp_path/'b');other=home(tmp_path/'other','application.version=12.2\n')
    dll=tmp_path/'known.dll';make_pe(dll,0xAA);cache=tmp_path/'cache';out=tmp_path/'out';out.mkdir()
    calls=tmp_path/'calls';monkeypatch.setenv('FAKE_GHIDRA_CALLS',str(calls));log=lambda _:None
    one=c.prepare_project(a,dll,cache,out,'known',log);two=c.prepare_project(b,dll,cache,out,'known',log);three=c.prepare_project(other,dll,cache,out,'known',log)
    assert not one['cached_project'] and two['cached_project'] and not three['cached_project']
    assert one['project_dir']==two['project_dir']!=three['project_dir']
    assert calls.read_text().splitlines()==['import','import']
    assert c.prepare_project(a,dll,cache,out,'known',log)['cached_project']
    assert _projects(cache,c.sha256(dll),a)[0]==Path(one['project_dir'])
    assert len(inventory(cache).entries)==2


@pytest.mark.parametrize('bad',['missing_fingerprint','wrong_build','wrong_dll','wrong_schema','broken_json','partial'])
def test_unverified_legacy_never_relocated(tmp_path,bad):
    a=home(tmp_path/'a');b=home(tmp_path/'b');cache=tmp_path/'cache';sha='a'*64
    p=legacy(cache,a,sha)
    m=p/'analysis_ok.json';data=json.loads(m.read_text())
    if bad=='missing_fingerprint':data.pop('ghidra_build_fingerprint')
    if bad=='wrong_build':data['ghidra_build_fingerprint']='b'*64
    if bad=='wrong_dll':data['dll_sha256']='b'*64
    if bad=='wrong_schema':data['cache_schema']=999
    m.write_text('broken' if bad=='broken_json' else json.dumps(data))
    if bad=='partial':(p/'DLLAnalysis.gpr').unlink()
    chosen=c.project_dir(b,sha,cache)
    assert chosen!=p and not chosen.exists() and m.exists()


def test_no_build_does_not_match_another_install(tmp_path):
    a=home(tmp_path/'a',None);b=home(tmp_path/'b',None);cache=tmp_path/'cache';sha='a'*64
    p=legacy(cache,a,sha)
    assert c.project_dir(a,sha,cache)==p
    assert c.project_dir(b,sha,cache)!=p


def test_corrupt_canonical_and_lock_are_not_overwritten(tmp_path,monkeypatch):
    a=home(tmp_path/'a');cache=tmp_path/'cache';dll=tmp_path/'known.dll';make_pe(dll,0xAA);sha=c.sha256(dll)
    p=c.project_dir(a,sha,cache);p.mkdir(parents=True);m=p/'analysis_ok.json';m.write_text('broken')
    with pytest.raises(RuntimeError,match='Повреждён'):c.prepare_project(a,dll,cache,tmp_path,'known')
    assert m.read_text()=='broken'
    (p/'DLLAnalysis.gpr').write_text('known.dll');(p/'DLLAnalysis.rep').mkdir();c.atomic_json(m,{'dll_sha256':sha,'ghidra_build_fingerprint':c.ghidra_build_fingerprint(a)})
    lock=p/'analysis.lock';lock.write_text('pid=123')
    with pytest.raises(RuntimeError,match='занят'):c.prepare_project(a,dll,cache,tmp_path,'known')
    assert lock.exists()


def test_duplicate_legacy_project_refuses_arbitrary_choice(tmp_path):
    a,b,d=[home(tmp_path/x) for x in ('a','b','d')];cache=tmp_path/'cache';sha='a'*64
    p=legacy(cache,a,sha);q=legacy(cache,b,sha)
    assert c.project_dir(a,sha,cache)==p
    with pytest.raises(RuntimeError,match='Несколько'):c.project_dir(d,sha,cache)
    assert p.exists() and q.exists()


def test_union_only_selected_build(tmp_path):
    from tests_v110 import PAIR, fixture
    from tests_v122 import _cache
    _,k,t=fixture();p,_,_=_cache(tmp_path,PAIR['target_sha256'],[t[2]])
    other=p.with_name('ghidra_other');other.mkdir();(other/'DLLAnalysis.gpr').write_text('other');(other/'DLLAnalysis.rep').mkdir()
    c.atomic_json(other/'analysis_ok.json',{'dll_sha256':PAIR['target_sha256'],'ghidra_build_fingerprint':'other'})
    with pytest.raises(RuntimeError,match='Ambiguous'):load_union(k,t,tmp_path,PAIR)
    _,_,info=load_union(k,t,tmp_path,PAIR,project_paths={'target':str(p)})
    assert info['total_unique_overlays']==1


def test_vt_two_versions_do_not_mix_import_projects(tmp_path,monkeypatch):
    a=home(tmp_path/'a');b=home(tmp_path/'b','application.version=12.2\n');k=tmp_path/'known.dll';t=tmp_path/'target.dll';k.write_bytes(b'k');t.write_bytes(b't');cache=tmp_path/'cache';out=tmp_path/'out';out.mkdir();calls=[]
    def run(cmd,*args,**kwargs):
        p=Path(cmd[1]);calls.append(p);(p/'VTPairAnalysis.gpr').write_text('stub');(p/'VTPairAnalysis.rep').mkdir(exist_ok=True)
        if '-postScript' in cmd:write_test_vt(cmd[cmd.index('-postScript')+2],md5_file(k),md5_file(t))
    monkeypatch.setattr(vt_cache,'execute',run)
    first,_=vt_cache.prepare_vt(a,k,t,cache,out);second,_=vt_cache.prepare_vt(b,k,t,cache,out)
    assert first!=second and calls[0]!=calls[3] and len(calls)==6
    assert vt_cache.prepare_vt(a,k,t,cache,out)[1]['cache_hit'] and len(calls)==6
    assert len(inventory(cache).entries)==1

@pytest.mark.parametrize('state',['empty','cancelled','incomplete','invalid_marker'])
def test_legacy_schema1_not_hidden_by_unfinished_canonical(tmp_path, state, monkeypatch):
    a,b=[home(tmp_path/x) for x in ('a','b')]
    dll=tmp_path/'known.dll';make_pe(dll,0xAA);sha=c.sha256(dll);cache=tmp_path/'cache'
    p=legacy(cache,a,sha,cache_schema=1)
    q=p.parent/('ghidra_'+c.ghidra_cache_id(b));q.mkdir()
    if state=='cancelled': (q/'DLLAnalysis.rep.cancelled-12345678').mkdir()
    if state=='incomplete': (q/'DLLAnalysis.rep').mkdir()
    if state=='invalid_marker': (q/'analysis_ok.json').write_text('broken')
    before={x.name for x in q.iterdir()};original=(p/'analysis_ok.json').read_bytes()
    def no_execute(*args,**kw): raise AssertionError('compatible project must not be re-imported')
    monkeypatch.setattr(c,'execute',no_execute)
    result=c.prepare_project(b,dll,cache,tmp_path,'known',lambda _:None)
    assert result['cached_project'] and Path(result['project_dir'])==p
    assert {x.name for x in q.iterdir()}==before
    assert (p/'analysis_ok.json').read_bytes()==original


def test_schema1_without_fingerprint_rejected(tmp_path):
    a=home(tmp_path/'a',None);sha='a'*64;p=legacy(tmp_path/'cache',a,sha,cache_schema=1)
    with pytest.raises(ValueError,match='схема'):c.project_metadata(p,sha,None)


def test_schema1_other_build_rejected(tmp_path):
    a=home(tmp_path/'a');b=home(tmp_path/'b','application.version=12.2\n');sha='a'*64
    p=legacy(tmp_path/'cache',a,sha,cache_schema=1)
    assert c.project_dir(b,sha,tmp_path/'cache')!=p


def test_canonical_lock_not_bypassed(tmp_path):
    a,b=[home(tmp_path/x) for x in ('a','b')];cache=tmp_path/'cache';dll=tmp_path/'known.dll';make_pe(dll,0xAA);sha=c.sha256(dll)
    p=legacy(cache,a,sha,cache_schema=1);q=p.parent/('ghidra_'+c.ghidra_cache_id(b));q.mkdir();(q/'analysis.lock').write_text('pid=123')
    assert c.project_dir(b,sha,cache)==q
    with pytest.raises(RuntimeError,match='занят'):c.prepare_project(b,dll,cache,tmp_path,'known')


def test_preferred_completed_wins_over_old_schema1(tmp_path):
    a,b=[home(tmp_path/x) for x in ('a','b')];cache=tmp_path/'cache';sha='a'*64
    p=legacy(cache,a,sha,cache_schema=1)
    q=p.parent/('ghidra_'+c.ghidra_cache_id(b));q.mkdir();(q/'DLLAnalysis.gpr').touch();(q/'DLLAnalysis.rep').mkdir()
    c.atomic_json(q/'analysis_ok.json',{'dll_sha256':sha,'ghidra_build_fingerprint':c.ghidra_build_fingerprint(b),'cache_schema':2})
    assert c.project_dir(b,sha,cache)==q
