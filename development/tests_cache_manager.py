import hashlib
import json
from pathlib import Path
import pytest
from app.core.cache_manager import inventory,delete_entries,OperationGate

A='a'*64; B='b'*64

def write(p,data):
    p.parent.mkdir(parents=True,exist_ok=True);p.write_text(json.dumps(data),encoding='utf-8');return p

def project(root,h=A):
    p=root/h/('ghidra_'+'1'*12)
    write(p/'analysis_ok.json',{'dll_sha256':h,'dll_name':'sample.dll'})
    (p/'DLLAnalysis.gpr').write_bytes(b'project')
    (p/'DLLAnalysis.rep').mkdir();(p/'DLLAnalysis.rep'/'db').write_bytes(b'12345')
    return p

def populate(root):
    p=project(root)
    db=root/'bsim_databases'/A/('db_'+'2'*20)
    write(db/'target_functions.meta.json',{'target_sha256':A,'complete':True,'target_project_name':'sample.dll'})
    (db/'target_functions.mv.db').write_bytes(b'db')
    pair=A[:16]+'__'+B[:16]
    vt=root/'vt_pairs'/pair
    write(vt/'vt_example.meta.json',{'known_sha256':A,'target_sha256':B,'complete':True,'target_original_name':'second.dll'})
    (vt/'vt_example.csv').write_bytes(b'csv')
    q=root/'bsim_queries'/pair/('query_'+'3'*20)
    write(q/'bsim_example.meta.json',{'known_sha256':A,'target_sha256':B,'complete':True})
    (q/'bsim_example.json').write_bytes(b'{}')
    c=root/'comparisons'/hashlib.sha256(('pair-v2:'+A+':'+B).encode()).hexdigest()[:24]
    write(c/('comparison_'+'4'*24+'.json'),{'comparison_schema':3})
    write(root/'source_location_overrides'/A/'location_overrides_v1.json',{'manual':True})
    write(root/'unknown'/'keep.json',{'important':True})
    return p,db,vt,q,c

def test_inventory_and_independent_deletion(tmp_path):
    p,db,vt,q,c=populate(tmp_path)
    data=inventory(tmp_path);assert data.libraries==1 and len(data.entries)==7
    assert data.size==sum(f.stat().st_size for f in tmp_path.rglob('*') if f.is_file())
    assert sum(e.deletable for e in data.entries)==5
    assert all(e.hashes==(A,B) for e in data.entries if e.category=='pair')
    rel=p.relative_to(tmp_path).as_posix();removed,errors=delete_entries(data,[rel])
    assert removed==[rel] and not errors and not p.exists()
    assert all(x.exists() for x in (db,vt,q,c,tmp_path/'unknown',tmp_path/'source_location_overrides'))

def test_protect_unrecognized_lock_inputs_and_stale(tmp_path):
    p,db,*_=populate(tmp_path);data=inventory(tmp_path);rel=p.relative_to(tmp_path).as_posix();dbrel=db.relative_to(tmp_path).as_posix()
    with pytest.raises(ValueError):delete_entries(data,[rel,'unknown'])
    with pytest.raises(ValueError):delete_entries(data,[rel],protected=[p/'DLLAnalysis.rep'/'db'])
    (p/'analysis.lock').write_text('active');assert not next(e for e in inventory(tmp_path).entries if e.relative==rel).deletable
    with pytest.raises(ValueError):delete_entries(data,[dbrel,rel]);assert db.exists()
    assert db.exists() and p.exists()
    (p/'analysis.lock').unlink();(p/'new').write_text('changed')
    with pytest.raises(ValueError):delete_entries(data,[rel]);assert p.exists()

def test_symlink_and_nonexistent(tmp_path):
    root=tmp_path/'cache';assert inventory(root).entries==() and not root.exists()
    p=project(root);outside=tmp_path/'outside';outside.mkdir();(outside/'keep').write_text('data')
    try:(p/'link').symlink_to(outside,target_is_directory=True)
    except OSError:pytest.skip('no symlink permission')
    data=inventory(root);assert not data.entries[0].deletable
    with pytest.raises(ValueError):delete_entries(data,[data.entries[0].relative])
    assert (outside/'keep').exists()
    alias=tmp_path/'alias';alias.symlink_to(root,target_is_directory=True)
    with pytest.raises(ValueError):inventory(alias)

def test_partial_cache_and_wrong_hash_are_not_deletable(tmp_path):
    p=project(tmp_path);(p/'analysis_ok.json').unlink();e=inventory(tmp_path).entries[0]
    assert 'Неполный' in e.status and not e.deletable
    write(p/'analysis_ok.json',{'dll_sha256':B,'dll_name':'wrong.dll'})
    assert not inventory(tmp_path).entries[0].deletable

def test_operation_gate(tmp_path):
    a,b=OperationGate(tmp_path/'gate'),OperationGate(tmp_path/'gate')
    a.acquire()
    try:
        with pytest.raises(RuntimeError):b.acquire()
    finally:a.release()
    b.acquire();b.release()
