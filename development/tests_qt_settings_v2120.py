from pathlib import Path
import pytest
from app.ui.qt_backend import DEFAULTS, OPTIONS, import_settings
from app.ui.qt_settings_tools import reset_values, preview, algorithm_tip, protected_cache_paths, restored_rect
from app.ui.qt_cache_tools import visible_entries, related_entries, validate_selection, delete_worker, details
from app.core.cache_manager import inventory, OperationGate
from app.ui.shared.preferences import save_preferences,load_preferences
from tests_cache_manager import populate,project,A,B


def test_reset_only_persistent_defaults(tmp_path):
    current={**DEFAULTS,'cache':'old','auto_vt':False,'window_geometry':'800x600+-900+20','window_maximized':True,'single.target':'x.dll'}
    expected=reset_values(current)
    assert set(expected)==set(DEFAULTS)
    assert expected['window_geometry']==current['window_geometry'] and expected['window_maximized']
    assert expected['cache']==DEFAULTS['cache'] and expected['auto_vt'] and not expected['interior_alignment']
    p=tmp_path/'qt_settings.json';save_preferences(p,expected);assert load_preferences(p,DEFAULTS)==(expected,'')


def test_preview_single_and_independent_pairs(tmp_path):
    settings={**DEFAULTS,'auto_vt':False,'steamclient.vt':'saved.csv'};before=dict(settings)
    a,notice=preview(settings,True,tmp_path)
    assert a['steamui'] and 'steamui' in notice and '22/25' not in notice
    assert len(a['steamclient'])<len(a['steamui'])
    b,_=preview(settings,False,tmp_path);assert b['single']==a['steamui']
    for k in OPTIONS:assert algorithm_tip(k,a)
    assert settings==before
    c,msg=preview({k:False if k in OPTIONS else v for k,v in settings.items()},True,tmp_path)
    assert c=={'steamclient':{},'steamui':{}} and '0/25' in msg


def test_protected_paths_cover_both_modes(tmp_path):
    settings={**DEFAULTS,'cache':'cache','steamclient.known':'client.dll','steamui.known':'ui.dll','single_results_base':'single','batch_results_base':'batch','toml':'reference.toml'}
    main={'single.known':'old.dll','single.target':'new.dll','steamclient.target':'client_new.dll','steamui.target':'ui_new.dll'}
    protected=set(protected_cache_paths(settings,main,['history','other'],tmp_path,tmp_path/'qt_settings.json'))
    assert {str(tmp_path/x) for x in ('client.dll','ui.dll','single','batch','reference.toml','old.dll','new.dll','client_new.dll','ui_new.dll','history','other','qt_settings.json','settings.json')}<=protected
    assert str(tmp_path/'cache') not in protected


def test_geometry_legacy_multiple_monitors():
    areas=[(0,0,1920,1040),(-1280,0,0,1000)]
    assert restored_rect('800x600+-1000+50',areas)==(800,600,-1000,50)
    w,h,x,y=restored_rect('800x600+5000+4000',areas);assert 0<=x<1920 and 0<=y<1040


def test_inventory_filter_numeric_sort_and_related(tmp_path):
    p,*_=populate(tmp_path);data=inventory(tmp_path)
    rows=visible_entries(data);assert [e.size for e in rows]==sorted([e.size for e in rows],reverse=True)
    assert all(e.category=='dll' for e in visible_entries(data,category='Библиотеки'))
    assert len(visible_entries(data,'sample.dll'))==5
    selected=next(e for e in rows if e.relative==p.relative_to(tmp_path).as_posix())
    related=related_entries(data,[selected]);assert selected.relative in related and len(related)==4
    assert 'Связанные сопоставления' in details(data,selected)
    assert p.exists()


def test_cache_delete_revalidates_and_releases_gate(tmp_path):
    root=tmp_path/'cache';p=project(root);snapshot=inventory(root);entry=snapshot.entries[0];gate=OperationGate(tmp_path/'gate')
    validate_selection(snapshot,[entry],str(root),[])
    with pytest.raises(ValueError):validate_selection(snapshot,[entry],str(tmp_path/'other'),[])
    with pytest.raises(ValueError):validate_selection(snapshot,[entry],str(root),[p/'DLLAnalysis.gpr'])
    (p/'new').write_text('changed');gate.acquire()
    with pytest.raises(ValueError):delete_worker(snapshot,[entry.relative],[],gate)
    assert p.exists();gate.acquire();gate.release()
    snapshot=inventory(root);entry=snapshot.entries[0];gate.acquire();removed,errors=delete_worker(snapshot,[entry.relative],[],gate)
    assert removed==[entry.relative] and not errors and not p.exists();gate.acquire();gate.release()


def test_lock_before_worker(tmp_path):
    gate=OperationGate(tmp_path/'gate');other=OperationGate(tmp_path/'gate');gate.acquire()
    try:
        with pytest.raises(RuntimeError):other.acquire()
    finally:gate.release()
