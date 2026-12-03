"""Headless coverage for remaining report families, no real analysis or writes to user files."""
import json
import pytest
from app.ui.qt_report_extra_data import EXTRA, ADAPTIVE, LOCAL, TABLE, project_extra, manual_boundary
from app.ui.qt_report_data import SUPPORTED, load_saved
from app.ui.qt_results_tools import SPECS
from app.reports.report_layout import initialize_layout
from app.analysis.auto_location import persist_manual_overrides


def put(path,obj):
    path.parent.mkdir(parents=True,exist_ok=True);path.write_text(json.dumps(obj),encoding='utf8')


def test_full_catalog():
    assert len(EXTRA)==22 and len(SUPPORTED)==40
    assert SUPPORTED=={s.files for s in SPECS}


def test_adaptive_tabs_and_manual_override(tmp_path,monkeypatch):
    (tmp_path/'result').mkdir();root=initialize_layout(tmp_path/'result');monkeypatch.setenv('DLL_ANALYZER_LOCATION_HOME',str(tmp_path/'overrides'))
    sha='a'*64;row={'section':'s','name':'Alpha','source_rva':'0x10','evidence':['example']}
    put(root/ADAPTIVE[0],{'known_sha256':sha,'items':[row]})
    put(root/ADAPTIVE[1],{'items':[{'name':'Beta','reference_rva':'0x20','reason':'example'}]})
    put(root/ADAPTIVE[2],{'items':[{'name':'Gamma','source_rva':'0x30'}]})
    meta={'known':{'sha256':sha},'auto_location':{'status':'ok'},'adaptive_candidates':{'status':'ok'},'structural_recovery':{'status':'ok'}}
    put(root/'analysis_summary.json',meta)
    spec=next(s for s in SPECS if s.files==ADAPTIVE);assert not load_saved(tmp_path/'result',spec).fallback
    data=project_extra(ADAPTIVE,tmp_path/'result');assert len(data.pages)==3
    assert data.pages[0].action and not data.pages[1].action and data.pages[0].records[0].values[:3]==('s','Alpha','0x10')
    assert 'example' in data.pages[0].records[0].details
    path,known,refs,r=manual_boundary(tmp_path/'result','0');assert not path.exists() and known==sha and r==row
    persist_manual_overrides(path,known,refs,{r['section']:'INSIDE_FUNCTION'})
    assert json.loads(path.read_text())['entries'][0]['interpretation']=='INSIDE_FUNCTION'
    meta['known']['sha256']='b'*64;put(root/'analysis_summary.json',meta)
    with pytest.raises(ValueError,match='SHA-256'):manual_boundary(tmp_path/'result','0')
    meta['auto_location']['status']='failed';meta['adaptive_candidates']['status']='failed';meta['structural_recovery']['status']='failed';put(root/'analysis_summary.json',meta)
    assert load_saved(tmp_path/'result',spec).fallback


def test_graph_signed_and_child_rows(tmp_path):
    root=initialize_layout(tmp_path);pred={'expected_rva':'0x8','mode_delta':'-0x8','support':1,'total':1,'left_anchors':1,'right_anchors':0}
    item={'name':'Alpha','reference_rva':'0x10','local_prediction':pred,'decision':'REVIEW','local_order':['0x8'],'candidates':[{'target_rva':'0x8','delta':'-0x8','distance_hex':'0x0','position_fit':'MATCH','sources':['VT']}]}
    put(root/LOCAL,{'schema':'dll_analyzer_local_rva_v1','items':[item]});put(root/'local_alignment_map.json',{'schema':'dll_analyzer_local_rva_v1','segments':[{'first_source_rva':'0x10','last_source_rva':'0x20','delta':'-0x8','anchor_count':1}]})
    p=project_extra(LOCAL,tmp_path).pages[0];assert p.segments[0].delta==-8 and p.records[0].children[0][1]=='0x8' and 'Радиус' in p.records[0].note
    (root/'local_alignment_map.json').unlink();p=project_extra(LOCAL,tmp_path).pages[0];assert not p.segments and p.records[0].children


def test_table_candidates(tmp_path):
    root=initialize_layout(tmp_path);candidate={'target_rva':'0x20','table_alignment':{'table_hits':0,'table_tested':0,'status':'NONE'},'other_evidence':{},'strings_matching':0,'strings_source':0}
    item={'name':'Alpha','section':'s','source_rva':'0x10','evaluated_candidates':1,'comparable_candidates':0,'tied_best_count':0,'decision':'REVIEW','candidates':[candidate]}
    put(root/TABLE,{'schema':2,'items':[item]});p=project_extra(TABLE,tmp_path).pages[0]
    assert p.records[0].children[0][1]=='0x20' and len(p.child_headers)==13 and 'Кэш CFG/XREF' in p.records[0].note
    put(root/TABLE,{'schema':99,'items':[]})
    with pytest.raises(ValueError):project_extra(TABLE,tmp_path)


@pytest.mark.parametrize('ver',('155','156','157'))
def test_independent_suites(tmp_path,ver):
    root=initialize_layout(tmp_path);name=f'experimental_v{ver}/suite_review.json';folder=(root/name).parent
    if ver=='155':
        row={'module':'fileexists','status':'OK','groups':1,'details':1,'warnings':0,'error':''};doc={'status':'OK','module_summary':[row]};sub={'note':'unique detailed report'}
    elif ver=='156':
        row={'module':'fileexists','status':'OK','groups':1,'candidates':1,'decompiled':1,'error':''};doc={'status':'OK','decompiler_export_available':True,'modules':[row]};sub={'groups':['unique detailed report'],'warnings':[],'candidates':[]}
    else:
        row={'module':'abi_caller_review','status':'OK','candidate_rows':1,'error':''};doc={'status':'OK','new_abi_export_present':True,'modules':[row]};sub={'groups':['unique detailed report'],'candidates':[],'warnings':[]}
    put(root/name,doc);put(folder/(row['module']+'.json'),sub)
    p=project_extra(name,tmp_path).pages[0];assert len(p.records)==1 and 'unique detailed report' in p.records[0].details
    (folder/(row['module']+'.json')).unlink();assert 'недоступен' in project_extra(name,tmp_path).pages[0].records[0].details
    row['module']='../outside';put(root/name,doc)
    with pytest.raises(ValueError,match='идентификатор'):project_extra(name,tmp_path)


def test_call_site_details(tmp_path):
    root=initialize_layout(tmp_path);name='short_call_review.json';put(root/name,{'records':[{'rva':'0x10','calls':[{'site_rva':'0x12','direct_target_rva':'0x20','target_resolution':'EXACT'}]}]})
    p=project_extra(name,tmp_path).pages[0];assert p.records[0].values[:3]==('0x10','0x12','0x20') and 'EXACT' in p.records[0].details
