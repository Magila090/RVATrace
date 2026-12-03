import json
import pytest
from app.ui.qt_report_data import SUPPORTED, RAW, DASHBOARDS, load_saved, project
from app.ui.qt_results_tools import SPECS
from app.ui.shared.saved_results import ReportSpec
from app.reports.report_layout import initialize_layout

def write(p,data):p.write_text(json.dumps(data),encoding='utf8')

def test_catalog():
    assert len(SUPPORTED)==40 and len(RAW)==4 and len(DASHBOARDS)==6
    assert SUPPORTED <= {s.files for s in SPECS}

def test_validation(tmp_path):
    root=initialize_layout(tmp_path);s=ReportSpec('deep_review.json','deep_cfg',schema=1)
    with pytest.raises(ValueError):load_saved(tmp_path,s)
    p=root/'deep_review.json';p.write_text('{',encoding='utf8')
    with pytest.raises(ValueError,match='JSON'):load_saved(tmp_path,s)
    write(p,{'schema':2});
    with pytest.raises(ValueError,match='схема'):load_saved(tmp_path,s)
    write(root/'analysis_summary.json',{'known':{'sha256':'a'},'target':{'sha256':'b'}})
    write(p,{'schema':1,'pair_identity':{'known_sha256':'a','target_sha256':'c'}})
    with pytest.raises(ValueError,match='SHA-256'):load_saved(tmp_path,s)
    write(p,{'schema':1,'pair_identity':{'known_sha256':'a','target_sha256':'b'},'items':[]})
    data=load_saved(tmp_path,ReportSpec('deep_review.json',gate='deep_cfg',schema=1));assert data.fallback
    assert data.documents[0]['items']==[] and data.paths==(p,)

def test_evidence_rows_and_filters():
    a={'name':'Alpha','reference_rva':'0x10','candidates':[{'target_function_rva':'0x30'},{'target_function_rva':'0x40'}]}
    b={'name':'Beta','reference_rva':'0x20','candidates':[],'location_status':'INSIDE'}
    p=project('evidence_report.json',{'items':[a,b]})
    assert p.visible('0x10')[0][0] is a
    assert p.visible('', 'Неоднозначные')[0][0] is a
    assert p.visible('', 'Внутренние адреса')[0][0] is b
    assert p.details(a)[0][1][1]=='0x40'
    assert len(p.details(a)[0][0])==len(p.child_headers)==8

def test_matching_rows_and_filter():
    i=dict(name='fn',reference_rva='0x10',original_candidate_count=1,union_candidate_count=2,location_status='FUNCTION_START',top_changed=True,decision='REVIEW',matching_candidates=[dict(matching_rank=1,target_function_rva='0x20',diagnostic_score=0,shape={'similarity':0})])
    p=project('matching_review.json',{'schema':1,'items':[i]})
    assert len(p.visible('', 'Новые альтернативы'))==1
    assert not p.visible('', 'Конфликты')
    assert p.details(i)[0][0][4]==0 and p.details(i)[0][0][7]==0

@pytest.mark.parametrize('key,ev', [('deep',{'deep':{'status':'OK','score':0,'metrics':{'ordered_tokens':0.5}}}),('xref',{'xref':{'status':'OK','score':0,'directions':{'incoming':{'hits':2,'misses':1}}}}),('data',{'data_xref':{'status':'OK','score':0,'table':{'hits':2,'tested':3}}})])
def test_function_tables(key,ev):
    item={'name':'fn','source_rva':'0x10','baseline_top':'0x20','comparable_candidates':1,'decision':'REVIEW','exported_candidates':1,'total_union_candidates':2,'candidates':[{'target_rva':'0x20',**ev}]}
    p=project(key+'_review.json',{'schema':1,'items':[item]});r=p.details(item)[0][0];assert len(r)==len(p.child_headers);assert 0 in r
    assert '1/2' in p.details(item)[1]

def test_interior():
    i={'name':'fn','source_rva':'0x10','decision':'REVIEW','matches':[{'target_instruction_rva':'0x20','requested_window':'0x10','contiguous_match':3,'matched':3,'compared':4,'distinctive_tokens':2,'match_fraction':.75}]}
    p=project('interior_review.json',{'schema':1,'items':[i]});assert p.details(i)[0][0][4]=='3/4'

def test_malformed():
    with pytest.raises(ValueError):project('deep_review.json',{'schema':1})
    with pytest.raises(KeyError):project('matching_review.json',{'schema':1,'items':[{}]})
    with pytest.raises(ValueError):project('local_alignment_review.json',{'schema':1,'items':[]})
