"""Headless tests of the eight text dashboards and legacy validation."""
import json
import pytest
from app.ui.qt_report_text_data import TEXT_REPORTS, SCHEMAS, project_text
from app.ui.qt_report_data import SUPPORTED, load_saved
from app.ui.qt_results_tools import SPECS
from app.reports.report_layout import initialize_layout

NAMES=sorted(TEXT_REPORTS)
SUMMARY=dict.fromkeys(('groups','candidates','run_pairs','pending_groups','strong_context_leads','ambiguous','candidate_pairs_with_layout_agreement','review_leads','leaders_for_review','source_groups','baseline_groups_preserved','new_joint_context_leads','candidate_missing_run','tables_known','tables_target','table_pairs_tested'),0)

@pytest.mark.parametrize('name',NAMES)
def test_empty_and_schema(name):
    doc={'schema':SCHEMAS.get(name,1),'summary':SUMMARY,'items':[]}
    projection=project_text(name,doc)
    assert projection.headers and projection.summary and projection.warning
    assert not projection.rows and projection.detail(None)==''
    with pytest.raises(ValueError):project_text(name,{**doc,'items':None})
    if name in SCHEMAS:
        with pytest.raises(ValueError):project_text(name,{**doc,'schema':999})

@pytest.mark.parametrize('name',NAMES)
def test_pair_and_fallback(name,tmp_path):
    spec=next(s for s in SPECS if s.files==name);root=initialize_layout(tmp_path)
    meta={'known':{'sha256':'a'},'target':{'sha256':'b'}}
    if spec.gate:meta[spec.gate]={'status':'ok'}
    doc={'schema':SCHEMAS.get(name,1),'summary':SUMMARY,'items':[],'pair_identity':{'known_sha256':'a','target_sha256':'b'}}
    path=spec.paths(tmp_path)[0];path.write_text(json.dumps(doc));(root/'analysis_summary.json').write_text(json.dumps(meta))
    assert not load_saved(tmp_path,spec).fallback
    doc.pop('pair_identity');path.write_text(json.dumps(doc))
    with pytest.raises(ValueError,match='SHA-256'):load_saved(tmp_path,spec)
    if spec.gate:
        meta[spec.gate]={'status':'failed'};(root/'analysis_summary.json').write_text(json.dumps(meta))
        assert load_saved(tmp_path,spec).fallback

def test_joint_text_and_global_rows():
    item={'names':['Alpha','Beta'],'source_rva':'0x20','sections':['section'],'baseline_proposals':[],'decision':'REVIEW','ranked_candidates':[]}
    doc={'summary':SUMMARY,'items':[item]}
    p=project_text('joint_graph_review.json',doc)
    assert p.rows[0][1][:3]==('section','Alpha; Beta','0x20')
    assert 'Секции / псевдонимы: section' in p.detail(item)
    g=project_text('global_consistency_review.json',doc)
    assert g.rows[0][1][:3]==('Alpha, Beta','0x20','—')
    assert 'без назначения' in g.detail(item)
    assert not g.first_selection and not p.first_selection
    assert len(SUPPORTED)==40
