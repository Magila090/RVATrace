"""Results browser parity tests; do not launch Qt or Ghidra."""
import ast
import json
from pathlib import Path
import pytest
from app.ui.shared.saved_results import ReportSpec, report_availability, detect_run, pair_description
from app.ui.shared.ui_catalog import categorize_reports, report_name, REPORTS
from app.reports.report_layout import initialize_layout, report_root
from app.ui.qt_results_tools import REPORT_GROUPS, SPECS, snapshot


def write(path,obj):
    path.parent.mkdir(parents=True,exist_ok=True)
    path.write_text(json.dumps(obj),encoding='utf8')


def test_exact_original_specs_and_group_order():
    original=json.loads(Path(__file__).with_name('report_specs_reference.json').read_text(encoding='utf8'))
    expected=tuple((name,tuple(ReportSpec(**{**s,'files':tuple(s['files']) if isinstance(s['files'],list) else s['files']}) for s in specs)) for name,specs in original)
    assert REPORT_GROUPS==expected
    assert len(SPECS)==40 and len({s.files for s in SPECS})==40
    assert len(REPORT_GROUPS)==6
    assert all((s.files[0] if isinstance(s.files,tuple) else s.files) in REPORTS for s in SPECS)
    assert len({report_name(s.files) for s in SPECS})==40


def test_flat_old_report(tmp_path):
    write(tmp_path/'analysis_summary.json',{'version':'0.15.8','target':{'path':r'C:\games\client.dll'},'final_rva_v158':{'mapped':48,'total':48}})
    write(tmp_path/'matching_review.json',{'rows':[]})
    data=snapshot(tmp_path);pair=data.pairs[0]
    assert not data.double and pair.slot=='single' and pair.title=='client.dll' and '48/48' in pair.summary
    assert dict(zip(SPECS,pair.availability))[ReportSpec('matching_review.json','candidate_matching')][0]
    assert sum(ok for ok,_ in pair.availability)==2


def test_grouped_batch_partial_missing_slot(tmp_path):
    root=initialize_layout(tmp_path,batch=True)
    p=tmp_path/'steamclient';p.mkdir();pair=initialize_layout(p)
    write(pair/'pipeline_status.json',{'status':'CANCELLED','stages':{'interior_alignment':{'status':'DISABLED'},'call_xrefs':{'status':'BLOCKED'},'deep_cfg':{'status':'FAILED'}}})
    write(pair/'matching_review.json',{'rows':[]});write(root/'batch_summary.json',{'pairs':{'steamui':{'status':'PENDING','description':'Ожидает'}}})
    before={str(p.relative_to(tmp_path)):p.read_bytes() for p in tmp_path.rglob('*') if p.is_file()}
    data=snapshot(tmp_path);assert data.double and [p.slot for p in data.pairs]==['steamclient','steamui']
    a,b=data.pairs;assert a.exists and not b.exists and 'Остановлен' in a.summary and 'Ожидает' in b.summary
    flags={s.files:r for s,r in zip(SPECS,a.availability)}
    assert flags['matching_review.json'][0]
    assert 'отключён' in flags['interior_review.json'][1]
    assert 'заблокирован' in flags['xref_review.json'][1]
    assert 'Ошибка' in flags['deep_review.json'][1]
    assert 'диагностике' in flags['experimental_v155/suite_review.json'][1]
    assert not any(ok for ok,_ in b.availability)
    assert before=={str(p.relative_to(tmp_path)):p.read_bytes() for p in tmp_path.rglob('*') if p.is_file()}


def test_empty_and_invalid_folders(tmp_path):
    with pytest.raises(ValueError):snapshot(tmp_path)
    with pytest.raises(ValueError):snapshot(tmp_path/'missing')
    data=snapshot(tmp_path,False,allocated=True);assert not data.double and data.folder==tmp_path
    assert not any(ok for ok,_ in data.pairs[0].availability)
    write(tmp_path/'results_manifest.json',{'kind':'pair'});assert not snapshot(tmp_path).double


def test_availability_uses_files_not_settings(tmp_path):
    root=initialize_layout(tmp_path)
    write(root/'pipeline_status.json',{'status':'PARTIAL','stages':{'adaptive_candidates':{'status':'FAILED'}}})
    adaptive=next(s for s in SPECS if isinstance(s.files,tuple));flags=lambda:dict(zip(SPECS,snapshot(tmp_path).pairs[0].availability))
    assert not flags()[adaptive][0]
    (root/adaptive.files[-1]).touch();assert not flags()[adaptive][0]
    write(root/adaptive.files[-1],{'rows':[]});assert flags()[adaptive][0]
    (root/adaptive.files[-1]).unlink();assert not flags()[adaptive][0]


def test_parity_with_old_reader(tmp_path):
    root=initialize_layout(tmp_path);write(root/'analysis_summary.json',{'target':{'name':'test.dll'}})
    write(root/'pipeline_status.json',{'status':'OK','stages':{'deep_cfg':{'status':'NO_WORK'}}})
    data=snapshot(tmp_path);_,pairs,batch=detect_run(tmp_path)
    slot,path=pairs[0];p=data.pairs[0];assert (p.title,p.summary)==pair_description(slot,path,batch)
    meta=json.loads((root/'analysis_summary.json').read_text());pipe=json.loads((root/'pipeline_status.json').read_text())
    assert p.availability==tuple(report_availability(path,s,meta,pipe) for s in SPECS)
