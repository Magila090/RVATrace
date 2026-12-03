"""v0.9.3 quality/triage contract tests, with independently assigned truth."""
import csv
import json
import tempfile
from pathlib import Path

from app.reports.review_dashboard import classify_item, load_review, summary_rows, write_review_csv
from app.diagnostics.quality_metrics import evaluate, save_quality


def candidate(rva, similarity=None):
    return {'target_function_rva': rva, 'code_evidence': 'SEMANTIC_OPERANDS',
            'vt_methods': ['Exact Function Instructions Match'],
            'bsim_similarity': similarity, 'bsim_confidence': None,
            'rank_is_verified': False}


def evidence_item(section, name, matches, **extras):
    row = {'section': section, 'name': name, 'reference_rva': '0x100',
           'location_status': 'FUNCTION_START', 'status': 'UNIQUE_CANDIDATE_REVIEW',
           'candidate_count': len(matches), 'candidates': [candidate(x) for x in matches],
           'top_vs_runner_up': [], 'warning': 'Not proof of equivalence.',
           'vt_status': 'UNAVAILABLE', 'bsim_status': 'UNAVAILABLE'}
    row.update(extras)
    return row


def run():
    evidence = {'items': [
        evidence_item('S1', 'Alpha', ['0x200'],
                      vt_status='AGREES_WITH_TOP_REVIEW',
                      bsim_status='AGREES_WITH_TOP_REVIEW',
                      vt_matches=[{'target_function_rva': '0x200'}],
                      bsim_matches=[{'target_function_rva': '0x200'}]),
        evidence_item('S2', 'Beta', ['0x300', '0x310'],
                      status='AMBIGUOUS_REVIEW',
                      bsim_status='OTHER_CANDIDATE_SUPPORTED',
                      vt_matches=[],
                      bsim_matches=[{'target_function_rva': '0x310'}],
                      top_vs_runner_up=['Unrelated candidates']),
        evidence_item('S3', 'Gamma', [], candidate_count=0,
                      status='UNRESOLVED'),
        evidence_item('S4', 'Interior', ['0x500'],
                      location_status='USER_INTERIOR_GHIDRA_START'),
    ]}
    truth = {'schema': 'dll_analyzer_ground_truth_v1', 'cases': [
        {'section': 'S1', 'target_rvas': ['0x200']},
        {'section': 'S2', 'target_rvas': ['0x310']},
        {'section': 'S3', 'target_rvas': ['0x400']},
    ]}
    stats, rows = evaluate(evidence, truth)
    assert stats['cases_evaluated'] == 3
    assert stats['top1_selected'] == 2
    assert stats['top1_correct'] == 1 and stats['top1_incorrect'] == 1
    assert stats['top1_precision_on_selected'] == 0.5
    assert stats['candidate_recall'] == 2/3
    assert stats['no_candidate_rate'] == 1/3
    assert stats['ambiguous_count'] == 1
    assert stats['bsim_recall_where_available'] == 2
    assert stats['vt_recall_where_available'] == 1
    assert rows[1]['top1_correct'] is False
    assert classify_item(evidence['items'][0]) == 'MULTI_METHOD_AGREEMENT'
    assert classify_item(evidence['items'][1]) == 'BSIM_DISAGREEMENT'
    assert classify_item(evidence['items'][3]) == 'INTERIOR_REVIEW'
    with tempfile.TemporaryDirectory() as temp:
        temp = Path(temp)
        source = temp/'evidence_report.json'
        source.write_text(json.dumps(evidence), encoding='utf-8')
        truth_file = temp/'truth.json'
        truth_file.write_text(json.dumps(truth), encoding='utf-8')
        assert len(load_review(source)['items']) == 4
        info = write_review_csv(temp/'review_summary.csv', evidence)
        assert info['entries'] == 4
        with (temp/'review_summary.csv').open(encoding='utf-8-sig', newline='') as fp:
            report_rows = list(csv.DictReader(fp))
        assert report_rows[1]['candidate_count'] == '2'
        assert report_rows[1]['review_priority'] == 'BSIM_DISAGREEMENT'
        final = save_quality(source, truth_file, temp/'quality')
        assert final == stats
        assert (temp/'quality'/'quality_cases.csv').is_file()
        wrong = {'schema': 'dll_analyzer_ground_truth_v1', 'cases': [
            {'section': 'S1', 'target_rvas': ['0x200']},
            {'section': 'S1', 'target_rvas': ['0x200']}]}
        try:
            evaluate(evidence, wrong)
            raise AssertionError('duplicate independent ground truth was accepted')
        except ValueError as exc:
            assert 'повторная' in str(exc)
    print('PASS v0.9.3: review model, ambiguous filters, independently verified ranking metrics')


if __name__ == '__main__':
    run()
