"""Review model and CSV writer, independent of GUI."""
from app.ui.shared.ui_catalog import report_name
import csv
import json
import os
from pathlib import Path


def load_review(path):
    data = json.loads(Path(path).read_text(encoding='utf-8'))
    if not isinstance(data, dict) or not isinstance(data.get('items'), list):
        raise ValueError('Ожидается evidence_report.json с массивом items')
    for item in data['items']:
        if not isinstance(item, dict) or not isinstance(item.get('candidates'), list):
            raise ValueError('Некорректная запись items: нет массива candidates')
    return data


def classify_item(item):
    """Review priority, not confidence or probability of functional equivalence."""
    location = item.get('location_status', '')
    vt = item.get('vt_status', 'UNAVAILABLE')
    bsim = item.get('bsim_status', 'UNAVAILABLE')
    if location not in ('FUNCTION_START', ''):
        return 'INTERIOR_REVIEW'
    if item.get('top_claim_conflicts') or item.get('top_candidate_has_competitors'):
        return 'GLOBAL_CONFLICT'
    if any(k in str(vt) for k in ('DISAGREE', 'CONFLICT', 'OUTSIDE')):
        return 'VT_DISAGREEMENT'
    if bsim in ('OTHER_CANDIDATE_SUPPORTED', 'OUTSIDE_OWN_CANDIDATES'):
        return 'BSIM_DISAGREEMENT'
    if item.get('candidate_count', len(item['candidates'])) != 1:
        return 'AMBIGUOUS'
    if vt == 'AGREES_WITH_TOP_REVIEW' and bsim == 'AGREES_WITH_TOP_REVIEW':
        return 'MULTI_METHOD_AGREEMENT'
    return 'REVIEW'


def summary_rows(evidence):
    for item in evidence['items']:
        candidates = item.get('candidates') or []
        top = candidates[0] if candidates else {}
        yield {
            'section': item.get('section', ''),
            'name': item.get('name', ''),
            'reference_rva': item.get('reference_rva', ''),
            'location_status': item.get('location_status', ''),
            'status': item.get('status', ''),
            'review_priority': classify_item(item),
            'candidate_count': item.get('candidate_count', len(candidates)),
            'top_candidate_rva': top.get('target_function_rva', ''),
            'top_code_evidence': top.get('code_evidence', ''),
            'vt_status': item.get('vt_status', 'UNAVAILABLE'),
            'bsim_status': item.get('bsim_status', 'UNAVAILABLE'),
            'top_bsim_similarity': top.get('bsim_similarity'),
            'top_bsim_confidence': top.get('bsim_confidence'),
            'candidate_list_complete': not bool(item.get('candidates_truncated')),
            'explanation': '; '.join(item.get('top_vs_runner_up') or []),
        }


def write_review_csv(path, evidence):
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    rows = list(summary_rows(evidence))
    fieldnames = ['section', 'name', 'reference_rva', 'location_status',
                  'status', 'review_priority', 'candidate_count', 'top_candidate_rva',
                  'top_code_evidence', 'vt_status', 'bsim_status',
                  'top_bsim_similarity', 'top_bsim_confidence',
                  'candidate_list_complete', 'explanation']
    temp = path.with_name(path.name + '.partial')
    if temp.exists():
        raise RuntimeError('Есть незавершённая сводка: ' + str(temp))
    with temp.open('w', encoding='utf-8-sig', newline='') as f:
        writer = csv.DictWriter(f, fieldnames=fieldnames)
        writer.writeheader()
        writer.writerows(rows)
    os.replace(temp, path)
    return {'entries': len(rows), 'review_priority_counts':
            {priority: sum(row['review_priority'] == priority for row in rows)
             for priority in sorted({r['review_priority'] for r in rows})}}
