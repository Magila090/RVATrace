"""Optional, independent-ground-truth assessment of diagnostic ranking.

No proxy labels: the user must provide independently established target RVAs.
Never infer correctness from BSim/VT scores, names, or address proximity.
"""
import argparse
import csv
import json
import os
from pathlib import Path
from app.reports.report_layout import report_root

from app.reports.review_dashboard import load_review

SCHEMA = 'dll_analyzer_ground_truth_v1'


def _rva(value):
    if not isinstance(value, str) or not value.lower().startswith('0x'):
        raise ValueError('RVA должен быть шестнадцатеричной строкой 0x...')
    number = int(value, 16)
    if not 0 <= number <= 0xffffffff:
        raise ValueError('RVA вне диапазона uint32')
    return number


def evaluate(evidence, truth):
    if truth.get('schema') != SCHEMA or not isinstance(truth.get('cases'), list):
        raise ValueError('Нужен ground_truth с schema=dll_analyzer_ground_truth_v1 и cases[]')
    known = {x['section']: x for x in evidence['items']}
    included = set()
    rows = []
    for case in truth['cases']:
        section = case.get('section')
        if not isinstance(section, str) or section not in known or section in included:
            raise ValueError('Неизвестная или повторная секция ground_truth: ' + str(section))
        included.add(section)
        target_rvas = case.get('target_rvas')
        if not isinstance(target_rvas, list) or not target_rvas:
            raise ValueError('Для каждой секции нужен непустой target_rvas')
        truth_set = {_rva(v) for v in target_rvas}
        item = known[section]
        candidates = item.get('candidates', [])
        predicted = [_rva(c['target_function_rva']) for c in candidates]
        top = predicted[0] if predicted else None
        vt = {_rva(m['target_function_rva']) for m in item.get('vt_matches', [])}
        bsim = {_rva(m['target_function_rva']) for m in item.get('bsim_matches', [])}
        rows.append({
            'section': section, 'name': item.get('name', ''),
            'truth_target_rvas': '; '.join('0x{:X}'.format(x) for x in sorted(truth_set)),
            'top_candidate': '0x{:X}'.format(top) if top is not None else '',
            'top1_correct': bool(top in truth_set) if top is not None else False,
            'top1_available': top is not None,
            'truth_in_own_candidates': bool(truth_set.intersection(predicted)),
            'truth_in_vt_candidates': bool(truth_set.intersection(vt)),
            'truth_in_bsim_candidates': bool(truth_set.intersection(bsim)),
            'candidate_count': len(candidates),
            'reference_status': item.get('status', ''),
        })
    count = len(rows)
    predicted_count = sum(x['top1_available'] for x in rows)
    top_correct = sum(x['top1_correct'] for x in rows)
    candidate_found = sum(x['truth_in_own_candidates'] for x in rows)
    return {
        'schema': 'dll_analyzer_quality_metrics_v1',
        'basis': 'independent_known_correspondences_only',
        'cases_evaluated': count,
        'top1_selected': predicted_count,
        'top1_correct': top_correct,
        'top1_incorrect': predicted_count - top_correct,
        'top1_precision_on_selected': top_correct / predicted_count if predicted_count else None,
        'top1_coverage': predicted_count / count if count else None,
        'candidate_recall': candidate_found / count if count else None,
        'no_candidate_rate': (count - predicted_count) / count if count else None,
        'ambiguous_count': sum(x['candidate_count'] > 1 for x in rows),
        'vt_recall_where_available': sum(x['truth_in_vt_candidates'] for x in rows),
        'bsim_recall_where_available': sum(x['truth_in_bsim_candidates'] for x in rows),
        'warning': ('Метрики только для независимого контрольного набора. '
                    'Top-1 — диагностическое ранжирование, не автоматическое подтверждение.'),
    }, rows


def save_quality(evidence_path, truth_path, output_dir):
    evidence = load_review(evidence_path)
    truth = json.loads(Path(truth_path).read_text(encoding='utf-8'))
    summary, rows = evaluate(evidence, truth)
    out = report_root(output_dir)
    out.mkdir(parents=True, exist_ok=True)
    meta = out/'quality_metrics.json'
    temp = meta.with_name(meta.name + '.partial')
    temp.write_text(json.dumps(summary, ensure_ascii=False, indent=2) + '\n', encoding='utf-8')
    os.replace(temp, meta)
    dest = out/'quality_cases.csv'
    temp_csv = dest.with_name(dest.name + '.partial')
    with temp_csv.open('w', encoding='utf-8-sig', newline='') as f:
        fields = ('section', 'name', 'truth_target_rvas', 'top_candidate', 'top1_correct',
                  'top1_available', 'truth_in_own_candidates', 'truth_in_vt_candidates',
                  'truth_in_bsim_candidates', 'candidate_count', 'reference_status')
        writer = csv.DictWriter(f, fieldnames=fields)
        writer.writeheader()
        writer.writerows(rows)
    os.replace(temp_csv, dest)
    return summary


def main():
    p = argparse.ArgumentParser(description='Independent ground-truth quality check')
    p.add_argument('--evidence', required=True)
    p.add_argument('--ground-truth', required=True)
    p.add_argument('--out', required=True)
    a = p.parse_args()
    print(json.dumps(save_quality(a.evidence, a.ground_truth, a.out),
                     ensure_ascii=False, indent=2))


if __name__ == '__main__':
    main()
