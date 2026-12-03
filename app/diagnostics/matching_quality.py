"""Side-by-side baseline vs v0.9.4, ONLY using independently known truth."""
import csv
import json
import os
from pathlib import Path
from app.reports.report_layout import report_root
from app.diagnostics.quality_metrics import SCHEMA, _rva
from app.analysis.candidate_engine import evidence_digest


def evaluate_matching_quality(evidence, matching, truth):
    if truth.get('schema') != SCHEMA or not isinstance(truth.get('cases'), list):
        raise ValueError('Нужен ground_truth с schema=dll_analyzer_ground_truth_v1 и cases[]')
    if matching.get('schema') != 1 or matching.get('source_evidence_sha256') != evidence_digest(evidence):
        raise ValueError('matching_review не соответствует этому evidence_report.json')
    known = {x['section']: x for x in evidence['items']}
    current = {x['section']: x for x in matching['items']}
    seen = set()
    rows = []
    for case in truth['cases']:
        section = case.get('section')
        if not isinstance(section, str) or section in seen or section not in known or section not in current:
            raise ValueError('Неизвестная/повторная секция: ' + str(section))
        seen.add(section)
        expected = case.get('target_rvas')
        if not isinstance(expected, list) or not expected:
            raise ValueError('Нужен непустой массив target_rvas')
        correct = {_rva(s) for s in expected}
        original = [_rva(x['target_function_rva']) for x in known[section]['candidates']]
        improved = [_rva(x['target_function_rva']) for x in current[section]['matching_candidates']]
        def first_is_correct(entries):
            return bool(entries and entries[0] in correct)
        rows.append({
            'section': section, 'name': known[section].get('name',''),
            'true_rvas': '; '.join('0x{:X}'.format(x) for x in sorted(correct)),
            'original_top': '0x{:X}'.format(original[0]) if original else '',
            'matching_top': '0x{:X}'.format(improved[0]) if improved else '',
            'old_top1_correct': first_is_correct(original),
            'new_top1_correct': first_is_correct(improved),
            'old_top3_correct': bool(correct.intersection(original[:3])),
            'new_top3_correct': bool(correct.intersection(improved[:3])),
            'old_found': bool(correct.intersection(original)),
            'new_found': bool(correct.intersection(improved)),
            'old_top_present': bool(original), 'new_top_present': bool(improved),
            'old_count': len(original), 'new_count': len(improved),
            'decision': current[section]['decision'],
        })
    n = len(rows)
    def count(key):
        return sum(bool(r[key]) for r in rows)
    def ratio(key):
        return count(key) / n if n else None
    return {
        'schema': 'dll_analyzer_matching_quality_v1',
        'ground_truth_only': True, 'cases_evaluated': n,
        'baseline': {'top1_correct': count('old_top1_correct'), 'top1_accuracy': ratio('old_top1_correct'),
                     'top3_correct': count('old_top3_correct'), 'top3_recall': ratio('old_top3_correct'),
                     'candidate_recall': ratio('old_found')},
        'v094': {'top1_correct': count('new_top1_correct'), 'top1_accuracy': ratio('new_top1_correct'),
                 'top3_correct': count('new_top3_correct'), 'top3_recall': ratio('new_top3_correct'),
                 'candidate_recall': ratio('new_found')},
        'delta': {'top1_correct': count('new_top1_correct') - count('old_top1_correct'),
                  'top3_correct': count('new_top3_correct') - count('old_top3_correct')},
        'warning': ('Контрольные случаи должны быть независимо подтверждены. '
                    'Нельзя получать эталонную истину из VT/BSim/ранжирования.')
    }, rows


def save_matching_quality(evidence_path, matching_path, truth_path, out_dir):
    evidence = json.loads(Path(evidence_path).read_text(encoding='utf-8'))
    matching = json.loads(Path(matching_path).read_text(encoding='utf-8'))
    truth = json.loads(Path(truth_path).read_text(encoding='utf-8'))
    metrics, rows = evaluate_matching_quality(evidence, matching, truth)
    out = report_root(out_dir)
    out.mkdir(parents=True, exist_ok=True)
    dest = out/'matching_quality.json'
    temp = dest.with_suffix('.json.partial')
    temp.write_text(json.dumps(metrics, ensure_ascii=False, indent=2) + '\n', encoding='utf-8')
    os.replace(temp, dest)
    file = out/'matching_quality_cases.csv'
    tmp = file.with_suffix('.csv.partial')
    with tmp.open('w', encoding='utf-8-sig', newline='') as fp:
        fields = ('section', 'name', 'true_rvas', 'original_top', 'matching_top',
                  'old_top1_correct', 'new_top1_correct', 'old_top3_correct',
                  'new_top3_correct', 'old_found', 'new_found', 'old_top_present',
                  'new_top_present', 'old_count', 'new_count', 'decision')
        writer = csv.DictWriter(fp, fieldnames=fields)
        writer.writeheader()
        writer.writerows(rows)
    os.replace(tmp, file)
    return metrics
