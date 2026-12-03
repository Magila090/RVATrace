"""Independent-ground-truth-only v0.9.6 XREF quality. No proxy labels from VT."""
import csv
import json
import os
from pathlib import Path
from app.reports.report_layout import report_root
from app.diagnostics.quality_metrics import SCHEMA, _rva
from app.diagnostics.deep_quality import matching_hash


def evaluate_xref_quality(matching, xref, truth):
    if truth.get('schema') != SCHEMA or not isinstance(truth.get('cases'), list):
        raise ValueError('Нужны schema=dll_analyzer_ground_truth_v1 и cases[]')
    if xref.get('matching_sha256') != matching_hash(matching):
        raise ValueError('XREF-отчёт относится к другому matching_review.json')
    original = {str(x['section']): x for x in matching['items']}
    new = {str(x['section']): x for x in xref['items']}
    seen, rows = set(), []
    for case in truth['cases']:
        section = case.get('section')
        if not isinstance(section, str) or section in seen or section not in original:
            raise ValueError('Неизвестная или повторная секция: '+str(section))
        seen.add(section)
        labels = case.get('target_rvas')
        if not isinstance(labels, list) or not labels:
            raise ValueError('Нужен непустой target_rvas')
        truth_set = {_rva(t) for t in labels}
        entry = new.get(section)
        preceding = original[section].get('matching_top_rva')
        predicted = entry.get('xref_top_rva') if entry else None
        comparable = bool(entry and entry.get('comparable_candidates',0) >= 2 and
                          predicted is not None)
        exported = {_rva(c['target_rva']) for c in entry['candidates']} if entry else set()
        rows.append({'section': section, 'reviewed': entry is not None,
                     'comparable': comparable, 'truth_among_exported': bool(exported & truth_set),
                     'prior_correct': _rva(preceding) in truth_set if preceding else False,
                     'xref_correct': _rva(predicted) in truth_set if comparable else None,
                     'prior_rva': preceding, 'xref_rva': predicted})
    applicable = [x for x in rows if x['comparable']]
    correct = sum(x['xref_correct'] for x in applicable)
    return ({'schema': 'dll_analyzer_xref_quality_v1', 'ground_truth_only': True,
             'control_cases': len(rows), 'reviewed_cases': sum(x['reviewed'] for x in rows),
             'comparable_cases': len(applicable),
             'truth_among_exported': sum(x['truth_among_exported'] for x in rows),
             'prior_top1_correct_on_comparable': sum(x['prior_correct'] for x in applicable),
             'xref_top1_correct_on_comparable': correct,
             'accuracy_on_comparable': correct/len(applicable) if applicable else None,
             'warning': 'Точность только по независимо известным соответствиям; '
                        'выборка из ограниченного списка кандидатов.'}, rows)


def save_xref_quality(matching_path, xref_path, truth_path, output_dir):
    matching = json.loads(Path(matching_path).read_text(encoding='utf-8'))
    xref = json.loads(Path(xref_path).read_text(encoding='utf-8'))
    truth = json.loads(Path(truth_path).read_text(encoding='utf-8'))
    metrics, rows = evaluate_xref_quality(matching, xref, truth)
    directory = report_root(output_dir)
    directory.mkdir(parents=True, exist_ok=True)
    destination = directory/'xref_quality.json'
    temporary = destination.with_name(destination.name+'.partial')
    temporary.write_text(json.dumps(metrics, ensure_ascii=False, indent=2)+'\n', encoding='utf-8')
    os.replace(temporary, destination)
    csvpath = directory/'xref_quality_cases.csv'
    temporary = csvpath.with_name(csvpath.name+'.partial')
    with temporary.open('w', encoding='utf-8-sig', newline='') as f:
        cols = ['section', 'reviewed', 'comparable', 'truth_among_exported',
                'prior_correct', 'xref_correct', 'prior_rva', 'xref_rva']
        writer = csv.DictWriter(f, fieldnames=cols)
        writer.writeheader()
        writer.writerows(rows)
    os.replace(temporary, csvpath)
    return metrics
