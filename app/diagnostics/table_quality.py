"""Ground-truth-only evaluation of v0.9.8 table results.

Tied or insufficient table candidates are an explicit abstention, not a win.
"""
import csv
import json
import os
from pathlib import Path
from app.reports.report_layout import report_root
from app.diagnostics.quality_metrics import SCHEMA, _rva
from app.diagnostics.deep_quality import matching_hash


def evaluate_table_quality(matching,report,truth):
    if truth.get('schema')!=SCHEMA or not isinstance(truth.get('cases'),list):
        raise ValueError('Нужны независимо известные соответствия RVA')
    if report.get('matching_sha256')!=matching_hash(matching):
        raise ValueError('Отчёт таблиц относится к другому matching_review.json')
    old={str(x['section']):x for x in matching['items']}
    new={str(x['section']):x for x in report['items']}
    rows=[];seen=set()
    for case in truth['cases']:
        section=case.get('section')
        if not isinstance(section,str) or section in seen or section not in old:
            raise ValueError('Неизвестная или повторяющаяся секция {}'.format(section))
        seen.add(section)
        targets=case.get('target_rvas')
        if not isinstance(targets,list) or not targets:
            raise ValueError('Нет независимых RVA для '+section)
        known={_rva(x) for x in targets}
        selected=new.get(section)
        prior=old[section].get('matching_top_rva')
        leader=selected.get('unique_table_leader') if selected else None
        comparable=bool(leader and selected.get('comparable_candidates',0)>=1)
        reviewed={_rva(c['target_rva']) for c in selected['candidates']} if selected else set()
        rows.append({'section':section,'reviewed':bool(selected),
                     'truth_in_candidate_set':bool(reviewed&known),
                     'table_decision':selected.get('decision') if selected else 'NOT_REVIEWED',
                     'table_comparable':comparable,
                     'baseline_top_correct':_rva(prior) in known if prior else False,
                     'table_top_correct':_rva(leader) in known if comparable else None,
                     'baseline_top_rva':prior,'table_top_rva':leader})
    useful=[x for x in rows if x['table_comparable']]
    return {'schema':'dll_analyzer_table_quality_v1','ground_truth_only':True,
            'cases':len(rows),'reviewed':sum(x['reviewed'] for x in rows),
            'truth_in_full_candidate_set':sum(x['truth_in_candidate_set'] for x in rows),
            'leader_cases':len(useful),'abstentions':len(rows)-len(useful),
            'baseline_top1_correct_on_leader_subset':sum(x['baseline_top_correct'] for x in useful),
            'table_top1_correct_on_leader_subset':sum(x['table_top_correct'] for x in useful),
            'warning':'Точность считается только на независимых ответах; ничьи не записываются как правильные.'},rows


def save_table_quality(matching_path,report_path,truth_path,folder):
    matching=json.loads(Path(matching_path).read_text(encoding='utf-8'))
    review=json.loads(Path(report_path).read_text(encoding='utf-8'))
    truth=json.loads(Path(truth_path).read_text(encoding='utf-8'))
    stats,rows=evaluate_table_quality(matching,review,truth)
    folder=report_root(folder);folder.mkdir(exist_ok=True,parents=True)
    p=folder/'table_quality.json'
    t=p.with_name(p.name+'.partial')
    t.write_text(json.dumps(stats,indent=2,ensure_ascii=False)+'\n',encoding='utf-8');os.replace(t,p)
    p=folder/'table_quality_cases.csv';t=p.with_name(p.name+'.partial')
    with t.open('w',encoding='utf-8-sig',newline='') as f:
        writer=csv.DictWriter(f,fieldnames=list(rows[0]) if rows else [
            'section','reviewed','truth_in_candidate_set','table_decision',
            'table_comparable','baseline_top_correct','table_top_correct',
            'baseline_top_rva','table_top_rva'])
        writer.writeheader();writer.writerows(rows)
    os.replace(t,p)
    return stats
