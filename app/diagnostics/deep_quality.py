"""Ground-truth-only v0.9.5 review: compare among *selected* exportable candidates.

Never infer labels from Ghidra, BSim, VT, function names or score itself.
"""
import csv
import hashlib
import json
import os
from pathlib import Path
from app.reports.report_layout import report_root

from app.diagnostics.quality_metrics import SCHEMA, _rva


def matching_hash(matching):
    return hashlib.sha256(json.dumps(matching, sort_keys=True,
                                    ensure_ascii=False).encode('utf-8')).hexdigest()


def evaluate_deep_quality(matching, deep, truth):
    if truth.get('schema') != SCHEMA or not isinstance(truth.get('cases'), list):
        raise ValueError('Необходимо schema=dll_analyzer_ground_truth_v1 и cases[]')
    if deep.get('matching_sha256') != matching_hash(matching):
        raise ValueError('deep_review не относится к этому matching_review.json')
    matching_map={str(x['section']):x for x in matching['items']}
    deep_map={str(x['section']):x for x in deep['items']}
    seen=set(); rows=[]
    for case in truth['cases']:
        section = case.get('section')
        if not isinstance(section,str) or section in seen or section not in matching_map:
            raise ValueError('Неизвестная или повторная секция: '+str(section))
        seen.add(section)
        values=case.get('target_rvas')
        if not isinstance(values,list) or not values:
            raise ValueError('Нужен непустой target_rvas')
        targets={_rva(x) for x in values}
        prior=matching_map[section]
        deep_item=deep_map.get(section)
        deep_top=_rva(deep_item['deep_top_rva']) if deep_item and deep_item.get('deep_top_rva') else None
        prior_top=_rva(prior['matching_top_rva']) if prior.get('matching_top_rva') else None
        chosen={_rva(x['target_rva']) for x in deep_item['candidates']} if deep_item else set()
        valid=bool(deep_item and deep_item.get('comparable_candidates',0)>=2 and deep_top is not None)
        rows.append({'section':section, 'reviewed':bool(deep_item),
                     'comparable':valid, 'truth_among_exported':bool(targets&chosen),
                     'prior_correct':prior_top in targets, 'deep_correct':deep_top in targets if valid else None,
                     'prior_rva':prior.get('matching_top_rva'),
                     'deep_rva':deep_item.get('deep_top_rva') if deep_item else None})
    applicable=[x for x in rows if x['comparable']]
    return {'schema':'dll_analyzer_deep_quality_v1','ground_truth_only':True,
            'control_cases':len(rows), 'reviewed_cases':sum(x['reviewed'] for x in rows),
            'comparable_cases':len(applicable),
            'truth_among_exported':sum(x['truth_among_exported'] for x in rows),
            'prior_top1_correct_on_comparable':sum(x['prior_correct'] for x in applicable),
            'deep_top1_correct_on_comparable':sum(x['deep_correct'] for x in applicable),
            'accuracy_on_comparable':sum(x['deep_correct'] for x in applicable)/len(applicable)
                                      if applicable else None,
            'warning':'Это точность ТОЛЬКО на независимо проверенных случаях с минимум двумя сравнимыми экспортами. Не общая точность RVA.'}, rows


def save_deep_quality(matching_path, deep_path, truth_path, output_dir):
    matching=json.loads(Path(matching_path).read_text(encoding='utf-8'))
    deep=json.loads(Path(deep_path).read_text(encoding='utf-8'))
    truth=json.loads(Path(truth_path).read_text(encoding='utf-8'))
    metrics, rows=evaluate_deep_quality(matching,deep,truth)
    out=report_root(output_dir);out.mkdir(parents=True,exist_ok=True)
    path=out/'deep_quality.json'
    temp=path.with_suffix('.json.partial')
    temp.write_text(json.dumps(metrics,ensure_ascii=False,indent=2),encoding='utf-8')
    os.replace(temp,path)
    dest=out/'deep_quality_cases.csv';temp=dest.with_suffix('.csv.partial')
    with temp.open('w',encoding='utf-8-sig',newline='') as fp:
        cols=('section','reviewed','comparable','truth_among_exported','prior_correct',
              'deep_correct','prior_rva','deep_rva')
        wr=csv.DictWriter(fp,fieldnames=cols);wr.writeheader();wr.writerows(rows)
    os.replace(temp,dest)
    return metrics
