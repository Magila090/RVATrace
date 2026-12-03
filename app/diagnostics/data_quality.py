"""Compare data-reference decisions only against independently known test addresses."""
import csv
import json
import os
from pathlib import Path
from app.reports.report_layout import report_root
from app.diagnostics.quality_metrics import SCHEMA, _rva
from app.diagnostics.deep_quality import matching_hash


def evaluate_data_quality(matching, data_report, ground_truth):
    if ground_truth.get('schema')!=SCHEMA or not isinstance(ground_truth.get('cases'),list):
        raise ValueError('Нужны независимые контрольные случаи')
    if data_report.get('matching_sha256')!=matching_hash(matching):
        raise ValueError('Data XREF относится к другому matching_review.json')
    old={str(x['section']):x for x in matching['items']}
    new={str(x['section']):x for x in data_report['items']}
    seen=set();rows=[]
    for case in ground_truth['cases']:
        name=case.get('section')
        if not isinstance(name,str) or name in seen or name not in old:
            raise ValueError('Неизвестная/повторная секция {}'.format(name))
        seen.add(name)
        targets=case.get('target_rvas')
        if not isinstance(targets,list) or not targets:
            raise ValueError('Не указан target_rvas')
        truth={_rva(t) for t in targets}
        item=new.get(name)
        old_top=old[name].get('matching_top_rva')
        top=item.get('data_top_rva') if item else None
        comparable=bool(item and item.get('comparable_candidates',0)>=2 and top)
        exported={_rva(c['target_rva']) for c in item['candidates']} if item else set()
        rows.append({'section':name,'reviewed':bool(item),'comparable':comparable,
                     'truth_among_exported':bool(truth&exported),
                     'prior_correct':_rva(old_top) in truth if old_top else False,
                     'data_correct':_rva(top) in truth if comparable else None,
                     'prior_rva':old_top,'data_rva':top})
    subset=[r for r in rows if r['comparable']]
    correct=sum(r['data_correct'] for r in subset)
    stats={'schema':'dll_analyzer_data_quality_v1','ground_truth_only':True,
           'control_cases':len(rows),'reviewed_cases':sum(r['reviewed'] for r in rows),
           'comparable_cases':len(subset),
           'truth_among_exported':sum(r['truth_among_exported'] for r in rows),
           'prior_top1_correct_on_comparable':sum(r['prior_correct'] for r in subset),
           'data_top1_correct_on_comparable':correct,
           'accuracy_on_comparable':correct/len(subset) if subset else None,
           'warning':'Проверяются только кандидаты из ограниченной выборки, по независимой истине.'}
    return stats,rows


def save_data_quality(matching_path,report_path,truth_path,folder):
    matching=json.loads(Path(matching_path).read_text(encoding='utf-8'))
    report=json.loads(Path(report_path).read_text(encoding='utf-8'))
    truth=json.loads(Path(truth_path).read_text(encoding='utf-8'))
    stats,rows=evaluate_data_quality(matching,report,truth)
    folder=report_root(folder);folder.mkdir(parents=True,exist_ok=True)
    path=folder/'data_quality.json';tmp=path.with_name(path.name+'.partial')
    tmp.write_text(json.dumps(stats,ensure_ascii=False,indent=2)+'\n',encoding='utf-8')
    os.replace(tmp,path)
    path=folder/'data_quality_cases.csv';tmp=path.with_name(path.name+'.partial')
    with tmp.open('w',encoding='utf-8-sig',newline='') as fp:
        writer=csv.DictWriter(fp,fieldnames=['section','reviewed','comparable','truth_among_exported',
                                             'prior_correct','data_correct','prior_rva','data_rva'])
        writer.writeheader();writer.writerows(rows)
    os.replace(tmp,path)
    return stats
