"""v0.15.5: run five independent RVA audits, with per-module failure isolation.

One shared, SHA-validated immutable snapshot. Each module computes its own
observations and must not rely on another module's result. No TOML writes,
no data mutation outside experimental_v155. Optional old v154 read-only Ghidra
export is a separate explicit user action.
"""
from __future__ import annotations
import csv
import importlib
import json
import os
import traceback
from pathlib import Path
from app.reports.report_layout import report_root
from app.diagnostics.independent_rva_audit_common import common_context

SCHEMA='dll_analyzer_verification_suite_v155_v1'
MODULES=(('fileexists','app.diagnostics.independent_rva_audit_fileexists'),
         ('tickets','app.diagnostics.independent_rva_audit_tickets'),
         ('flush','app.diagnostics.independent_rva_audit_flush'),
         ('strong','app.diagnostics.independent_rva_audit_strong'),
         ('global','app.diagnostics.independent_rva_audit_global'))


def atomic_json(path,data):
    path=Path(path)
    temp=path.with_name(path.name+'.partial')
    with temp.open('w',encoding='utf-8') as f:
        json.dump(data,f,ensure_ascii=False,indent=2)
        f.write('\n');f.flush();os.fsync(f.fileno())
    os.replace(temp,path)


def write_csv(path,rows,fields):
    with Path(path).open('w',encoding='utf-8-sig',newline='') as f:
        writer=csv.DictWriter(f,fieldnames=fields,extrasaction='ignore')
        writer.writeheader()
        for row in rows:
            writer.writerow({key:json.dumps(value,ensure_ascii=False) if isinstance(value,(dict,list,tuple))
                             else value for key,value in row.items()})


def run_all(folder,progress=print):
    root=report_root(folder)
    context=common_context(root)
    result_folder=root/'experimental_v155';result_folder.mkdir(parents=True,exist_ok=True)
    outputs={};summary=[]
    for key,module_name in MODULES:
        progress('v0.15.5: '+key+' ...')
        try:
            obj=importlib.import_module(module_name).run(context)
            if not isinstance(obj,dict) or obj.get('module')!=key:
                raise ValueError('Malformed independent module result: '+key)
            obj['module_success']=True
        except Exception as ex:
            obj={'schema':'dll_analyzer_v155_module_v1','module':key,'status':'ERROR',
                 'module_success':False,'groups':[],'details':[],
                 'error':f'{type(ex).__name__}: {ex}',
                 'traceback':traceback.format_exc()[-6000:],
                 'auto_approved':False,'toml_modified':False}
            progress('  v155 module '+key+' failed: '+str(ex))
        outputs[key]=obj
        atomic_json(result_folder/(key+'.json'),obj)
        summary.append({'module':key,'status':obj['status'],'module_success':obj['module_success'],
                        'groups':len(obj.get('groups',[])),
                        'details':len(obj.get('details',[])),
                        'warnings':len(obj.get('warnings',[])),
                        'error':obj.get('error','')})
    suite={'schema':SCHEMA,'pair_identity':context['pair'],
       'status':'COMPLETE' if all(x['module_success'] for x in summary) else 'PARTIAL_WITH_MODULE_ERRORS',
       'module_summary':summary,'modules':{k:{'status':v['status'],'group_count':len(v['groups'])}
                                      for k,v in outputs.items()},
       'data_quality':{'verified_vt_anchors':len(context['vt']),
                       'v152_present':bool(context['v152']['known'] and context['v152']['target']),
                       'v154_present':bool(context['v154']['known'] and context['v154']['target']),
                       'input_warnings':context['feature_errors']},
       'new_verified_rvas':0,'automatic_toml_writes':0,
       'warnings':['All five modules are diagnostic and do not confirm semantic equivalence.',
                   'VERIFIED is reserved for independent validation not available from static reports.',
                   'Module results are independent computations over a shared read-only snapshot.']}
    atomic_json(result_folder/'suite_review.json',suite)
    write_csv(result_folder/'suite_summary.csv',summary,
              ('module','status','module_success','groups','details','warnings','error'))
    for key in ('fileexists','tickets','flush','strong','global'):
        sub=outputs[key]
        rows=sub.get('groups') or []
        if rows:
            fields=list(dict.fromkeys(k for row in rows for k in row))
            write_csv(result_folder/(key+'_groups.csv'),rows,fields)
    # Each independent module also gets a machine-readable candidate CSV.
    # Preserve nested evidence as serialized JSON rather than losing provenance.
    for key,obj in outputs.items():
        candidates=[]
        for element in obj.get('details',[]):
            if not isinstance(element,dict):continue
            if isinstance(element.get('candidates'),list):
                for row in element['candidates']:
                    if isinstance(row,dict):
                        candidates.append({'source_rva':element.get('source_rva'),
                                           'name':element.get('name'),**row})
            else:candidates.append(element)
        fields=list(dict.fromkeys(field for item in candidates for field in item))
        write_csv(result_folder/(key+'_candidates.csv'),candidates,
                  fields or ('source_rva','target_rva','evidence'))
    # Full candidate details each in own artifact, plus flat global decision ledger.
    flat=[]
    for key,result in outputs.items():
        for group in result.get('groups',[]):
            flat.append({'module':key,'source_rva':group.get('source_rva'),
                         'name':group.get('name') or group.get('names'),
                         'suggested_rva':(group.get('leader_rva') or group.get('suggested_rva') or
                             group.get('call_leader_rva')),
                         'status':group.get('candidate_status') or result['status'],
                         'confirmed_rva':None,'requires_manual_check':True})
    write_csv(result_folder/'decision_ledger.csv',flat,
        ('module','source_rva','name','suggested_rva','status','confirmed_rva','requires_manual_check'))
    checklist=['DLL Analyzer v0.15.5 — five independent verification checks','',
      'Все варианты RVA являются гипотезами. TOML и старые отчёты не изменены.','',
      'Результат: '+suite['status'],'']
    for row in summary:
        checklist.append(row['module']+': '+row['status']+'; '+(row['error'] or 'отчёт сохранён'))
    checklist += ['','Приоритет последующей проверки:',
                  '1. FileExists — истинная принадлежность интерфейсу и индекс метода.',
                  '2. Ticket — подтвердить слот, учесть сдвиги других методов.',
                  '3. FlushToDisk — разобрать аргументы конкретных CALL и конкурента.',
                  '4. RecvPkt/OptedInMask/BuildSpawnEnvBlock — независимые контрольные вызовы.',
                  '5. Все 46 групп — проверить глобальные коллизии и Dispatch отдельно.',
                  '','Не считать отсутствие признака доказательством неверности RVA.']
    (result_folder/'CHECKLIST_RU.txt').write_text('\n'.join(checklist)+'\n',encoding='utf-8')
    return {'result_folder':str(result_folder),'status':suite['status'],
            'module_statuses':{x['module']:x['status'] for x in summary},
            'module_errors':{x['module']:x['error'] for x in summary if x['error']},
            'v154_export_reused':suite['data_quality']['v154_present'],
            'new_verified_rvas':0,'toml_writes':0}
