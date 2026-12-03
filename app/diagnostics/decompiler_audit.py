"""v0.15.6 independently inspect seven controversial RVA groups.

Four analyses run without reading each other's results. The saved Ghidra
pseudocode/P-code is optional but its absence stays explicit. Never TOML.
"""
from __future__ import annotations
import csv,importlib,json,os,traceback
from pathlib import Path
from app.reports.report_layout import report_root
from app.diagnostics.independent_rva_audit_common import common_context
from app.ghidra.targeted_decompiler_export import request_sets,load_saved

SCHEMA='dll_analyzer_decompiler_verification_suite_v156_v1'
MODULES=(('fileexists','app.diagnostics.decompiler_audit_fileexists'),('tickets','app.diagnostics.decompiler_audit_tickets'),
         ('flush','app.diagnostics.decompiler_audit_flush'),('strong','app.diagnostics.decompiler_audit_strong'))


def _atomic_json(path,doc):
    path=Path(path);tmp=path.with_suffix(path.suffix+'.partial')
    with tmp.open('w',encoding='utf8') as f:
        json.dump(doc,f,ensure_ascii=False,indent=2);f.write('\n');f.flush();os.fsync(f.fileno())
    os.replace(tmp,path)


def _csv(path,rows,fields):
    with Path(path).open('w',encoding='utf-8-sig',newline='') as f:
        w=csv.DictWriter(f,fieldnames=fields,extrasaction='ignore');w.writeheader()
        for row in rows:
            w.writerow({k:json.dumps(row.get(k),ensure_ascii=False) if isinstance(row.get(k),(tuple,list,dict)) else row.get(k) for k in fields})


def run_all(folder,progress=print):
    root=report_root(folder);ctx=common_context(root)
    pair,old,new=request_sets(root)
    if ctx['pair']!=pair:raise ValueError('Decomp request snapshot differs from analysis snapshot')
    saved=load_saved(root/'experimental_v156_data',pair,{'known':old,'target':new})
    if bool(saved['known'])!=bool(saved['target']):
        raise ValueError('Only one side of Ghidra decompiler export has completed')
    has_decomp=bool(saved['known'])
    if has_decomp and (set(saved['known'])!=set(old) or set(saved['target'])!=set(new)):
        raise ValueError('Incomplete selected decompilation target universe')
    legacy_dir=root/'experimental_v155';legacy={}
    for key,_ in MODULES:
        path=legacy_dir/(key+'.json')
        if not path.is_file():raise FileNotFoundError('Missing v0.15.5 '+key+' report')
        legacy[key]=json.loads(path.read_text(encoding='utf8'))
        if legacy[key].get('module')!=key:raise ValueError('Wrong v155 report '+key)
    ctx.update(decomp=saved,legacy=legacy,request_old=old,request_new=new)
    out=root/'experimental_v156';out.mkdir(parents=True,exist_ok=True)
    summaries=[];results={}
    for key,mod_name in MODULES:
        progress('v0.15.6: '+key+' ...')
        try:
            obj=importlib.import_module(mod_name).run(ctx)
            if obj.get('module')!=key or not isinstance(obj.get('groups'),list) or not isinstance(obj.get('candidates'),list):
                raise ValueError('Malformed module result '+key)
            obj['module_success']=True
            error=None
        except Exception as exc:
            error=type(exc).__name__+': '+str(exc)
            obj={'schema':SCHEMA,'module':key,'status':'ERROR','module_success':False,
                 'error':error,'traceback':traceback.format_exc(),'groups':[],'candidates':[],
                 'warnings':['Other analyses still run independently'],'verified_rvas':[],
                 'auto_approved':False,'toml_writes':0}
        results[key]=obj
        _atomic_json(out/(key+'.json'),obj)
        groups=obj['groups'];candidates=obj['candidates']
        _csv(out/(key+'_groups.csv'),groups,('name','source_rva','leader_rva','main_hypothesis_rva',
            'call_leader_rva','total_candidates','total_rivals','requested_candidate_decomp','decomp_observed',
            'with_decomp','remaining_without_decomp','missing_rivals','status','confirmed_rva'))
        _csv(out/(key+'_candidates.csv'),candidates,('name','source_rva','target_rva','decomp_status',
            'is_current_hypothesis','is_old_slot_leader','is_shifted_rival','decomp_evidence','arg_discrepancies','rejected'))
        summaries.append({'module':key,'status':obj['status'],'groups':len(groups),
           'candidates':len(candidates),'decompiled':sum(str(x.get('decomp_status','')).startswith('OBSERVED') for x in candidates),
           'error':error,'confirmed_rvas':0})
    result={'schema':SCHEMA,'pair_identity':pair,'status':('COMPLETE' if all(x['error'] is None for x in summaries) else 'PARTIAL_FAILURE'),
       'decompiler_export_available':has_decomp,'requested_old_functions':len(old),
       'requested_target_functions':len(new),'ghidra_successful_old':sum(x.get('status')=='OK' for x in saved['known'].values()),
       'ghidra_successful_target':sum(x.get('status')=='OK' for x in saved['target'].values()),
       'modules':summaries,'new_verified_rvas':0,'toml_writes':0,
       'limitations':['All observations are static, non-independent of prior Ghidra/VT evidence.',
        'No source or target function has been tested for real runtime behavior by this release.',
        'Decompiler failure, truncation or a missing competitor is never evidence of wrong RVA.',
        'FileExists remaining 98 candidates require actual interface identity + method index verification.',
        'Dispatch remains explicitly deferred.']}
    _atomic_json(out/'suite_review.json',result)
    _csv(out/'suite_summary.csv',summaries,('module','status','groups','candidates','decompiled','error','confirmed_rvas'))
    checklist=['DLL Analyzer v0.15.6 — targeted decompiler audit','',
        'Результат: '+result['status'],'Новый Ghidra экспорт: '+str(has_decomp),
        'Независимо доказано новых RVA: 0; TOML не изменён.','']
    for row in summaries:
        checklist.append(row['module']+': '+row['status']+', декомпилировано '+str(row['decompiled'])+
             ' из '+str(row['candidates'])+' (остальные могли быть не запрошены).')
    checklist += ['', 'В Ghidra прочти decomp v156 known/target JSONL, поля c_code, sites, call_sites.',
      'Проверить FileExists: таблица, индекс, 0x63FED0 vs 0xDDB60, 0xDE930.',
      'Ticket: 0x74BFE0 vs 0x867450, 0x84D950 vs 0x7DA400, slot index.',
      'FlushToDisk: 0x5D7FC0 vs 0x5D7200; шесть спорных callsites и запись на диск.',
      'RecvPkt, OptedInMask, BuildSpawnEnvBlock: side effects, ABI, independent runtime control.',
      'Ни один RVA не утверждать на основании только одинакового decompiled C/P-code.']
    (out/'CHECKLIST_RU.txt').write_text('\n'.join(checklist)+'\n',encoding='utf8')
    return {'result_folder':str(out),'status':result['status'],
          'module_statuses':{x['module']:x['status'] for x in summaries},
          'decompiler_export_available':has_decomp,'decompiled_functions':result['ghidra_successful_old']+result['ghidra_successful_target'],
          'requested_functions':len(old)+len(new),'new_verified_rvas':0,'toml_writes':0}
