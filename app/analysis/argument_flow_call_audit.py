"""v0.12.5: bounded P-code taint and direct CALL-site observational audit.

No complete interprocedural equivalence, indirect-call completeness, or RVA
approval is inferred. SHA-bound read-only exports. Only matches previously
verified source/target function-entry RVAs for this DLL pair.
"""
from pathlib import Path
from app.reports.report_layout import report_root
import csv
import hashlib
import json
import os
from app.core.cache_engine import (PROJECT_NAME, ExclusiveLock, atomic_json, execute,
    find_headless, resource_dir, sha256)
from app.analysis.short_wrapper import _projects
from app.analysis.structural_recovery import ri, hx

SCHEMA='dll_analyzer_argflow_call_v125_v1'
AUDIT_SCHEMA='dll_analyzer_flow_call_audit_v125_v1'
MAX_REQUESTS=64
MAX_PREFIX=128
MAX_DIRECT_CALLS=48
MAX_BACK=24
SINKS={'MEMORY_ADDRESS','MEMORY_STORE_DATA','BRANCH_CONDITION',
       'RETURN_OPERAND','CALL_ARG_POSSIBLE'}
SETUPS={'EXPLICIT_ZERO','EXPLICIT_NONZERO_CONSTANT','WRITTEN_VALUE_UNKNOWN',
        'NO_LOCAL_WRITE_OBSERVED','UNKNOWN_CONTROL_BOUNDARY'}
STOPS={'FIRST_CONTROL_TRANSFER','END_OF_FUNCTION_BODY','PREFIX_LIMIT_REACHED'}
REGS=('R8','R9')


def select_flow_requests(argument_audit):
    known=set();target=set();involved=[]
    for item in argument_audit.get('comparisons',[]):
        if item.get('status')!='OBSERVED_ENTRY_REGISTER_COLLAPSE_RISK':
            continue
        src=ri(item.get('source_rva'))
        leader=ri(item.get('leader_rva'))
        endpoint=ri(item.get('endpoint_rva'))
        rival=ri(item.get('rival_rva'))
        zeros=item.get('forced_zero_registers') or []
        if None in (src,leader,endpoint,rival) or any(r not in REGS for r in zeros):
            continue
        known.add(src);target.update((leader,endpoint))
        involved.append((src,rival,leader,endpoint,sorted(set(zeros))))
    if len(known)>MAX_REQUESTS or len(target)>MAX_REQUESTS:
        raise ValueError('Too many argument-flow function requests')
    return {'known':sorted(known),'target':sorted(target),'involved':involved}


def validate_snapshot(rows,requested,inventory):
    wanted={ri(r) for r in requested}
    inv={ri(x.get('rva')):x for x in inventory or []}
    if None in wanted or len(rows)!=len(wanted):
        raise ValueError('Argument-flow export count mismatch')
    out={}
    for doc in rows:
        if not isinstance(doc,dict):raise ValueError('Invalid argument-flow record')
        r=ri(doc.get('rva'))
        if r not in wanted or r in out or r not in inv:raise ValueError('Unexpected or duplicated function RVA')
        if doc.get('schema')!=SCHEMA or doc.get('complete') is not True:
            raise ValueError('Invalid argument-flow schema or completeness')
        full=doc.get('full_instruction_count')
        if type(full) is not int or full!=inv[r].get('instruction_count') or full<1:
            raise ValueError('Function instruction count mismatch')
        prefix=doc.get('entry_flow')
        if not isinstance(prefix,dict):raise ValueError('Missing entry flow')
        n=prefix.get('scanned_instructions');stop=prefix.get('stop_reason')
        sites=prefix.get('sites')
        if (type(n) is not int or not 1<=n<=min(MAX_PREFIX,full) or
            stop not in STOPS or not isinstance(sites,list) or len(sites)!=n or
            (stop=='PREFIX_LIMIT_REACHED' and n!=MAX_PREFIX) or
            (stop=='END_OF_FUNCTION_BODY' and n!=full)):
            raise ValueError('Invalid entry-flow coverage')
        seen=set()
        for site in sites:
            if not isinstance(site,dict) or not isinstance(site.get('mnemonic'),str):
                raise ValueError('Invalid flow site')
            addr=ri(site.get('site_rva'))
            if addr is None or addr in seen:raise ValueError('Invalid/duplicate flow site RVA')
            seen.add(addr)
        if ri(sites[0]['site_rva'])!=r:raise ValueError('Flow trace misses function entry')
        sinks=prefix.get('sinks')
        if not isinstance(sinks,dict) or set(sinks)!=set(REGS):
            raise ValueError('Flow trace missing register sinks')
        for reg in REGS:
            v=sinks[reg]
            if not isinstance(v,list) or any(s not in SINKS for s in v) or len(v)!=len(set(v)):
                raise ValueError('Invalid argument taint sinks')
        callers=doc.get('callers')
        if not isinstance(callers,dict) or type(callers.get('direct_callsite_count')) is not int:
            raise ValueError('Incomplete direct caller summary')
        total=callers['direct_callsite_count']
        seen_sites=set();calls=callers.get('sites')
        if (total<0 or not isinstance(calls,list) or len(calls)!=min(total,MAX_DIRECT_CALLS) or
            type(callers.get('truncated')) is not bool or
            callers['truncated']!=(total>MAX_DIRECT_CALLS)):
            raise ValueError('Direct callsite coverage inconsistent')
        for call in calls:
            if not isinstance(call,dict) or ri(call.get('caller_rva')) is None:
                raise ValueError('Invalid caller entry')
            addr=ri(call.get('site_rva'))
            if addr is None or addr in seen_sites:raise ValueError('Duplicate/missing direct callsite')
            seen_sites.add(addr)
            if any(call.get(k) not in SETUPS for k in ('r8_setup','r9_setup')):
                raise ValueError('Invalid direct-call argument setup')
        out[r]=doc
    if set(out)!=wanted:raise ValueError('Missing function entry RVA from flow export')
    return out


def _read(path):
    return [json.loads(s) for s in Path(path).read_text(encoding='utf-8').splitlines() if s.strip()]


def export_or_load(ghidra_home,cache_root,binary_sha,addresses,inventory,out,role,progress=print):
    wanted=sorted({ri(r) for r in addresses})
    if not wanted:return {},{'mode':'NO_FLOW_REQUESTS','count':0,'role':role}
    if None in wanted or len(wanted)>MAX_REQUESTS or role not in ('known','target'):
        raise ValueError('Invalid argument-flow requests')
    try:project,metadata,build=_projects(cache_root,binary_sha,ghidra_home)
    except RuntimeError as exc:
        if ghidra_home is None and 'found 0 in ' in str(exc):
            return {},{'mode':'CACHE_NOT_AVAILABLE','count':0,'role':role}
        raise
    script=resource_dir()/'ExportArgumentFlowCalls.java'
    names=[hx(x) for x in wanted]
    payload={'schema':SCHEMA,'binary_sha256':binary_sha,'ghidra_build':build,
             'script_sha256':sha256(script),'addresses':names}
    key=hashlib.sha256(json.dumps(payload,sort_keys=True).encode('utf-8')).hexdigest()[:24]
    folder=project/'argument_flow_exports'
    path=folder/('flow_'+key+'.jsonl');meta=folder/('flow_'+key+'.meta.json')
    req=folder/('flow_'+key+'.requests.txt')
    if path.exists() or meta.exists():
        if not path.is_file() or not meta.is_file():raise RuntimeError('Partial argument-flow cache')
        doc=json.loads(meta.read_text(encoding='utf-8'))
        if (doc.get('complete') is not True or any(doc.get(k)!=v for k,v in payload.items()) or
            doc.get('count')!=len(wanted) or doc.get('content_sha256')!=sha256(path)):
            raise RuntimeError('Stale or corrupt argument-flow cache')
        return validate_snapshot(_read(path),wanted,inventory),{
            'mode':'SHA_VERIFIED_CACHE','role':role,'count':len(wanted),'cache_path':str(path)}
    if not ghidra_home:
        return {},{'mode':'CACHE_NOT_AVAILABLE','role':role,'count':0,'requested':len(wanted)}
    folder.mkdir(parents=True,exist_ok=True)
    with ExclusiveLock(project/'argument_flow_exports.lock'):
        if path.exists() or meta.exists():raise RuntimeError('Argument-flow cache appeared during export')
        req.write_text('\n'.join(names)+'\n',encoding='utf-8')
        temp=folder/('flow_'+key+'.partial.jsonl')
        if temp.exists():raise RuntimeError('Incomplete prior argument-flow export')
        cmd=[str(find_headless(ghidra_home)),str(project),PROJECT_NAME,'-process',
             metadata.get('dll_name') or '', '-scriptPath',str(resource_dir()),
             '-postScript',script.name,str(temp),str(req),'-noanalysis','-readOnly',
             '-max-cpu','4']
        execute(cmd,report_root(out)/('ghidra_argument_flow_'+role+'.log'),progress,
                required_marker='ARGFLOW_CALL_OK:')
        records=validate_snapshot(_read(temp),wanted,inventory)
        os.replace(temp,path)
        atomic_json(meta,{**payload,'complete':True,'count':len(wanted),
                          'content_sha256':sha256(path)})
        return records,{'mode':'GHIDRA_READONLY_EXPORTED','role':role,
                        'count':len(wanted),'cache_path':str(path)}


def _observations(doc,regs):
    if not doc:return {'sinks':{},'calls':{},'unknown':True}
    sinks=doc['entry_flow']['sinks']
    calls=doc['callers']['sites']
    return {'sinks':{reg:sinks[reg] for reg in regs},
        'calls':{reg:{k:sum(call[reg.lower()+'_setup']==k for call in calls)
                      for k in sorted(SETUPS)} for reg in regs},
        'direct_callsites':doc['callers']['direct_callsite_count'],
        'callsite_truncated':doc['callers']['truncated'],
        'prefix_stop':doc['entry_flow']['stop_reason'],'unknown':True}


def build_flow_audit(pair,requests,known_records,target_records,known_info,target_info):
    comparisons=[]
    for src,rival,leader,endpoint,zeroed in requests['involved']:
        src_doc=known_records.get(src)
        leader_doc=target_records.get(leader)
        end_doc=target_records.get(endpoint)
        source=_observations(src_doc,zeroed)
        leading=_observations(leader_doc,zeroed)
        endpoint_ob=_observations(end_doc,zeroed)
        src_nonzero=any(source.get('calls',{}).get(reg,{}).get('EXPLICIT_NONZERO_CONSTANT',0)>0
                        for reg in zeroed)
        src_memory=any(any(x in source.get('sinks',{}).get(reg,[])
            for x in ('MEMORY_STORE_DATA','MEMORY_ADDRESS','BRANCH_CONDITION','RETURN_OPERAND'))
                        for reg in zeroed)
        if not all((src_doc,leader_doc,end_doc)):
            status='INCOMPLETE_VERIFIED_EXPORT'
        elif src_nonzero and src_memory:
            status='NONZERO_CALL_AND_SINK_OBSERVED_NOT_PROOF'
        elif src_nonzero:
            status='NONZERO_DIRECT_CALL_OBSERVED_NOT_PROOF'
        elif src_memory:
            status='POSSIBLE_DATAFLOW_SINK_NOT_PROOF'
        else:
            status='NO_DISCRIMINATING_BOUNDED_EVIDENCE'
        comparisons.append({'source_rva':hx(src),'rival_rva':hx(rival),
            'leader_rva':hx(leader),'endpoint_rva':hx(endpoint),
            'forced_zero_registers':zeroed,'source':source,'leader':leading,'endpoint':endpoint_ob,
            'status':status,'candidate_excluded':False,'rva_auto_approved':False,
            'warning':'Bounded single-block raw P-code and direct static CALL references only. '
            'Indirect calls, alternate paths, caller ABI, effects after call and dynamic behavior unknown.'})
    summary={'audited_comparisons':len(comparisons),
      'fully_exported':sum(x['status']!='INCOMPLETE_VERIFIED_EXPORT' for x in comparisons),
      'observed_explicit_nonzero_calls':sum('NONZERO' in x['status'] for x in comparisons),
      'new_approved_rvas':0,'new_excluded_rivals':0}
    return {'schema':AUDIT_SCHEMA,'pair_identity':pair,'known_export':known_info,
      'target_export':target_info,'requests':{
        'known':[hx(x) for x in requests['known']],
        'target':[hx(x) for x in requests['target']]},
      'records':{'known':[known_records[k] for k in sorted(known_records)],
                 'target':[target_records[k] for k in sorted(target_records)]},
      'comparisons':comparisons,'summary':summary,
      'limitations':'Observational static evidence only, NOT full interprocedural proof. '
        'No automatic RVA promotion/dismissal; source TOML and Dispatch remain unchanged.'}


def write_flow_reports(folder,review):
    folder=report_root(folder);folder.mkdir(parents=True,exist_ok=True)
    atomic_json(folder/'argument_flow_review.json',review)
    cols=['source_rva','rival_rva','leader_rva','endpoint_rva','forced_zero_registers',
          'status','source_direct_callsite_count','source_R8_nonzero','source_R9_nonzero',
          'source_R8_sinks','source_R9_sinks','candidate_excluded','rva_auto_approved']
    with (folder/'argument_flow_comparisons.csv').open('w',encoding='utf-8-sig',newline='') as f:
        w=csv.DictWriter(f,fieldnames=cols);w.writeheader()
        for item in review['comparisons']:
            s=item['source'];c=s.get('calls',{})
            w.writerow({'source_rva':item['source_rva'],'rival_rva':item['rival_rva'],
                'leader_rva':item['leader_rva'],'endpoint_rva':item['endpoint_rva'],
                'forced_zero_registers':';'.join(item['forced_zero_registers']),
                'status':item['status'],'source_direct_callsite_count':s.get('direct_callsites'),
                'source_R8_nonzero':c.get('R8',{}).get('EXPLICIT_NONZERO_CONSTANT',0),
                'source_R9_nonzero':c.get('R9',{}).get('EXPLICIT_NONZERO_CONSTANT',0),
                'source_R8_sinks':';'.join(s.get('sinks',{}).get('R8',[])),
                'source_R9_sinks':';'.join(s.get('sinks',{}).get('R9',[])),
                'candidate_excluded':False,'rva_auto_approved':False})
    with (folder/'argument_flow_callsites.csv').open('w',encoding='utf-8-sig',newline='') as f:
        cols2=['role','function_rva','site_rva','caller_rva','r8_setup','r9_setup']
        w=csv.DictWriter(f,fieldnames=cols2);w.writeheader()
        for role in ('known','target'):
            for record in review['records'][role]:
                for site in record['callers']['sites']:
                    w.writerow({'role':role,'function_rva':record['rva'],**site})
    with (folder/'argument_flow_sinks.csv').open('w',encoding='utf-8-sig',newline='') as f:
        cols3=['role','rva','register','sink','prefix_stop','scanned_instructions']
        w=csv.DictWriter(f,fieldnames=cols3);w.writeheader()
        for role in ('known','target'):
            for record in review['records'][role]:
                for reg,sinks in record['entry_flow']['sinks'].items():
                    for sink in sinks:
                        w.writerow({'role':role,'rva':record['rva'],'register':reg,
                            'sink':sink,'prefix_stop':record['entry_flow']['stop_reason'],
                            'scanned_instructions':record['entry_flow']['scanned_instructions']})
    return ['argument_flow_review.json','argument_flow_comparisons.csv',
            'argument_flow_callsites.csv','argument_flow_sinks.csv']
