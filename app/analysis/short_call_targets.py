"""v0.12.2 — SHA-validated, read-only Ghidra CALL target description.

The fields do not establish function equivalence or rule out short rivals.
In particular a Ghidra no-return attribute is only a fallible hint.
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
from app.analysis.structural_recovery import hx,ri

SCHEMA='dll_analyzer_short_call_target_v122_v1'
MAX_REQUEST=128


def select_call_requests(wrappers):
    return sorted(r for r,row in wrappers.items() if row.get('has_call') is True
        and row.get('complete') is True and row.get('instruction_count',99)<8)


def validate_snapshot(rows,requested,full_inventory,wrappers):
    requested={ri(x) for x in requested}
    originals={ri(x.get('rva')):x for x in full_inventory}
    if None in requested or len(rows)!=len(requested):
        raise ValueError('Incomplete short-CALL target export')
    results={}
    for row in rows:
        r=ri(row.get('rva'))
        if r not in requested or r in results or r not in originals or r not in wrappers or wrappers[r].get('has_call') is not True:
            raise ValueError('Unexpected/duplicate short-CALL function')
        if (row.get('schema')!=SCHEMA or row.get('complete') is not True or
            row.get('instruction_count')!=originals[r].get('instruction_count') or
            row.get('instruction_count')!=wrappers[r].get('instruction_count') or
            type(row.get('has_return_instruction')) is not bool or
            type(row.get('has_jump_instruction')) is not bool):
            raise ValueError('Short-CALL function metadata disagrees with inventory')
        instructions=row.get('instructions'); calls=row.get('calls')
        if not isinstance(instructions,list) or len(instructions)!=row['instruction_count']:
            raise ValueError('Missing instruction trace')
        if not isinstance(calls,list) or not calls:
            raise ValueError('Expected at least one CALL for short wrapper')
        ins_sites={ri(x.get('rva')) for x in instructions if isinstance(x,dict)}
        if None in ins_sites or len(ins_sites)!=len(instructions):
            raise ValueError('Invalid/duplicate instruction RVAs')
        for call in calls:
            if not isinstance(call,dict) or ri(call.get('site_rva')) not in ins_sites:
                raise ValueError('CALL site absent from instruction listing')
            if (type(call.get('flow_is_computed')) is not bool or
                call.get('target_resolution') not in ('INDIRECT_OR_UNKNOWN',
                  'DIRECT_FUNCTION_ENTRY','INSIDE_FUNCTION','NO_FUNCTION_AT_TARGET')):
                raise ValueError('Invalid CALL flow type')
            if call.get('target_resolution')=='INDIRECT_OR_UNKNOWN' and call.get('direct_target_rva') is not None:
                raise ValueError('Unknown CALL must not claim direct target')
            if call.get('target_resolution')=='DIRECT_FUNCTION_ENTRY' and (
                call.get('target_is_function_entry') is not True or
                ri(call.get('direct_target_rva')) is None):
                raise ValueError('Direct call entrypoint is inconsistent')
            for name in ('target_is_thunk','target_has_no_return'):
                if call.get(name) is not None and type(call[name]) is not bool:
                    raise ValueError('Invalid '+name)
        results[r]=row
    return results


def _key(binary_sha,build,script_sha,addresses):
    payload=json.dumps({'schema':SCHEMA,'sha':binary_sha,'build':build,
        'script':script_sha,'addresses':addresses},sort_keys=True)
    return hashlib.sha256(payload.encode()).hexdigest()[:24]


def _load(path):
    with path.open(encoding='utf-8') as f:
        return [json.loads(line) for line in f if line.strip()]


def export_or_load(ghidra_home,cache_root,target_sha,requested,target_rows,wrappers,out,progress=print):
    requested=sorted({ri(x) for x in requested})
    if not requested:return {},{'mode':'NO_CALL_WRAPPERS','count':0}
    if None in requested or len(requested)>MAX_REQUEST:raise ValueError('Invalid CALL requests')
    try:project,meta,build=_projects(cache_root,target_sha,ghidra_home)
    except RuntimeError as exc:
        if ghidra_home is None and 'found 0 in ' in str(exc):
            return {},{'mode':'CACHE_NOT_AVAILABLE','requested':len(requested),'count':0}
        raise
    script=resource_dir()/'ExportShortCallTargets.java'
    script_sha=sha256(script);names=[hx(x) for x in requested]
    base=project/'short_call_exports'
    key=_key(target_sha,build,script_sha,names)
    path=base/('call_'+key+'.jsonl'); manifest=base/('call_'+key+'.meta.json')
    req=base/('call_'+key+'.requests.txt')
    if path.exists() or manifest.exists():
        if not path.is_file() or not manifest.is_file():
            raise RuntimeError('Partial short-CALL cache: '+str(path))
        doc=json.loads(manifest.read_text(encoding='utf-8'))
        if (doc.get('complete') is not True or doc.get('binary_sha256')!=target_sha
            or doc.get('build')!=build or doc.get('script_sha256')!=script_sha
            or doc.get('addresses')!=names or doc.get('count')!=len(names)
            or doc.get('content_sha256')!=sha256(path)):
            raise RuntimeError('Stale/corrupt short-CALL cache: '+str(path))
        records=validate_snapshot(_load(path),requested,target_rows,wrappers)
        return records,{'mode':'SHA_VERIFIED_CACHE','count':len(records),'cache_path':str(path)}
    if ghidra_home is None:
        return {},{'mode':'CACHE_NOT_AVAILABLE','count':0,'requested':len(requested)}
    base.mkdir(exist_ok=True)
    with ExclusiveLock(project/'short_call_exports.lock'):
        if path.exists() or manifest.exists():raise RuntimeError('CALL snapshot appeared during locked export')
        req.write_text('\n'.join(names)+'\n',encoding='utf-8')
        temp=base/('call_'+key+'.partial.jsonl')
        if temp.exists():raise RuntimeError('Unfinished CALL export: '+str(temp))
        cmd=[str(find_headless(ghidra_home)),str(project),PROJECT_NAME,
             '-process',meta.get('dll_name') or '',
             '-scriptPath',str(resource_dir()),'-postScript',script.name,
             str(temp),str(req),'-noanalysis','-readOnly','-max-cpu','4']
        execute(cmd,report_root(out)/'ghidra_short_call_target.log',progress,
                required_marker='SHORT_CALL_TARGET_OK:')
        records=validate_snapshot(_load(temp),requested,target_rows,wrappers)
        os.replace(temp,path)
        atomic_json(manifest,{'complete':True,'binary_sha256':target_sha,
            'build':build,'script_sha256':script_sha,'addresses':names,
            'content_sha256':sha256(path),'count':len(records)})
        return records,{'mode':'GHIDRA_READONLY_EXPORTED','count':len(records),'cache_path':str(path)}


def write_call_reports(folder,pair,requested,records,info):
    folder=report_root(folder);folder.mkdir(parents=True,exist_ok=True)
    audit=[]
    for r in requested:
        doc=records.get(r,{})
        for c in doc.get('calls',[]):
            audit.append({'rva':hx(r),'site_rva':c.get('site_rva'),
                 'direct_target_rva':c.get('direct_target_rva'),
                 'target_function_entry_rva':c.get('target_function_entry_rva'),
                 'target_name_hint':c.get('target_name_hint'),
                 'target_has_no_return':c.get('target_has_no_return'),
                 'instruction_fallthrough_rva':c.get('instruction_fallthrough_rva'),
                 'target_resolution':c.get('target_resolution')})
    report={'schema':SCHEMA,'pair_identity':pair,'export':info,
        'requested_rvas':[hx(r) for r in requested],
        'records':[records[r] for r in sorted(records)],
        'summary':{'requested':len(requested),'exported':len(records),
            'call_sites':len(audit),'unresolved_call_sites':sum(
              x['target_resolution']!='DIRECT_FUNCTION_ENTRY' for x in audit)},
        'warning':'CALL target and no-return data are descriptive Ghidra hints, not RVA identity proof.'}
    atomic_json(folder/'short_call_review.json',report)
    with (folder/'short_call_sites.csv').open('w',encoding='utf-8-sig',newline='') as f:
        fields=['rva','site_rva','direct_target_rva','target_function_entry_rva',
                'target_name_hint','target_has_no_return','instruction_fallthrough_rva','target_resolution']
        w=csv.DictWriter(f,fieldnames=fields);w.writeheader();w.writerows(audit)
    return ['short_call_review.json','short_call_sites.csv']
