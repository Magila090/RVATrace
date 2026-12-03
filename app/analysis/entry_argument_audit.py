"""v0.12.4: conservative, SHA-verified entry-register audit for short tail transfers.

A straight-line prefix can *observe* a read of the incoming R8/R9 register.
It cannot establish that the read influences externally observable behavior, nor
that the absence of a read proves an argument unused. No RVA is approved or
rejected by this diagnostic. All export requests are function-entry RVAs only.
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

SCHEMA='dll_analyzer_entry_args_v124_v1'
AUDIT_SCHEMA='dll_analyzer_argument_audit_v124_v1'
PREFIX_MAX=96
MAX_REQUESTS=64
REGS=('R8','R9')
STOPS={'FIRST_CONTROL_TRANSFER','END_OF_FUNCTION_BODY','PREFIX_LIMIT_REACHED'}


def _canonical(r):
    s=str(r or '').strip().upper()
    if s in ('R8','R8D','R8W','R8B'):return 'R8'
    if s in ('R9','R9D','R9W','R9B'):return 'R9'
    return None


def _zeroed_by_wrapper(transfer_row):
    """Recognize only explicit zero-idioms before a sole direct tail transfer."""
    if not isinstance(transfer_row,dict) or transfer_row.get('classification')!='DIRECT_JUMP_WITH_SETUP':
        return []
    ins=transfer_row.get('instructions') or []
    if len(ins)<2 or ins[-1].get('flow_class')!='DIRECT_JUMP':return []
    possible=set()
    for inst in ins[:-1]:
        mn=str(inst.get('mnemonic') or '').upper()
        ops=inst.get('operands') or []
        if mn in ('XOR','SUB') and len(ops)==2 and isinstance(ops[0],dict) and isinstance(ops[1],dict):
            left=_canonical(ops[0].get('text'))
            right=_canonical(ops[1].get('text'))
            if left and left==right and str(ops[0].get('text')).upper()==str(ops[1].get('text')).upper():
                possible.add(left)
                continue
        # Later writes to an argument may invalidate an earlier zero value.
        for reg in inst.get('written_registers') or []:
            canonical=_canonical(reg)
            if canonical:possible.discard(canonical)
    return sorted(possible)


def select_argument_requests(transfer_audit):
    """Source functions, leader functions and tail destinations of audited rivals."""
    known=set();target=set();involved=[]
    records={ri(x.get('rva')):x for x in transfer_audit.get('records',[])}
    for item in transfer_audit.get('competing_function_audit',[]):
        rival=ri(item.get('rival_rva'))
        record=records.get(rival)
        zeroed=_zeroed_by_wrapper(record)
        if not zeroed:continue
        src=ri(item.get('source_rva'))
        endpoint=ri(item.get('endpoint_rva'))
        leader=ri(item.get('leader_rva'))
        if None in (src,endpoint,leader):continue
        known.add(src);target.update((endpoint,leader))
        involved.append((src,rival,endpoint,leader,zeroed))
    if len(known)>MAX_REQUESTS or len(target)>MAX_REQUESTS:
        raise ValueError('Too many entry-argument requests: refuse silent truncation')
    return {'known':sorted(known),'target':sorted(target),'involved':involved}


def validate_snapshot(rows, requested, inventory):
    wanted={ri(x) for x in requested}
    inv={ri(x.get('rva')):x for x in inventory or []}
    if None in wanted or len(rows)!=len(wanted):
        raise ValueError('Entry argument export count does not match the request')
    out={}
    for doc in rows:
        r=ri(doc.get('rva'))
        if r not in wanted or r in out or r not in inv:
            raise ValueError('Unexpected, duplicate or absent function-entry RVA')
        if doc.get('schema')!=SCHEMA or doc.get('complete') is not True:
            raise ValueError('Invalid entry-argument schema/completeness')
        if (type(doc.get('full_instruction_count')) is not int or
            doc['full_instruction_count']!=inv[r].get('instruction_count')):
            raise ValueError('Entry argument function-count mismatch with full inventory')
        n=doc.get('scanned_instructions');instructions=doc.get('instructions')
        if (type(n) is not int or not 1<=n<=PREFIX_MAX or
            not isinstance(instructions,list) or len(instructions)!=n or
            n>doc['full_instruction_count']):
            raise ValueError('Invalid entry-prefix instruction count')
        stop=doc.get('stop_reason')
        if stop not in STOPS or (stop=='PREFIX_LIMIT_REACHED' and n!=PREFIX_MAX):
            raise ValueError('Unrecognized entry-prefix termination')
        if stop=='END_OF_FUNCTION_BODY' and n!=doc['full_instruction_count']:
            raise ValueError('Partial entry prefix falsely claims complete body')
        if not isinstance(doc.get('arguments'),dict) or set(doc['arguments'])!=set(REGS):
            raise ValueError('Missing R8/R9 status')
        sites=set()
        for inst in instructions:
            if (not isinstance(inst,dict) or ri(inst.get('site_rva')) is None or
                not isinstance(inst.get('mnemonic'),str) or
                not isinstance(inst.get('read_registers'),list) or
                not isinstance(inst.get('written_registers'),list) or
                type(inst.get('recognized_zero_idiom')) is not bool):
                raise ValueError('Incomplete instruction in entry-prefix audit')
            site=ri(inst['site_rva'])
            if site in sites:raise ValueError('Duplicate entry-prefix instruction')
            sites.add(site)
            if any(x not in REGS for x in inst['read_registers']+inst['written_registers']):
                raise ValueError('Entry-prefix output includes unexpected register')
        if ri(instructions[0]['site_rva'])!=r:
            raise ValueError('Entry-prefix trace does not start at function entry')
        for reg in REGS:
            arg=doc['arguments'][reg]
            if (not isinstance(arg,dict) or
                type(arg.get('read_before_first_write')) is not bool or
                type(arg.get('any_write')) is not bool):
                raise ValueError('Incomplete argument usage fields')
            for name in ('first_read_rva','first_write_rva'):
                val=arg.get(name)
                if val is not None and ri(val) not in sites:
                    raise ValueError('Argument read/write site outside observed prefix')
            if arg['read_before_first_write'] and arg.get('first_read_rva') is None:
                raise ValueError('Claimed entry-register read without site')
            if arg['any_write']!=(arg.get('first_write_rva') is not None):
                raise ValueError('Contradictory register write observation')
            if arg['any_write'] and not any(reg in ins['written_registers'] for ins in instructions):
                raise ValueError('Register write site has no matching P-code output')
            if arg['read_before_first_write'] and not any(
                    reg in ins['read_registers'] for ins in instructions):
                raise ValueError('Register read site has no matching P-code input')
        out[r]=doc
    if set(out)!=wanted:raise ValueError('Incomplete entry-argument snapshot')
    return out


def _read(path):
    return [json.loads(line) for line in Path(path).read_text(encoding='utf-8').splitlines() if line.strip()]


def export_or_load(ghidra_home,cache_root,binary_sha,addresses,inventory,out,role,progress=print):
    wanted=sorted({ri(x) for x in addresses})
    if not wanted:return {},{'mode':'NO_ENTRY_REQUESTS','count':0,'role':role}
    if None in wanted or len(wanted)>MAX_REQUESTS or role not in ('known','target'):
        raise ValueError('Invalid entry argument request role or addresses')
    try:
        project,metadata,build=_projects(cache_root,binary_sha,ghidra_home)
    except RuntimeError as exc:
        if ghidra_home is None and 'found 0 in ' in str(exc):
            return {},{'mode':'CACHE_NOT_AVAILABLE','count':0,'role':role}
        raise
    script=resource_dir()/'ExportEntryArgumentUse.java'
    script_hash=sha256(script)
    names=[hx(x) for x in wanted]
    payload={'schema':SCHEMA,'binary_sha256':binary_sha,'ghidra_build':build,
             'script_sha256':script_hash,'addresses':names}
    key=hashlib.sha256(json.dumps(payload,sort_keys=True).encode('utf-8')).hexdigest()[:24]
    folder=project/'entry_argument_exports'
    path=folder/('entry_'+key+'.jsonl')
    meta=folder/('entry_'+key+'.meta.json')
    req=folder/('entry_'+key+'.requests.txt')
    if path.exists() or meta.exists():
        if not path.is_file() or not meta.is_file():
            raise RuntimeError('Partial entry argument cache')
        doc=json.loads(meta.read_text(encoding='utf-8'))
        if (doc.get('complete') is not True or
            any(doc.get(k)!=v for k,v in payload.items()) or
            doc.get('content_sha256')!=sha256(path) or doc.get('count')!=len(wanted)):
            raise RuntimeError('Stale or corrupt entry-argument cache')
        return validate_snapshot(_read(path),wanted,inventory),{'mode':'SHA_VERIFIED_CACHE','count':len(wanted),'role':role,'cache_path':str(path)}
    if not ghidra_home:
        return {},{'mode':'CACHE_NOT_AVAILABLE','count':0,'role':role,'requested':len(wanted)}
    folder.mkdir(parents=True,exist_ok=True)
    with ExclusiveLock(project/'entry_argument_exports.lock'):
        if path.exists() or meta.exists():
            raise RuntimeError('Entry argument cache appeared during export; retry')
        req.write_text('\n'.join(names)+'\n',encoding='utf-8')
        tmp=folder/('entry_'+key+'.partial.jsonl')
        if tmp.exists():raise RuntimeError('Stale partial entry argument export')
        cmd=[str(find_headless(ghidra_home)),str(project),PROJECT_NAME,
             '-process',metadata.get('dll_name') or '',
             '-scriptPath',str(resource_dir()),'-postScript',script.name,
             str(tmp),str(req),'-noanalysis','-readOnly','-max-cpu','4']
        execute(cmd,report_root(out)/('ghidra_entry_argument_'+role+'.log'),progress,
                required_marker='ENTRY_ARGUMENT_OK:')
        records=validate_snapshot(_read(tmp),wanted,inventory)
        os.replace(tmp,path)
        atomic_json(meta,{**payload,'complete':True,'content_sha256':sha256(path),'count':len(wanted)})
        return records,{'mode':'GHIDRA_READONLY_EXPORTED','count':len(wanted),'role':role,'cache_path':str(path)}


def build_argument_audit(pair, requests,known_records,target_records,known_info,target_info):
    items=[]
    for src,rival,endpoint,leader,zeroed in requests['involved']:
        source_doc=known_records.get(src)
        endpoint_doc=target_records.get(endpoint)
        leader_doc=target_records.get(leader)
        ready=all((source_doc,endpoint_doc,leader_doc))
        src_reads=([r for r in zeroed if source_doc['arguments'][r]['read_before_first_write']]
                   if source_doc else [])
        endpoint_reads=([r for r in zeroed if endpoint_doc['arguments'][r]['read_before_first_write']]
                        if endpoint_doc else [])
        leader_reads=([r for r in zeroed if leader_doc['arguments'][r]['read_before_first_write']]
                      if leader_doc else [])
        status=('INSUFFICIENT_VERIFIED_RECORDS' if not ready else
                'OBSERVED_ENTRY_REGISTER_COLLAPSE_RISK' if src_reads else
                'NO_DISCRIMINATING_SOURCE_PREFIX_READ')
        items.append({'source_rva':hx(src),'rival_rva':hx(rival),
            'leader_rva':hx(leader),'endpoint_rva':hx(endpoint),
            'forced_zero_registers':zeroed,'source_entry_reads':src_reads,
            'endpoint_entry_reads':endpoint_reads,'leader_entry_reads':leader_reads,
            'source_stop_reason':(source_doc or {}).get('stop_reason'),
            'endpoint_stop_reason':(endpoint_doc or {}).get('stop_reason'),
            'leader_stop_reason':(leader_doc or {}).get('stop_reason'),
            'status':status,'candidate_excluded':False,'rva_auto_approved':False,
            'caveat':'Entry-block read is not necessarily observable dependence; zeroed tail-call arguments do not prove different behavior. Do not exclude or approve RVAs.'})
    stats={'audited_comparisons':len(items),
           'complete_comparisons':sum(x['status']!='INSUFFICIENT_VERIFIED_RECORDS' for x in items),
           'observed_collapse_risks':sum(x['status']=='OBSERVED_ENTRY_REGISTER_COLLAPSE_RISK' for x in items),
           'new_approved_rvas':0,'new_excluded_rivals':0}
    return {'schema':AUDIT_SCHEMA,'pair_identity':pair,
        'known_export':known_info,'target_export':target_info,
        'requests':{'known':[hx(x) for x in requests['known']],
                    'target':[hx(x) for x in requests['target']]},
        'records':{'known':[known_records[k] for k in sorted(known_records)],
                   'target':[target_records[k] for k in sorted(target_records)]},
        'comparisons':items,'summary':stats,
        'warning':'Straight-line entry prefix only: absence of observed R8/R9 reads does NOT mean arguments are unused. Windows x64 register assignment is a hypothesis without signature proof. No TOML writes or automatic competitor exclusion.'}


def write_argument_reports(folder,review):
    folder=report_root(folder);folder.mkdir(parents=True,exist_ok=True)
    atomic_json(folder/'entry_argument_review.json',review)
    fields=['source_rva','rival_rva','leader_rva','endpoint_rva','forced_zero_registers',
            'source_entry_reads','endpoint_entry_reads','leader_entry_reads',
            'source_stop_reason','endpoint_stop_reason','leader_stop_reason','status',
            'candidate_excluded','rva_auto_approved']
    with (folder/'entry_argument_comparisons.csv').open('w',encoding='utf-8-sig',newline='') as f:
        w=csv.DictWriter(f,fieldnames=fields);w.writeheader()
        for row in review['comparisons']:
            w.writerow({k:';'.join(row[k]) if k in ('forced_zero_registers','source_entry_reads',
                'endpoint_entry_reads','leader_entry_reads') else row.get(k) for k in fields})
    with (folder/'entry_argument_sites.csv').open('w',encoding='utf-8-sig',newline='') as f:
        fields2=['role','rva','site_rva','mnemonic','read_registers','written_registers','recognized_zero_idiom']
        w=csv.DictWriter(f,fieldnames=fields2);w.writeheader()
        for role in ('known','target'):
            for record in review['records'][role]:
                for inst in record['instructions']:
                    w.writerow({'role':role,'rva':record['rva'],'site_rva':inst['site_rva'],
                        'mnemonic':inst['mnemonic'],
                        'read_registers':';'.join(inst['read_registers']),
                        'written_registers':';'.join(inst['written_registers']),
                        'recognized_zero_idiom':inst['recognized_zero_idiom']})
    return ['entry_argument_review.json','entry_argument_comparisons.csv','entry_argument_sites.csv']
