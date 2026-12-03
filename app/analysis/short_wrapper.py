"""v0.12.1 — SHA-bound short-function and tail-call investigation.

A short function is NOT inherently a false RVA.  The cached, read-only Ghidra
snapshot describes how (or whether) control can leave its body.  Direct-jump
wrappers are never silently discarded; the correct entry RVA may itself be a
wrapper.  Only positively identified terminal stubs can have their *rival
comparability* downgraded, and only in the presence of strong, distinct
leader evidence.  This is not proof of cross-binary functional equivalence.
"""
import csv
import hashlib
import json
import os
from pathlib import Path
from app.reports.report_layout import report_root

from app.core.cache_engine import (PROJECT_NAME, ExclusiveLock, atomic_json, execute,
                          find_headless, ghidra_build_fingerprint, resource_dir,
                          sha256)
from app.analysis.structural_recovery import ri, hx

SCHEMA='dll_analyzer_short_wrapper_v121_v1'
MAX_REQUEST=256
MAX_CHAIN=4
_ALLOWED={'TERMINAL_NO_TRANSFER','PURE_DIRECT_JUMP','DIRECT_JUMP_WITH_SETUP',
          'INDIRECT_TRANSFER','CALL_RETURN','COMPLEX_SHORT','LONG_FUNCTION',
          'UNRESOLVED'}


def short_requests(resolution):
    """Select actual short blockers, not every low-ranked candidate in the DLL."""
    return sorted({ri(c['rva']) for c in resolution.get('competitors', [])
        if c.get('comparison')=='UNKNOWN_SHORT_FUNCTION_OR_WRAPPER'
        and ri(c.get('rva')) is not None})


def _request_id(sha, build, script_sha, addresses):
    encoded=json.dumps({'schema':SCHEMA,'sha':sha,'build':build,
        'script':script_sha,'addresses':list(addresses)},sort_keys=True)
    return hashlib.sha256(encoded.encode('utf-8')).hexdigest()[:24]


def _projects(cache_root,binary_sha,ghidra_home=None):
    """Identify validated old projects without changing their contents."""
    if not cache_root or not isinstance(binary_sha,str) or len(binary_sha)!=64:
        raise ValueError('A SHA-256 analysis_cache root and target binary hash are required')
    if ghidra_home is not None:
        from app.core.cache_engine import selected_project
        return selected_project(ghidra_home,binary_sha,cache_root)
    base=Path(cache_root).expanduser().resolve()/binary_sha
    matched=[]
    for p in sorted(base.glob('ghidra_*')):
        mark=p/'analysis_ok.json'
        if not ((p/(PROJECT_NAME+'.gpr')).is_file()
                and (p/(PROJECT_NAME+'.rep')).is_dir() and mark.is_file()):
            continue
        data=json.loads(mark.read_text(encoding='utf-8'))
        if data.get('dll_sha256') != binary_sha:continue
        build=data.get('ghidra_build_fingerprint')
        matched.append((p,data,build))
    if len(matched)!=1:
        raise RuntimeError('Expected one matching SHA-verified Ghidra project; found {} in {}'.format(len(matched),base))
    return matched[0]


def validate_snapshot(rows, addresses, target_rows):
    """Validate a direct-from-Ghidra record against the immutable full inventory."""
    wanted={ri(a) for a in addresses}
    inventory={ri(x.get('rva')):x for x in target_rows}
    if None in wanted or len(rows)!=len(wanted):
        raise ValueError('Short-wrapper export count does not match request')
    seen=set();result={}
    for row in rows:
        r=ri(row.get('rva'))
        if r not in wanted or r in seen or r not in inventory:
            raise ValueError('Unexpected, duplicate or absent wrapper RVA')
        seen.add(r)
        if row.get('schema')!=SCHEMA or row.get('kind') not in _ALLOWED:
            raise ValueError('Unexpected wrapper export schema/kind for '+hx(r))
        if row.get('instruction_count')!=inventory[r].get('instruction_count'):
            raise ValueError('Short-wrapper instruction count differs from full inventory at '+hx(r))
        if type(row.get('complete')) is not bool:
            raise ValueError('Missing wrapper completeness flag')
        if row.get('kind')=='TERMINAL_NO_TRANSFER':
            if (row.get('complete') is not True or row.get('instruction_count',99)>=8
                 or row.get('has_return') is not True
                 or any(row.get(key) is not False for key in ('has_call','has_jump',
                     'has_memory_store','has_indirect_transfer','has_unknown_op'))
                 or ri(row.get('endpoint_rva'))!=r
                 or row.get('chain_complete') is not True
                 or row.get('transfer_target_rva') is not None
                 or row.get('path_status')!='DIRECT_RETURN_NO_CALL_OR_STORE'
                 or len(row.get('chain_rvas',[]))!=1):
                raise ValueError('Contradictory terminal stub export at '+hx(r))
        if row.get('kind')=='DIRECT_JUMP_WITH_SETUP':
            if (row.get('complete') is not True or row.get('has_jump') is not True
                or row.get('has_call') is not False or row.get('has_indirect_transfer') is not False
                or ri(row.get('transfer_target_rva')) is None or row.get('has_return') is not False):
                raise ValueError('Contradictory direct jump-with-setup description')
        if row.get('kind')=='PURE_DIRECT_JUMP':
            if (row.get('complete') is not True or row.get('has_jump') is not True
                or row.get('has_call') is not False or row.get('has_memory_store') is not False or row.get('has_unknown_op') is not False
                or ri(row.get('transfer_target_rva')) is None
                or row.get('has_indirect_transfer') is not False
                or row.get('has_return') is not False):
                raise ValueError('Invalid pure-jump description at '+hx(r))
        chain=row.get('chain_rvas')
        if not isinstance(chain,list) or not chain or ri(chain[0])!=r or len(chain)>MAX_CHAIN+1:
            raise ValueError('Missing/invalid transfer chain for '+hx(r))
        if any(ri(x) is None for x in chain):
            raise ValueError('Non-RVA in wrapper transfer chain')
        if row.get('kind')=='PURE_DIRECT_JUMP' and (len(chain)<2 or
            ri(chain[1])!=ri(row.get('transfer_target_rva'))):
            raise ValueError('Invalid jump chain initial target')
        if row.get('endpoint_rva') is not None and ri(row['endpoint_rva']) not in [ri(x) for x in chain]:
            raise ValueError('End of wrapper chain absent from traversal')
        result[r]=row
    if seen!=wanted:raise ValueError('Incomplete short-wrapper snapshot')
    return result


def _read_jsonl(path):
    rows=[]
    with Path(path).open(encoding='utf-8') as inp:
        for line in inp:
            if line.strip(): rows.append(json.loads(line))
    return rows


def _snapshot_paths(project,sha,build,addresses):
    script=resource_dir()/'ExportShortWrapperSemantics.java'
    if not script.is_file():raise FileNotFoundError(str(script))
    script_sha=sha256(script)
    names=[hx(x) for x in addresses]
    key=_request_id(sha,build,script_sha,names)
    root=project/'short_wrapper_exports'
    return root,root/('short_'+key+'.jsonl'),root/('short_'+key+'.meta.json'),\
           root/('short_'+key+'.requests.txt'),script,script_sha,names


def export_or_load(ghidra_home,cache_root,target_sha,addresses,target_rows,out,
                   progress=print):
    """Load SHA-bound cache; optionally invoke Ghidra *only* for uncached RVAs.

    ghidra_home=None means cache-only and makes no changes to projects, but a
    missing snapshot is reported as unresolved, never fabricated.
    """
    addresses=sorted({ri(x) for x in addresses})
    if not addresses:return {},{'mode':'NO_SHORT_RIVALS','count':0}
    if None in addresses or len(addresses)>MAX_REQUEST:
        raise ValueError('Invalid/excessive selected short-wrapper RVAs')
    try:
        project,project_meta,build=_projects(cache_root,target_sha,ghidra_home)
    except RuntimeError as exc:
        # Users may provide inventory JSONLs without the old Ghidra project.
        # Offline mode must remain useful and conservative in that case.
        if ghidra_home is None and 'found 0 in ' in str(exc):
            return {},{'mode':'CACHE_NOT_AVAILABLE','count':0,'requested':len(addresses),
                'note':'No saved SHA-verified Ghidra project for target binary'}
        raise
    folder,path,manifest,req,script,script_sha,names=_snapshot_paths(project,target_sha,build,addresses)
    if path.exists() or manifest.exists():
        if not path.is_file() or not manifest.is_file():
            raise RuntimeError('Partial short-wrapper cache: '+str(path))
        doc=json.loads(manifest.read_text(encoding='utf-8'))
        if (doc.get('complete') is not True or doc.get('binary_sha256')!=target_sha
            or doc.get('ghidra_build')!=build or doc.get('script_sha256')!=script_sha
            or doc.get('addresses')!=names or doc.get('content_sha256')!=sha256(path)
            or doc.get('count')!=len(addresses)):
            raise RuntimeError('Corrupt/stale short-wrapper cache: '+str(path))
        result=validate_snapshot(_read_jsonl(path),addresses,target_rows)
        return result,{'mode':'SHA_VERIFIED_CACHE','count':len(result),'cache_path':str(path)}
    if ghidra_home is None:
        return {},{'mode':'CACHE_NOT_AVAILABLE','count':0,
            'requested':len(addresses),'note':'Run focused short-wrapper export once with Ghidra'}
    folder.mkdir(exist_ok=True)
    with ExclusiveLock(project/'short_wrapper_exports.lock'):
        if path.exists() or manifest.exists():
            raise RuntimeError('Short-wrapper cache appeared during locked export; retry')
        req.write_text('\n'.join(names)+'\n',encoding='utf-8')
        temp=folder/(path.stem+'.partial.jsonl')
        if temp.exists():raise RuntimeError('Unfinished wrapper export: '+str(temp))
        cmd=[str(find_headless(ghidra_home)),str(project),PROJECT_NAME,
             '-process',project_meta.get('dll_name') or '',
             '-scriptPath',str(resource_dir()),'-postScript',script.name,
             str(temp),str(req),'-noanalysis','-readOnly','-max-cpu','4']
        execute(cmd,report_root(out)/'ghidra_short_wrapper_target.log',progress,
                required_marker='SHORT_WRAPPER_OK:')
        rows=_read_jsonl(temp)
        results=validate_snapshot(rows,addresses,target_rows)
        os.replace(temp,path)
        atomic_json(manifest,{'complete':True,'binary_sha256':target_sha,
            'ghidra_build':build,'script_sha256':script_sha,'addresses':names,
            'content_sha256':sha256(path),'count':len(rows)})
    return results,{'mode':'GHIDRA_READONLY_EXPORTED','count':len(results),'cache_path':str(path)}


def write_wrapper_reports(out, pair_identity, records, requested, info, resolution):
    """A standalone audit separate from the original inventory and TOML."""
    out=report_root(out);out.mkdir(parents=True,exist_ok=True)
    rows=[]
    for r in sorted(requested):
        doc=records.get(r,{})
        rows.append({'target_rva':hx(r),'status':doc.get('kind','NOT_ANALYZED'),
             'function_instructions':doc.get('instruction_count'),
             'direct_target_rva':doc.get('transfer_target_rva'),
             'endpoint_rva':doc.get('endpoint_rva'),
             'path_status':doc.get('path_status'),
             'chain_rvas':'; '.join(doc.get('chain_rvas',[])),
             'has_call':doc.get('has_call'),'has_memory_store':doc.get('has_memory_store'),
             'complete':doc.get('complete',False)})
    report={'schema':SCHEMA,'pair_identity':pair_identity,'export':info,
       'requested_rvas':[hx(x) for x in sorted(requested)],
       'record_count':len(records), 'records':[records[k] for k in sorted(records)],
       'summary':{'requests':len(requested),'verified_rows':len(records),
          'terminal_nonforwarders':sum(x['status']=='TERMINAL_NO_TRANSFER' for x in rows),
          'pure_direct_jumps':sum(x['status']=='PURE_DIRECT_JUMP' for x in rows),
          'unresolved':sum(x['status'] in ('NOT_ANALYZED','UNRESOLVED') for x in rows),
          'behavior_undetermined':sum(x['status'] in ('COMPLEX_SHORT',
              'CALL_RETURN','INDIRECT_TRANSFER','DIRECT_JUMP_WITH_SETUP') for x in rows),
          'review_guarded_hypotheses':resolution.get('summary',{}).get('guarded_proposals',0)},
       'warning':('Short terminal stubs can be de-prioritized as context rivals, '
           'not proved semantically inequivalent. Direct/indirect wrappers remain '
           'potentially valid entrypoints; TOML is never modified.')}
    atomic_json(out/'short_wrapper_review.json',report)
    with (out/'short_wrapper_summary.csv').open('w',encoding='utf-8-sig',newline='') as f:
        keys=['target_rva','status','function_instructions','direct_target_rva',
            'endpoint_rva','path_status','chain_rvas','has_call','has_memory_store','complete']
        w=csv.DictWriter(f,fieldnames=keys);w.writeheader();w.writerows(rows)
    return ['short_wrapper_review.json','short_wrapper_summary.csv']
