"""v0.12.3: auditable short-tail-transfer investigation, never RVA approval.

The machine mnemonic, Ghidra's flow label, and actual redirection are separate
observations.  An x86 JMP that Ghidra labels CALL_TERMINATOR is still a JMP.
The destination of a tail call is not automatically a substitute for the
original entry RVA: preparation, ABI, aliases, and call-site expectations matter.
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
from app.analysis.structural_recovery import hx, ri, _shape, _strings

SCHEMA='dll_analyzer_short_transfer_v123_v1'
MAX_REQUEST=128
_ALLOWED={'DIRECT_JUMP_WITH_SETUP','PURE_DIRECT_JUMP','INDIRECT_TRANSFER',
          'CALL_RETURN','COMPLEX_SHORT','UNRESOLVED'}


def select_transfer_requests(wrappers):
    """Only already observed short, genuinely ambiguous control-flow rivals."""
    return sorted({r for r,v in wrappers.items()
        if v.get('complete') is True and v.get('instruction_count',100)<8
        and v.get('kind') in _ALLOWED})


def flow_from_mnemonic(mnemonic, ghidra_flow=None, computed=False):
    """Machine instruction is authoritative for JMP-vs-CALL, not FlowType."""
    m=str(mnemonic or '').upper().strip()
    if m in ('JMP','JMPQ','LJMP'):
        return 'INDIRECT_JUMP' if computed else 'DIRECT_JUMP'
    if m.startswith('CALL') or m in ('LCALL',):
        return 'INDIRECT_CALL' if computed else 'DIRECT_CALL'
    if m.startswith('RET') or m in ('IRET','IRETQ'):
        return 'RETURN'
    if m.startswith('J') and m not in ('JMP','JMPQ','LJMP'):
        return 'CONDITIONAL_BRANCH'
    # We do not infer a CALL solely from a Ghidra CALL_TERMINATOR label.
    if str(ghidra_flow or '').upper()=='CALL_TERMINATOR':
        return 'GHIDRA_CALL_TERMINATOR_UNCLASSIFIED'
    return 'OTHER'


def validate_snapshot(rows,requested,target_rows):
    requested={ri(a) for a in requested}
    inv={ri(x.get('rva')):x for x in target_rows}
    if None in requested or len(requested)!=len(rows):
        raise ValueError('Incomplete transfer export count')
    out={}
    for row in rows:
        r=ri(row.get('rva'))
        if r not in requested or r in out or r not in inv:
            raise ValueError('Unrequested, duplicate or absent transfer function')
        if row.get('schema')!=SCHEMA or row.get('complete') is not True:
            raise ValueError('Unverified transfer record schema/status')
        n=row.get('instruction_count')
        if type(n) is not int or n<1 or n>=8 or n!=inv[r].get('instruction_count'):
            raise ValueError('Transfer function count differs from full inventory')
        ins=row.get('instructions')
        if not isinstance(ins,list) or len(ins)!=n:
            raise ValueError('Incomplete transfer instruction trace')
        seen=set()
        for x in ins:
            if not isinstance(x,dict) or ri(x.get('site_rva')) is None:
                raise ValueError('Invalid instruction entry')
            site=ri(x['site_rva'])
            if site in seen:
                raise ValueError('Duplicate transfer site')
            seen.add(site)
            if (not isinstance(x.get('mnemonic'),str) or
                not isinstance(x.get('ghidra_flow'),str) or
                type(x.get('computed')) is not bool or
                not isinstance(x.get('operands'),list) or
                not isinstance(x.get('written_registers'),list) or
                not isinstance(x.get('pcode_operations'),list)):
                raise ValueError('Incomplete instruction semantics')
            expected=flow_from_mnemonic(x['mnemonic'],x['ghidra_flow'],x['computed'])
            if x.get('flow_class')!=expected and not (expected=='DIRECT_JUMP'
                   and x.get('flow_class')=='UNKNOWN_JUMP' and x.get('target_rva') is None):
                raise ValueError('Flow kind disagrees with actual mnemonic')
            if (x.get('flow_class') in ('DIRECT_JUMP','DIRECT_CALL') and
                ri(x.get('target_rva')) is None):
                raise ValueError('Claimed direct transfer without target')
            if (x.get('flow_class') in ('INDIRECT_JUMP','INDIRECT_CALL') and
                x.get('target_rva') is not None):
                raise ValueError('Computed transfer falsely claims known destination')
            if any(not isinstance(z,str) or not z for z in x['written_registers']):
                raise ValueError('Invalid modified register description')
            for op in x['operands']:
                if (not isinstance(op,dict) or
                    not isinstance(op.get('text'),str) or
                    not isinstance(op.get('registers'),list) or
                    not isinstance(op.get('scalars'),list)):
                    raise ValueError('Invalid operand description')
        trans=row.get('transfers')
        if not isinstance(trans,list):raise ValueError('Missing transfer list')
        actual=[x for x in ins if x['flow_class'] in (
            'DIRECT_JUMP','INDIRECT_JUMP','UNKNOWN_JUMP','DIRECT_CALL','INDIRECT_CALL')]
        if len(actual)!=len(trans):raise ValueError('Transfer list differs from instruction flow')
        by_site={ri(x['site_rva']):x for x in actual}
        used=set()
        for item in trans:
            if not isinstance(item,dict) or ri(item.get('site_rva')) not in by_site:
                raise ValueError('Invalid transfer location')
            site=ri(item['site_rva'])
            if site in used:raise ValueError('Duplicate transfer location')
            used.add(site)
            corresponding=by_site[site]
            if (item.get('flow_class')!=corresponding['flow_class'] or
                item.get('target_rva')!=corresponding.get('target_rva') or
                type(item.get('target_is_function_entry')) is not bool):
                raise ValueError('Contradictory transfer record')
            if item['target_is_function_entry'] and ri(item.get('target_rva'))!=ri(item.get('target_function_rva')):
                raise ValueError('Entry RVA does not match transfer target')
        # Separate classification from Ghidra, never assume one-block ABI equivalence.
        jump=[x for x in ins if x['flow_class']=='DIRECT_JUMP']
        if row.get('classification')=='DIRECT_JUMP_WITH_SETUP':
            if len(jump)!=1 or len(trans)!=1 or jump[-1]!=ins[-1]:
                raise ValueError('Direct tail transfer was not sole final instruction')
            if len(ins)<2:raise ValueError('Setup classification requires prefix')
        if row.get('classification')=='PURE_DIRECT_JUMP' and (
            len(ins)!=1 or len(trans)!=1 or len(jump)!=1):
            raise ValueError('Pure jump classification inconsistent')
        if row.get('classification') not in _ALLOWED:
            raise ValueError('Invalid short transfer classification')
        out[r]=row
    return out


def _key(binary_sha, build, script_sha, names):
    blob=json.dumps({'schema':SCHEMA,'sha':binary_sha,'build':build,
        'script':script_sha,'addresses':names},sort_keys=True)
    return hashlib.sha256(blob.encode()).hexdigest()[:24]


def _read(path):
    return [json.loads(s) for s in path.read_text(encoding='utf-8').splitlines() if s.strip()]


def export_or_load(ghidra_home,cache_root,target_sha,requested,target_rows,out,progress=print):
    wanted=sorted({ri(x) for x in requested})
    if not wanted:return {},{'mode':'NO_TRANSFER_RIVALS','count':0}
    if None in wanted or len(wanted)>MAX_REQUEST:raise ValueError('Too many transfer candidates')
    try: project,meta,build=_projects(cache_root,target_sha,ghidra_home)
    except RuntimeError as exc:
        if ghidra_home is None and 'found 0 in ' in str(exc):
            return {},{'mode':'CACHE_NOT_AVAILABLE','count':0,'requested':len(wanted)}
        raise
    script=resource_dir()/'ExportShortTransferFlow.java'
    script_sha=sha256(script)
    names=[hx(x) for x in wanted]
    folder=project/'short_transfer_exports';key=_key(target_sha,build,script_sha,names)
    path=folder/('transfer_'+key+'.jsonl')
    manifest=folder/('transfer_'+key+'.meta.json')
    req=folder/('transfer_'+key+'.requests.txt')
    if path.exists() or manifest.exists():
        if not path.is_file() or not manifest.is_file():
            raise RuntimeError('Partial short-transfer cache')
        doc=json.loads(manifest.read_text(encoding='utf-8'))
        if (doc.get('complete') is not True or doc.get('sha256')!=target_sha or
            doc.get('build')!=build or doc.get('script_sha256')!=script_sha or
            doc.get('addresses')!=names or doc.get('content_sha256')!=sha256(path)
            or doc.get('count')!=len(wanted)):
            raise RuntimeError('Stale or corrupt short-transfer cache')
        records=validate_snapshot(_read(path),wanted,target_rows)
        return records,{'mode':'SHA_VERIFIED_CACHE','count':len(records),'cache_path':str(path)}
    if ghidra_home is None:
        return {},{'mode':'CACHE_NOT_AVAILABLE','count':0,'requested':len(wanted)}
    folder.mkdir(exist_ok=True)
    with ExclusiveLock(project/'short_transfer_exports.lock'):
        if path.exists() or manifest.exists():
            raise RuntimeError('Cache appeared during locked export; retry')
        req.write_text('\n'.join(names)+'\n',encoding='utf-8')
        temp=folder/('transfer_'+key+'.partial.jsonl')
        if temp.exists():raise RuntimeError('Incomplete previous short-transfer export')
        cmd=[str(find_headless(ghidra_home)),str(project),PROJECT_NAME,
             '-process',meta.get('dll_name') or '',
             '-scriptPath',str(resource_dir()),'-postScript',script.name,
             str(temp),str(req),'-noanalysis','-readOnly','-max-cpu','4']
        execute(cmd,report_root(out)/'ghidra_short_transfer.log',progress,
                required_marker='SHORT_TRANSFER_OK:')
        records=validate_snapshot(_read(temp),wanted,target_rows)
        os.replace(temp,path)
        atomic_json(manifest,{'complete':True,'sha256':target_sha,'build':build,
            'script_sha256':script_sha,'addresses':names,'content_sha256':sha256(path),
            'count':len(records)})
        return records,{'mode':'GHIDRA_READONLY_EXPORTED','count':len(records),'cache_path':str(path)}


def build_transfer_audit(pair,requested,records,info,known_rows,target_rows,resolution):
    known={ri(x.get('rva')):x for x in known_rows or []}
    target={ri(x.get('rva')):x for x in target_rows or []}
    considered=[]
    for item in resolution.get('items',[]):
        src=ri(item.get('source_rva'))
        if src is None:continue
        for rival in resolution.get('competitors',[]):
            if ri(rival.get('source_rva'))!=src:continue
            r=ri(rival.get('rva'))
            if r not in requested:continue
            doc=records.get(r)
            transfer=(doc or {}).get('transfers') or []
            tail=next((t for t in transfer if t.get('flow_class')=='DIRECT_JUMP'),None)
            target_addr=ri((tail or {}).get('target_function_rva'))
            endpoint=target.get(target_addr)
            src_row=known.get(src)
            leader=target.get(ri(item.get('best_rva')))
            considered.append({
                'name':';'.join(item.get('names') or []),
                'source_rva':hx(src), 'rival_rva':hx(r),
                'leader_rva':item.get('best_rva'),
                'classification':(doc or {}).get('classification','NOT_EXPORTED'),
                'transfer_target_rva':(tail or {}).get('target_rva'),
                'endpoint_rva':hx(target_addr) if target_addr is not None else None,
                'endpoint_in_inventory':endpoint is not None,
                'src_endpoint_shape':_shape(src_row,endpoint) if src_row and endpoint else None,
                'src_leader_shape':_shape(src_row,leader) if src_row and leader else None,
                'src_endpoint_shared_strings':len(_strings(src_row)&_strings(endpoint)) if src_row and endpoint else None,
                'src_leader_shared_strings':len(_strings(src_row)&_strings(leader)) if src_row and leader else None,
                'entrypoint_preserved':True,
                'verdict':'NON_EXCLUDING_DIAGNOSTIC',
                'why':'Direct transfer with setup can be a valid entrypoint; comparing its destination is not proof of RVA identity'
                   if tail else 'No verified direct transfer; do not discard this rival'})
    summaries={}
    for r,doc in records.items():
        instructions=doc.get('instructions') or []
        changes=sorted({reg for x in instructions[:-1] for reg in x.get('written_registers',[])})
        summaries[hx(r)]={'classification':doc.get('classification'),
            'prefix_written_registers':changes,
            'instructions':len(instructions),
            'transfer_targets':[t.get('target_rva') for t in doc.get('transfers',[])],
            'flow_disagreements':[x.get('site_rva') for x in instructions
                if x.get('ghidra_flow')=='CALL_TERMINATOR' and x.get('flow_class')=='DIRECT_JUMP']}
    return {'schema':SCHEMA,'pair_identity':pair,'export':info,
        'requested_rvas':[hx(r) for r in requested],
        'records':[records[r] for r in sorted(records)],
        'short_functions':summaries,'competing_function_audit':considered,
        'summary':{'requested':len(requested),'exported':len(records),
            'competing_source_functions':len({x['source_rva'] for x in considered}),
            'flow_disagreements':sum(len(s['flow_disagreements']) for s in summaries.values()),
            'confirmed_rvas':0},
        'warning':'A JMP tail target is not interchangeable with its wrapper entrypoint; no RVA is approved by this stage.'}


def write_transfer_reports(folder,report):
    folder=report_root(folder);folder.mkdir(parents=True,exist_ok=True)
    atomic_json(folder/'short_transfer_review.json',report)
    with (folder/'short_transfer_competitors.csv').open('w',encoding='utf-8-sig',newline='') as f:
        fields=['name','source_rva','rival_rva','leader_rva','classification',
            'transfer_target_rva','endpoint_rva','endpoint_in_inventory',
            'src_endpoint_shape','src_leader_shape','src_endpoint_shared_strings',
            'src_leader_shared_strings','verdict','why']
        w=csv.DictWriter(f,fieldnames=fields);w.writeheader()
        w.writerows([{k:x.get(k) for k in fields} for x in report['competing_function_audit']])
    with (folder/'short_transfer_instructions.csv').open('w',encoding='utf-8-sig',newline='') as f:
        fields=['rva','site_rva','mnemonic','flow_class','ghidra_flow','target_rva',
            'operands','written_registers','pcode_operations']
        w=csv.DictWriter(f,fieldnames=fields);w.writeheader()
        for row in report['records']:
            for x in row['instructions']:
                out={k:x.get(k) for k in fields};out['rva']=row['rva']
                for field in ('operands','written_registers','pcode_operations'):
                    out[field]=json.dumps(out[field],ensure_ascii=False)
                w.writerow(out)
    return ['short_transfer_review.json','short_transfer_competitors.csv','short_transfer_instructions.csv']
