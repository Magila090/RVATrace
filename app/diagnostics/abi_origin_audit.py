"""v0.15.7: read-only source-role challenge + inferred ABI/caller witness audit.

This module intentionally does not make 'verified RVA' claims from strings or
compiler-inferred signatures. Every recorded observation is tied to original
SHA-checked v156/v157 exports, with no user TOML mutation.
"""
from __future__ import annotations
from collections import Counter
import csv, importlib, json, re, traceback
from pathlib import Path
from app.reports.report_layout import report_root
from app.analysis.multi_method_recovery import hx, rva, load_snapshot
from app.ghidra.targeted_decompiler_export import request_sets as request_v156, load_saved as load_v156
from app.ghidra.abi_origin_export import request_sets as request_v157, load_saved as load_v157
from app.diagnostics.independent_rva_audit_common import common_context, FILEEXISTS, TICKETS, FLUSH

SCHEMA='dll_analyzer_origin_and_abi_review_v157_v1'
TARGETS={
 FILEEXISTS:[0x63FED0,0xDDB60,0xDE930],
 0x72C7A0:[0x74BFE0,0x867450],
 0x82C680:[0x84D950,0x7DA400],
 FLUSH:[0x5D7FC0,0x5D7200],
 0x59C910:[0x5BCA50],
 0x5E3740:[0x6048B0],
 0x9D84D0:[0x9F7470],
}


def literal_strings(c):
    """Textual evidence is informative only; these are not verified symbols."""
    return sorted(set(re.findall(r'"((?:[^"\\]|\\.){1,120})"',c or '')))


def parameter_tokens(c):
    """C signature from Ghidra is a hypothesis, not a true ABI declaration."""
    if not c:return None
    m=re.search(r'\bFUN_[0-9a-fA-F]+\s*\(([^()]*)\)\s*\{',c,re.S)
    if not m:return None
    raw=m.group(1).strip()
    return [] if raw in ('','void') else [v.strip() for v in raw.split(',')]


def destructor_markers(c):
    c=c or ''
    return {
      'writes_vtable':bool(re.search(r'\*\s*param_1\s*=\s*&\s*PTR_FUN_',c)),
      'deleting_flag_test':bool(re.search(r'\(\s*param_2\s*&\s*1\s*\)\s*!=\s*0',c)),
      'deallocate_object_size_8':bool(re.search(r'FUN_[0-9a-fA-F]+\s*\(\s*param_1\s*,\s*8\s*\)',c)),
      'returns_same_object':bool(re.search(r'\breturn\s+param_1\s*;',c)),
    }


def vtable_rva(decomp):
    """Derive image base from the function VA and requested RVA; never hardcode VA."""
    if not decomp or decomp.get('status')!='OK':return None
    c=decomp.get('c_code') or ''
    entry=re.search(r'\bFUN_([0-9a-fA-F]+)\s*\(',c)
    pointer=re.search(r'\bPTR_FUN_([0-9a-fA-F]+)',c)
    if not entry or not pointer:return None
    old_rva=rva(decomp.get('rva'))
    if old_rva is None:return None
    base=int(entry.group(1),16)-old_rva
    offset=int(pointer.group(1),16)-base
    return hx(offset) if 0<=offset<=0x10000000 else None


def decomp_status(old,new):
    if old is None or new is None:return 'NOT_EXPORTED'
    if old.get('status')!='OK' or new.get('status')!='OK':return 'DECOMPILER_FAILED'
    if old.get('c_truncated') or new.get('c_truncated'):
        return 'C_TEXT_TRUNCATED'
    return 'OBSERVED'


def fileexists_origin(ctx):
    source=FILEEXISTS
    known=ctx['decomp']['known'].get(source)
    source_markers=destructor_markers((known or {}).get('c_code'))
    source_destructor_like=all(source_markers.values()) and known is not None and known.get('status')=='OK' and not known.get('c_truncated')
    rows=[]
    table_owners={rva(r['target_rva']):r for r in ctx['v154review'].get('candidate_ledger',[])
                  if rva(r.get('source_rva'))==FILEEXISTS}
    for target in TARGETS[source]:
        new=ctx['decomp']['target'].get(target)
        marks=destructor_markers((new or {}).get('c_code'))
        old_args=parameter_tokens((known or {}).get('c_code'))
        new_args=parameter_tokens((new or {}).get('c_code'))
        owner=table_owners.get(target,{})
        rows.append({'old_rva':hx(source),'target_rva':hx(target),
          'decomp_status':decomp_status(known,new),
          'source_destructor_like':source_destructor_like,
          'target_destructor_like':(all(marks.values()) and new is not None and new.get('status')=='OK' and not new.get('c_truncated')),
          'source_markers':source_markers,'target_markers':marks,
          'source_inferred_param_count':len(old_args) if old_args is not None else None,
          'target_inferred_param_count':len(new_args) if new_args is not None else None,
          'source_table_rva':vtable_rva(known),
          'target_table_rva':vtable_rva(new),
          'owner_site_matches':owner.get('matching_owner_sites'),
          'owner_distinct_functions':owner.get('matching_owner_site_functions'),
          'not_a_method_implementation_proof':True,
          'wrong_candidates_rejected':0})
    leader=next(x for x in rows if rva(x['target_rva'])==0x63FED0)
    return {'schema':SCHEMA,'module':'fileexists_origin',
       'status':'SOURCE_ROLE_MISMATCH_REVIEW' if source_destructor_like else 'SOURCE_ROLE_UNKNOWN',
       'source_rva':hx(source),'label_in_reference':'IClientRemoteStorage::FileExists',
       'source_role_hypothesis':'C++ deleting-destructor-like wrapper' if source_destructor_like else 'UNKNOWN',
       'semantic_method_identity_verified':False,
       'structural_source_equivalent_candidate':'0x63FED0' if leader['target_destructor_like'] else None,
       'target_method_FileExists_rva':None,
       'table_owner_evidence_count':leader['owner_distinct_functions'],
       'warnings':['Source TOML label is not evidence that source RVA implements a FileExists method.',
            'Matching destructor-like source/target code is evidence of corresponding wrappers, NOT FileExists semantic identity.',
            'Do not replace reference RVA without inspecting how LumaCore consumes it (function call versus vtable/slot pointer).',
            'All 98 earlier candidates remain tracked, and these three are only focused hypotheses.'],
       'candidates':rows,'verified_rvas':[],'toml_writes':0}


def witness_counts(row):
    if not row or row.get('status')!='OK':return {}
    witnesses=[w for w in row.get('caller_witnesses',[]) if w.get('status')=='CALL_PCODE_FOUND' and w.get('pcode_call_found')]
    return dict(sorted(Counter(w['argument_count'] for w in witnesses).items()))


def abi_for_pair(src,tgt,old,new,old_decomp,new_decomp):
    known_count=old.get('parameter_count') if old and old.get('status')=='OK' else None
    target_count=new.get('parameter_count') if new and new.get('status')=='OK' else None
    inferred_old=parameter_tokens((old_decomp or {}).get('c_code'))
    inferred_target=parameter_tokens((new_decomp or {}).get('c_code'))
    name=TARGET_NAMES.get(src,hx(src))
    status='REQUIRES_ABI_GHIDRA_EXPORT'
    if old and new and old.get('status')=='OK' and new.get('status')=='OK':
        status=('PARAMETER_COUNT_DIFFERS_REVIEW_CALLERS' if known_count!=target_count else
                'INFERRED_PARAMETER_COUNT_SAME_NOT_ABI_PROOF')
    signature_old=(old or {}).get('prototype') if old else None
    signature_target=(new or {}).get('prototype') if new else None
    call_old=witness_counts(old);call_target=witness_counts(new)
    signature_text=(new_decomp or {}).get('c_code','')
    old_text=(old_decomp or {}).get('c_code','')
    marker=name if src!=FILEEXISTS else 'IClientRemoteStorage::FileExists'
    return {'source_rva':hx(src),'name':name,'target_rva':hx(tgt),
       'abi_status':status,'source_entry':(old or {}).get('status') if old else 'NOT_EXPORTED',
       'target_entry':(new or {}).get('status') if new else 'NOT_EXPORTED',
       'source_ghidra_param_count':known_count,'target_ghidra_param_count':target_count,
       'source_c_inferred_param_count':None if inferred_old is None else len(inferred_old),
       'target_c_inferred_param_count':None if inferred_target is None else len(inferred_target),
       'source_callers_argc':call_old,'target_callers_argc':call_target,
       'source_calling_convention':(old or {}).get('calling_convention'),
       'target_calling_convention':(new or {}).get('calling_convention'),
       'source_signature_source':(old or {}).get('signature_source'),
       'target_signature_source':(new or {}).get('signature_source'),
       'source_prototype':signature_old,'target_prototype':signature_target,
       'source_parameters':(old or {}).get('parameters'),
       'target_parameters':(new or {}).get('parameters'),
       'source_is_thunk':(old or {}).get('is_thunk'),
       'target_is_thunk':(new or {}).get('is_thunk'),
       'source_inbound_call_count':(old or {}).get('incoming_calls'),
       'target_inbound_call_count':(new or {}).get('incoming_calls'),
       'source_refs_truncated':(old or {}).get('references_truncated'),
       'target_refs_truncated':(new or {}).get('references_truncated'),
       'source_c_contains_method_name':marker in old_text,
       'target_c_contains_method_name':marker in signature_text,
       'source_method_literal_tokens':literal_strings(old_text),
       'target_method_literal_tokens':literal_strings(signature_text),
       'source_witnesses':(old or {}).get('caller_witnesses',[]),
       'target_witnesses':(new or {}).get('caller_witnesses',[]),
       'is_semantic_identity_proven':False,'is_abi_proven':False,'rejected':False}


TARGET_NAMES={0x61F6F0:'IClientRemoteStorage::FileExists',0x72C7A0:'BUpdateAppOwnershipTicket',
              0x82C680:'IsUserSubscribedAppInTicket',0x5B9030:'CConfigStore::FlushToDisk',
              0x59C910:'RecvPkt',0x5E3740:'OptedInMask',0x9D84D0:'BuildSpawnEnvBlock'}


def abi_review(ctx):
    rows=[];groups=[]
    new_abi=ctx['abi'];decomp=ctx['decomp']
    for src,targets in TARGETS.items():
        for t in targets:
            rows.append(abi_for_pair(src,t,new_abi['known'].get(src),new_abi['target'].get(t),
                                     decomp['known'].get(src),decomp['target'].get(t)))
        lead=rows[-len(targets)]
        observed=sum(x['abi_status']!='REQUIRES_ABI_GHIDRA_EXPORT' for x in rows[-len(targets):])
        groups.append({'name':TARGET_NAMES[src],'source_rva':hx(src),'focused_targets':[hx(x) for x in targets],
             'abi_witnessed_pairs':observed,'requested_pairs':len(targets),
             'leader_rva':lead['target_rva'],'leader_status':lead['abi_status'],
             'leader_params_source':lead['source_ghidra_param_count'],
             'leader_params_target':lead['target_ghidra_param_count'],
             'lead_source_c_count':lead['source_c_inferred_param_count'],
             'lead_target_c_count':lead['target_c_inferred_param_count'],
             'possible_abi_change':lead['abi_status']=='PARAMETER_COUNT_DIFFERS_REVIEW_CALLERS' or
                    (lead['source_c_inferred_param_count'] is not None and lead['target_c_inferred_param_count'] is not None and
                     lead['source_c_inferred_param_count']!=lead['target_c_inferred_param_count']),
             'verified_abi':False,'not_exhaustive':True})
    return {'schema':SCHEMA,'module':'abi_caller_review','status':
        'OBSERVED_REQUIRES_ABI_REVIEW' if ctx['abi']['known'] and ctx['abi']['target'] else 'NO_NEW_GHIDRA_ABI_EXPORT',
        'groups':groups,'candidates':rows,'warnings':[
         'Ghidra function parameters and decompiler prototypes are inferred, not authoritative ABI declarations.',
         'Incoming CALL P-code arguments provide additional witnesses but not machine-level calling convention proof.',
         'Differences in inferred parameter counts require caller checks before implementing any hook.',
         'NULL/empty incoming refs can mean optimization, indirect calls or an incomplete analysis.',
         'No candidate is approved or rejected automatically.'],
         'verified_rvas':[],'toml_writes':0}


def atomic_json(path,doc):
    from app.ghidra.recovery_feature_export import atomic_json as dump
    dump(path,doc)


def csv_rows(path,rows,cols):
    with Path(path).open('w',encoding='utf-8-sig',newline='') as f:
        writer=csv.DictWriter(f,fieldnames=cols,extrasaction='ignore');writer.writeheader()
        for entry in rows:
            writer.writerow({c:json.dumps(entry.get(c),ensure_ascii=False) if isinstance(entry.get(c),(dict,list,tuple))
                else entry.get(c) for c in cols})


def run_all(folder,progress=print):
    root=report_root(folder)
    ctx=common_context(root)
    pair,oldreq,newreq=request_v156(root)
    vd=load_v156(root/'experimental_v156_data',ctx['pair'],{'known':oldreq,'target':newreq})
    if set(vd['known'])!=set(oldreq) or set(vd['target'])!=set(newreq):
        raise ValueError('v156 Ghidra decompilation is missing. Run v156 targeted export first.')
    abi_pair,abo,abn=request_v157(root)
    if abi_pair!=ctx['pair']:raise ValueError('v157 request pair changed')
    abi=load_v157(root/'experimental_v157_data',ctx['pair'],{'known':abo,'target':abn})
    if bool(abi['known']) != bool(abi['target']):raise ValueError('Only one DLL was exported at v157')
    if abi['known'] and (set(abi['known'])!=set(abo) or set(abi['target'])!=set(abn)):
        raise ValueError('Missing v157 ABI candidates')
    review_path=root/'experimental_v154'/'experimental_v154_review.json'
    if not review_path.is_file():raise FileNotFoundError('Need v154 structural owner ledger')
    d=json.loads(review_path.read_text(encoding='utf-8-sig'))
    if d.get('pair_identity')!=ctx['pair']:raise ValueError('Wrong v154 DLL pair')
    ctx.update(decomp=vd,abi=abi,v154review=d)
    out=root/'experimental_v157';out.mkdir(exist_ok=True)
    modules=[('fileexists_origin',fileexists_origin),('abi_caller_review',abi_review)]
    done=[]
    for name,fn in modules:
        progress('v157 '+name+'...')
        try:
            obj=fn(ctx)
            if obj.get('module')!=name:raise ValueError('Wrong module name')
            status=obj.get('status','ERROR')
            err=None
        except Exception as exc:
            err=type(exc).__name__+': '+str(exc)
            obj={'schema':SCHEMA,'module':name,'status':'ERROR','error':err,'traceback':traceback.format_exc(),
                 'groups':[],'candidates':[],'verified_rvas':[],'toml_writes':0}
            status='ERROR'
        atomic_json(out/(name+'.json'),obj)
        entries=obj.get('candidates',[])
        fields=(['old_rva','target_rva','decomp_status','source_destructor_like','target_destructor_like',
                 'source_table_rva','target_table_rva','owner_distinct_functions','owner_site_matches']
                if name=='fileexists_origin' else
                ['name','source_rva','target_rva','abi_status','source_ghidra_param_count',
                 'target_ghidra_param_count','source_c_inferred_param_count','target_c_inferred_param_count',
                 'source_callers_argc','target_callers_argc','source_c_contains_method_name',
                 'target_c_contains_method_name'])
        csv_rows(out/(name+'_candidates.csv'),entries,fields)
        done.append({'module':name,'status':status,'candidate_rows':len(entries), 'error':err})
    result={'schema':SCHEMA,'pair_identity':ctx['pair'],
       'status':'COMPLETE' if all(not x['error'] for x in done) else 'PARTIAL_FAILURE',
       'new_abi_export_present':bool(abi['known']),
       'expected_old_abi_functions':len(abo),'expected_target_abi_functions':len(abn),
       'modules':done,'verified_rvas':[],'toml_writes':0,
       'limitations':['Source reference label may refer to a destructor-like thunk; intent cannot be inferred from label.',
          'Ghidra ABI signatures are tentative; callsite witnesses and dynamic tests are still needed.',
          'FileExists semantic method remains unknown; wrapper equivalence must not be conflated with method implementation.',
          'No dispatch location hints or TOML are modified; older experiment data remain unchanged.']}
    atomic_json(out/'suite_review.json',result)
    csv_rows(out/'suite_summary.csv',done,['module','status','candidate_rows','error'])
    checklist=['DLL Analyzer v0.15.7: FileExists source role + ABI witnesses','',
       'Source FileExists 0x61F6F0: destructor-like code; DO NOT claim real FileExists method RVA.',
       'Its possible counterpart 0x63FED0 shares this role; compare vtable/owner metadata.',
       'Before changing TOML, inspect how LumaCore resolves/uses the FileExists address.',
       'FlushToDisk 0x5B9030 → 0x5D7FC0: inspect old/new params and actual callers for extra arg.',
       'Ticket, RecvPkt, OptedInMask, BuildSpawnEnvBlock: inspect compiler-inferred parameter counts and storages.',
       'No RVA is accepted on decompiler appearance or high P-code argument count alone.',
       'No TOML updates or automatic approvals.']
    (out/'CHECKLIST_RU.txt').write_text('\n'.join(checklist)+'\n',encoding='utf8')
    return {'status':result['status'],'new_abi_export_present':result['new_abi_export_present'],
       'old_abi_functions':len(abo),'target_abi_functions':len(abn),
       'modules':{x['module']:x['status'] for x in done},
       'report_folder':str(out),'new_verified_rvas':0,'toml_writes':0}
