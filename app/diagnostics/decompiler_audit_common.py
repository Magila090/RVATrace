"""Independent v0.15.6 decompiler review primitives.

All context comes from the same SHA-validated pair. No module consumes another
module's predictions, and decompiler text/metrics never imply proof of identity.
"""
from __future__ import annotations
import collections
from app.analysis.multi_method_recovery import hx,rva


def _weighted_jaccard(a,b):
    if not a and not b:return None
    keys=set(a)|set(b)
    den=sum(max(a.get(k,0),b.get(k,0)) for k in keys)
    return round(sum(min(a.get(k,0),b.get(k,0)) for k in keys)/den,6) if den else None


def compare_decomp(source,target,vt):
    if not source or not target:
        return {'status':'NOT_EXPORTED','not_a_rejection':True}
    if source.get('status')!='OK' or target.get('status')!='OK':
        return {'status':'DECOMPILATION_UNAVAILABLE','known_status':source.get('status'),
                'target_status':target.get('status'),'not_a_rejection':True}
    # Truncation is explicit, and invalidates whole-function claims.
    incompletes=[k for k in ('pcode_truncated','instruction_truncated','c_truncated') if source.get(k) or target.get(k)]
    source_calls=source.get('outgoing_calls') or {};target_calls=target.get('outgoing_calls') or {}
    mapped=collections.Counter()
    for dest,n in source_calls.items():
        d=rva(dest)
        if d in vt:mapped[hx(vt[d])]+=n
    matches=sum(min(n,target_calls.get(d,0)) for d,n in mapped.items())
    n=sum(mapped.values())
    signatures={k:_weighted_jaccard(source.get(k) or {},target.get(k) or {}) for k in
                ('opcodes','small_constants','field_offsets')}
    observations={'known_rva':source['rva'],'target_rva':target['rva'],
       'known_instruction_count':source['instruction_count'],
       'target_instruction_count':target['instruction_count'],
       'known_pcode_ops':source['pcode_ops'],'target_pcode_ops':target['pcode_ops'],
       'mapped_known_direct_calls':n,'matching_mapped_direct_calls':matches,
       'call_anchor_coverage':round(matches/n,6) if n else None,
       'pcode_similarity':signatures['opcodes'],'small_constant_similarity':signatures['small_constants'],
       'field_offset_similarity':signatures['field_offsets'],
       'known_memory_stores':source.get('stores'),'target_memory_stores':target.get('stores'),
       'known_memory_loads':source.get('loads'),'target_memory_loads':target.get('loads'),
       'known_branches':source.get('branches'),'target_branches':target.get('branches'),
       'known_returns':source.get('returns'),'target_returns':target.get('returns'),
       'known_indirect_calls':source.get('indirect_calls'),'target_indirect_calls':target.get('indirect_calls'),
       'missing_whole_body_coverage':incompletes,
       'opcodes_delta':{k:target.get('opcodes',{}).get(k,0)-source.get('opcodes',{}).get(k,0)
                        for k in sorted(set(source.get('opcodes',{}))|set(target.get('opcodes',{})))
                        if target.get('opcodes',{}).get(k,0)!=source.get('opcodes',{}).get(k,0)},
       'small_constants_differences':{k:[source.get('small_constants',{}).get(k,0),target.get('small_constants',{}).get(k,0)]
             for k in sorted(set(source.get('small_constants',{}))|set(target.get('small_constants',{})))
             if source.get('small_constants',{}).get(k,0)!=target.get('small_constants',{}).get(k,0)},
       'source_callsites':len(source.get('call_sites',[])),'target_callsites':len(target.get('call_sites',[])),
       'note':'Static Ghidra decompilation is not behavioral/ABI proof; shared VT can correlate with other methods.'}
    return {'status':'OBSERVED_INCOMPLETE' if incompletes else 'OBSERVED',**observations}


def checked_source(ctx,source):
    return ctx['decomp']['known'].get(source)


def checked_target(ctx,target):
    return ctx['decomp']['target'].get(target)


def module_doc(name,groups,rows,warnings):
    return {'schema':'dll_analyzer_targeted_decomp_review_v156_v1','module':name,
       'status':'OBSERVED' if any(x.get('decomp_status')=='OBSERVED' for x in rows) else 'INSUFFICIENT_DATA',
       'groups':groups,'candidates':rows,'warnings':warnings,'verified_rvas':[],
       'auto_approved':False,'toml_writes':0}
