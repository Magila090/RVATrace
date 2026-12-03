"""Module 3: exact CALL-site argument contradiction ledger for FlushToDisk."""
from __future__ import annotations
from app.analysis.multi_method_recovery import hx
from app.analysis.deep_dataflow_matching import ordered_callsite_profile,operation_specific_pcode
from app.analysis.interface_owner_matching import _call_alignment
from app.diagnostics.independent_rva_audit_common import FLUSH,response,export_present


def run(ctx):
    if FLUSH not in ctx['groups']:
        return response('flush','INSUFFICIENT_DATA',warnings=['Missing FlushToDisk source group'])
    if not export_present(ctx,'v152'):
        return response('flush','INSUFFICIENT_DATA',warnings=['Need verified v152 callsite/P-code exports',ctx['feature_errors'].get('v152','')])
    source=ctx['v152']['known'][FLUSH];g=ctx['groups'][FLUSH]
    reports=[];mismatches=[]
    for rv in sorted(ctx['candidates'][FLUSH]):
        target=ctx['v152']['target'][rv]
        calls,reason=ordered_callsite_profile(source,target,ctx['vt'])
        pcode,pcstatus=operation_specific_pcode(source,target)
        audit=_call_alignment(source,target,ctx['vt'])
        for row in audit['conflicts']:
            mismatches.append({'target_rva':hx(rv),'old_site_rva':row['old_site'],
                               'new_site_rva':row['target_site'],'callee_rva':row['callee_rva'],
                               'different_registers':row['different_registers'],
                               'old_args':row['old_args'],'target_args':row['target_args']})
        reports.append({'target_rva':hx(rv),'call_score':calls['score'] if calls else None,
            'call_status':reason,'pcode_score':pcode['score'] if pcode else None,
            'pcode_status':pcstatus,'source_mapped_calls':audit.get('source_vt_mapped_calls'),
            'matched_calls':audit['matched'], 'unmatched_calls':audit.get('unmapped_or_unaligned'),
            'informative_calls':audit.get('informative'),
            'exact_call_profiles':audit.get('exact_profiles'),
            'different_call_profiles':audit.get('different_profiles'),
            'conflict_sites':[x for x in mismatches if x['target_rva']==hx(rv)]})
    ranked=sorted(reports,key=lambda r:(-(r['call_score'] if r['call_score'] is not None else -1),
                                         -(r['pcode_score'] if r['pcode_score'] is not None else -1),r['target_rva']))
    top=ranked[0] if ranked else None;next_one=ranked[1] if len(ranked)>1 else None
    # Even high static similarity cannot decide whether changed args are ABI
    # differences, compiler artifacts or truly different behavior.
    status='AMBIGUOUS' if top else 'INSUFFICIENT_DATA'
    group={'source_rva':hx(FLUSH),'name':'; '.join(g['names']),'previous_rva':g.get('best_rva'),
           'suggested_rva':top['target_rva'] if top else None,
           'second_rva':next_one['target_rva'] if next_one else None,
           'candidate_count':len(reports),'call_observed':sum(x['call_score'] is not None for x in reports),
           'pcode_observed':sum(x['pcode_score'] is not None for x in reports),
           'total_argument_conflicts':len(mismatches),
           'leader_argument_conflicts':top['different_call_profiles'] if top else None,
           'candidate_status':status,
           'confirmed_rva':None}
    return response('flush',status,[group],reports,
           warnings=['Argument provenance is approximate; mismatches are review points, not definitive rejection.',
                     'Compare decompiled callsites and the closest rival in Ghidra before approval.'])
