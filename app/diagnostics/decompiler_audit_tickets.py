"""Independent ticket interface slot and decompiler audit."""
from app.diagnostics.independent_rva_audit_common import TICKETS
from app.analysis.multi_method_recovery import hx,rva
from app.diagnostics.decompiler_audit_common import checked_source,checked_target,compare_decomp,module_doc


def run(ctx):
    groups=[];rows=[]
    for s in TICKETS:
        g=ctx['groups'][s];legacy=next((x for x in ctx['legacy']['tickets']['groups'] if rva(x.get('source_rva'))==s),{})
        for t in sorted(ctx['candidates'][s]):
            obs=compare_decomp(checked_source(ctx,s),checked_target(ctx,t),ctx['vt'])
            rows.append({'name':'; '.join(g['names']),'source_rva':hx(s),'target_rva':hx(t),
                'decomp_status':obs['status'],'decomp_evidence':obs,
                'is_old_slot_leader':rva(legacy.get('leader_rva'))==t,
                'is_shifted_rival':rva(legacy.get('most_shifted_rival_rva'))==t,
                'rejected':False})
        subset=[r for r in rows if r['source_rva']==hx(s)]
        groups.append({'name':'; '.join(g['names']),'source_rva':hx(s),
            'leader_rva':legacy.get('leader_rva'),'shifted_rival_rva':legacy.get('most_shifted_rival_rva'),
            'remaining_without_decomp':sum(x['decomp_status']=='NOT_EXPORTED' for x in subset),
            'decomp_observed':sum(x['decomp_status'].startswith('OBSERVED') for x in subset),
            'total_rivals':len(subset),'table_index_proven':False,'confirmed_rva':None,
            'missing_slot_rivals_are_not_excluded':True})
    return module_doc('tickets',groups,rows,[
        'Exact slot anchors are informative but could represent a different interface or subobject.',
        'Decompiled logic of rivals and the missed 0x7DA400 address is included where available.',
        'No user-space dynamic behavior or exact interface ABI has been validated.'])
