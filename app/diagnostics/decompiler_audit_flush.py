"""Independent FlushToDisk decompiled control-flow, callsite and argument review."""
from app.diagnostics.independent_rva_audit_common import FLUSH
from app.analysis.multi_method_recovery import hx,rva
from app.diagnostics.decompiler_audit_common import checked_source,checked_target,compare_decomp,module_doc


def run(ctx):
    src=checked_source(ctx,FLUSH)
    legacy=ctx['legacy'].get('flush',{})
    known_sites={x['site_rva']:x for x in (src or {}).get('sites',[])}
    groups=[];rows=[]
    for t in sorted(ctx['candidates'][FLUSH]):
        target=checked_target(ctx,t)
        obs=compare_decomp(src,target,ctx['vt'])
        target_sites={x['site_rva']:x for x in (target or {}).get('sites',[])}
        details=next((r for r in legacy.get('details',[]) if rva(r.get('target_rva'))==t),{})
        disputes=[]
        for c in details.get('conflict_sites',[]):
            a,b=c.get('old_site_rva'),c.get('new_site_rva')
            disputes.append({'old_site_rva':a,'new_site_rva':b,'different_registers':c.get('different_registers'),
                'old_args':c.get('old_args'),'target_args':c.get('target_args'),
                'old_decompiled_site':known_sites.get(a),'target_decompiled_site':target_sites.get(b),
                'same_context_not_proof':True})
        rows.append({'source_rva':hx(FLUSH),'target_rva':hx(t),'decomp_status':obs['status'],
           'decomp_evidence':obs,'arg_discrepancies':disputes,
           'matched_discrepancy_sites':sum(x['old_decompiled_site'] is not None and x['target_decompiled_site'] is not None for x in disputes),
           'rejected':False})
    covered=sum(r['decomp_status'].startswith('OBSERVED') for r in rows)
    groups.append({'source_rva':hx(FLUSH),'name':'CConfigStore::FlushToDisk',
        'main_hypothesis_rva':'0x5D7FC0','closest_rival_rva':'0x5D7200',
        'rival_count':len(rows),'decomp_observed':covered,
        'all_rivals_decompiled':covered==len(rows),
        'arg_discrepancies_in_leader':next((len(x['arg_discrepancies']) for x in rows if x['target_rva']=='0x5D7FC0'),None),
        'decompilation_can_prove_abi':False,'status':'ARGUMENT_CONFLICTS_REQUIRE_REVIEW','confirmed_rva':None})
    return module_doc('flush',groups,rows,[
       'Six contradictory callsite argument descriptions are review locations, not proof of wrong RVA.',
       'Decompiler argument types may be inferred incorrectly; do not equate R8/R9 provenance with ABI ground truth.',
       'Compare side effects, branch conditions, file/IO calls and return conditions manually.'])
