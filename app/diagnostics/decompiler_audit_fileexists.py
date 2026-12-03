"""Independent interface identity/decompilation audit: FileExists."""
from app.diagnostics.independent_rva_audit_common import FILEEXISTS
from app.analysis.multi_method_recovery import hx,rva
from app.diagnostics.decompiler_audit_common import compare_decomp,checked_source,checked_target,module_doc


def run(ctx):
    g=ctx['groups'][FILEEXISTS]
    src=checked_source(ctx,FILEEXISTS)
    rows=[]
    for rv in sorted(ctx['candidates'][FILEEXISTS]):
        obs=compare_decomp(src,checked_target(ctx,rv),ctx['vt'])
        rows.append({'target_rva':hx(rv),'decomp_status':obs['status'],
              'is_current_hypothesis':rv==0x63FED0,'decomp_evidence':obs,
              'rejected':False})
    owners=[]
    for a in ctx['request_old']:
        if a!=FILEEXISTS and a in ctx['vt']:
            t=ctx['vt'][a]
            if t not in ctx['request_new']:continue
            obs=compare_decomp(checked_source(ctx,a),checked_target(ctx,t),ctx['vt'])
            owners.append({'old_owner_rva':hx(a),'target_owner_rva':hx(t),'decomp_status':obs['status'],
                    'decomp_evidence':obs})
    lead=next((r for r in rows if r['target_rva']=='0x63FED0'),None)
    baseline=ctx['legacy'].get('fileexists',{}).get('groups',[{}])[0]
    return module_doc('fileexists',[{'name':'IClientRemoteStorage::FileExists','source_rva':hx(FILEEXISTS),
         'leader_rva':lead['target_rva'] if lead else None,
         'requested_candidate_decomp':sum(r['decomp_status'].startswith('OBSERVED') for r in rows),
         'total_candidates':len(rows),'unexamined_candidates':sum(r['decomp_status']=='NOT_EXPORTED' for r in rows),
         'owner_pairs_decompiled':sum(x['decomp_status'].startswith('OBSERVED') for x in owners),
         'owner_reference_matches_from_v155':baseline.get('leader_same_delta_sites'),
         'same_interface_proven':False,'method_index_proven':False,
         'status':'REQUIRES_INTERFACE_IDENTITY_CHECK','confirmed_rva':None,
         'owner_decomp_context':owners}],rows,[
          'Decompiler code and owner sites do not independently prove table identity or method index.',
          'Identical 13-instruction wrappers can share opcodes/calls; 98 candidates are not all decompiled.',
          'No unexamined candidate is considered rejected.'])
