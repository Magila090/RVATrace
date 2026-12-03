"""Independent side-effect/control-flow check for the three strongest leads."""
from app.analysis.multi_method_recovery import hx,rva
from app.diagnostics.decompiler_audit_common import checked_source,checked_target,compare_decomp,module_doc

NAMES=('RecvPkt','OptedInMask','BuildSpawnEnvBlock')


def run(ctx):
    groups=[];rows=[]
    for name in NAMES:
        matched=[(s,g) for s,g in ctx['groups'].items() if name in g['names']]
        if len(matched)!=1:
            groups.append({'name':name,'status':'MISSING_OLD_FUNCTION','confirmed_rva':None})
            continue
        source,g=matched[0]
        for t in sorted(ctx['candidates'][source]):
            obs=compare_decomp(checked_source(ctx,source),checked_target(ctx,t),ctx['vt'])
            rows.append({'name':name,'source_rva':hx(source),'target_rva':hx(t),
                'decomp_status':obs['status'],'decomp_evidence':obs,'rejected':False})
        subset=[x for x in rows if x['source_rva']==hx(source)]
        legacy=next((x for x in ctx['legacy']['strong']['groups'] if x.get('name')==name),{})
        groups.append({'source_rva':hx(source),'name':name,
            'call_leader_rva':legacy.get('call_leader_rva'),'old_pcode_leader_rva':legacy.get('pcode_leader_rva'),
            'total_rivals':len(subset),'with_decomp':sum(x['decomp_status'].startswith('OBSERVED') for x in subset),
            'missing_rivals':sum(x['decomp_status']=='NOT_EXPORTED' for x in subset),
            'verified_by_runtime':False,'confirmed_rva':None})
    return module_doc('strong',groups,rows,[
        'Opcode/CALL evidence shares source instructions with older P-code and CALL checks.',
        'For BuildSpawnEnvBlock some original P-code rival features were unavailable; unexamined rivals remain viable.',
        'If decompiler evidence agrees, dynamic observation is still required to establish behavior.'])
