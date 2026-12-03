"""Module 4: challenge strong candidates against all their known rivals."""
from __future__ import annotations
from app.analysis.multi_method_recovery import hx
from app.analysis.deep_dataflow_matching import ordered_callsite_profile,operation_specific_pcode
from app.diagnostics.independent_rva_audit_common import response,export_present

STRONG_NAMES=('RecvPkt','OptedInMask','BuildSpawnEnvBlock')


def run(ctx):
    if not export_present(ctx,'v152'):
        return response('strong','INSUFFICIENT_DATA',warnings=['Need full v152 CALL/P-code exports',ctx['feature_errors'].get('v152','')])
    collected=[];detail=[]
    for name in STRONG_NAMES:
        matched=[(s,g) for s,g in ctx['groups'].items() if name in g['names']]
        if len(matched)!=1:
            collected.append({'name':name,'candidate_status':'INSUFFICIENT_DATA','reason':'Missing/ambiguous source mapping'})
            continue
        src,group=matched[0]
        source=ctx['v152']['known'][src];rows=[]
        for rv in sorted(ctx['candidates'][src]):
            target=ctx['v152']['target'][rv]
            call,call_status=ordered_callsite_profile(source,target,ctx['vt'])
            pcode,p_status=operation_specific_pcode(source,target)
            rows.append({'target_rva':hx(rv),
                         'call_score':call['score'] if call else None,'call_status':call_status,
                         'call_coverage':call['coverage'] if call else None,
                         'matched_vt_calls':call['matched_vt_calls'] if call else None,
                         'pcode_score':pcode['score'] if pcode else None,'pcode_status':p_status})
        ranked_calls=sorted([r for r in rows if r['call_score'] is not None],key=lambda x:(-x['call_score'],x['target_rva']))
        ranked_pcode=sorted([r for r in rows if r['pcode_score'] is not None],key=lambda x:(-x['pcode_score'],x['target_rva']))
        first=ranked_calls[0] if ranked_calls else None;runner=ranked_calls[1] if len(ranked_calls)>1 else None
        pcfirst=ranked_pcode[0] if ranked_pcode else None;pcsecond=ranked_pcode[1] if len(ranked_pcode)>1 else None
        full_call=len(ranked_calls)==len(rows);full_pcode=len(ranked_pcode)==len(rows)
        # Strict static lead rule, not a claim that channels are independent.
        strong=bool(first and runner and first['call_score']>=.65 and
                    first['call_score']-runner['call_score']>=.1 and full_call and
                    pcfirst and pcfirst['target_rva']==first['target_rva'] and
                    (pcsecond is None or pcfirst['pcode_score']>pcsecond['pcode_score']))
        status='STRONG_CANDIDATE' if strong else 'AMBIGUOUS' if first else 'INSUFFICIENT_DATA'
        collected.append({'name':name,'source_rva':hx(src),'previous_rva':group.get('best_rva'),
             'call_leader_rva':first['target_rva'] if first else None,
             'pcode_leader_rva':pcfirst['target_rva'] if pcfirst else None,
             'second_call_rva':runner['target_rva'] if runner else None,
             'call_gap':round(first['call_score']-runner['call_score'],6) if first and runner else None,
             'call_competitor_coverage':len(ranked_calls),'pcode_competitor_coverage':len(ranked_pcode),
             'candidate_count':len(rows),'candidate_status':status,
             'confirmed_rva':None})
        detail.append({'name':name,'source_rva':hx(src),'candidates':rows})
    statuses={x['candidate_status'] for x in collected}
    status=('STRONG_CANDIDATE' if statuses=={'STRONG_CANDIDATE'} else
            'INSUFFICIENT_DATA' if 'INSUFFICIENT_DATA' in statuses else 'AMBIGUOUS')
    return response('strong',status,collected,detail,
      warnings=['CALL and P-code can both be derived from the same instructions: agreement is not independent proof.',
                'Missing P-code rival is not rejected; exact source-independent control is still required.'])
