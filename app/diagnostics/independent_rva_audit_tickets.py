"""Module 2: exact vtable-position matches vs shifted, wrong-index alternatives."""
from __future__ import annotations
from app.analysis.multi_method_recovery import hx
from app.analysis.interface_owner_matching import distinct_anchor_pairs
from app.diagnostics.independent_rva_audit_common import TICKETS,response,export_present


def table_comparison(source,target,vt):
    if not source or not target:return None
    outcomes=[]
    for a in source.get('pointer_slots',[]):
        for b in target.get('pointer_slots',[]):
            entry=distinct_anchor_pairs(a,b,vt)
            entry.update(source_slot_rva=a['slot_rva'],target_slot_rva=b['slot_rva'],
                         source_owner_truncated=a.get('owner_refs_truncated',False),
                         target_owner_truncated=b.get('owner_refs_truncated',False))
            outcomes.append(entry)
    return max(outcomes,key=lambda x:(x['exact_slot_anchors'],
               -x['same_delta_conflicts'], x['wrong_slot_shifted_anchors'],
               x['target_slot_rva'])) if outcomes else None


def run(ctx):
    if not export_present(ctx,'v154'):
        return response('tickets','INSUFFICIENT_DATA',warnings=['Need v0.15.4 owner/table exports for both binaries',ctx['feature_errors'].get('v154','')])
    results=[];details=[];overall=[]
    for src in TICKETS:
        if src not in ctx['groups']:
            results.append({'source_rva':hx(src),'status':'INSUFFICIENT_DATA','reason':'Source not in pending group snapshot'})
            overall.append('INSUFFICIENT_DATA');continue
        g=ctx['groups'][src];base=ctx['v154']['known'][src]
        rows=[]
        for rv in sorted(ctx['candidates'][src]):
            value=table_comparison(base,ctx['v154']['target'].get(rv),ctx['vt'])
            rows.append({'target_rva':hx(rv),'table_evidence':value,'has_windows':value is not None})
        ranked=sorted([r for r in rows if r['table_evidence'] is not None],
             key=lambda r:(-r['table_evidence']['exact_slot_anchors'],
                           r['table_evidence']['same_delta_conflicts'],
                           -r['table_evidence']['wrong_slot_shifted_anchors'],r['target_rva']))
        first=ranked[0] if ranked else None;second=ranked[1] if len(ranked)>1 else None
        top=first['table_evidence'] if first else None
        unique=bool(top and top['exact_slot_anchors']>=5 and
                    (second is None or top['exact_slot_anchors']-second['table_evidence']['exact_slot_anchors']>=4))
        status='STRONG_CANDIDATE' if unique else 'AMBIGUOUS' if first else 'INSUFFICIENT_DATA'
        results.append({'source_rva':hx(src),'name':'; '.join(g['names']),
            'previous_rva':g.get('best_rva'),'leader_rva':first['target_rva'] if first else None,
            'runner_rva':second['target_rva'] if second and second['table_evidence']['exact_slot_anchors']>0 else None,
            'most_shifted_rival_rva':max((r for r in rows if r['table_evidence'] and
                r['table_evidence']['exact_slot_anchors']==0),
                key=lambda r:r['table_evidence']['wrong_slot_shifted_anchors'],default=None)['target_rva']
                if any(r['table_evidence'] and r['table_evidence']['exact_slot_anchors']==0 for r in rows) else None,
            'leader_exact_slot_anchors':top['exact_slot_anchors'] if top else 0,
            'leader_mapped_unique_anchors':top['usable_unique_anchors'] if top else 0,
            'candidate_count':len(rows),'covered_candidates':len(ranked),
            'missing_windows':len(rows)-len(ranked),
            'same_interface_proven':False,'same_method_index_proven':False,
            'candidate_status':status,'confirmed_rva':None})
        details.append({'source_rva':hx(src),'candidates':rows})
        overall.append(status)
    global_status=('STRONG_CANDIDATE' if all(s=='STRONG_CANDIDATE' for s in overall) else
                   'INSUFFICIENT_DATA' if any(s=='INSUFFICIENT_DATA' for s in overall) else 'AMBIGUOUS')
    return response('tickets',global_status,results,details,
      warnings=['A shifted match is not a same-index match; it may be another method in the same table.',
                'A candidate with no pointer window remains untested, not rejected.',
                'Reconstructed table identity and ABI require independent verification.'])
