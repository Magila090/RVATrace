"""Module 1: FileExists vtable owner-site evidence and competing candidates."""
from __future__ import annotations
from collections import defaultdict,Counter
from app.analysis.multi_method_recovery import hx,rva
from app.diagnostics.independent_rva_audit_common import FILEEXISTS,response,export_present


def compare_sites(old, target, vt):
    """Match reciprocal-VT callers by instruction offset AND table-relative delta.

    Shifted deltas are reported separately. Neither proves identical interface
    identity; call sites and method layout can be correlated.
    """
    matched = defaultdict(set)
    old_sites=defaultdict(set)
    new_sites=defaultdict(set)
    for a in old.get('owner_code_refs',[]):
        owner,site=rva(a.get('owner_rva')),rva(a.get('site_rva'))
        if owner in vt and site is not None and site>=owner:
            old_sites[(vt[owner],site-owner)].add(int(a['delta']))
    for b in target.get('owner_code_refs',[]):
        owner,site=rva(b.get('owner_rva')),rva(b.get('site_rva'))
        if owner is not None and site is not None and site>=owner:
            new_sites[(owner,site-owner)].add(int(b['delta']))
    shifts=Counter();shifted_owners=defaultdict(set)
    examples=[]
    for key in old_sites.keys() & new_sites.keys():
        for a in old_sites[key]:
            for b in new_sites[key]:
                shift=b-a
                shifts[shift]+=1
                shifted_owners[shift].add(key[0])
                if len(examples)<120:
                    examples.append({'target_owner_rva':hx(key[0]),'site_offset':hx(key[1]),
                                     'source_table_delta':a,'target_table_delta':b,'shift':shift})
    return {'exact_sites':shifts.get(0,0),
            'exact_distinct_owners':len(shifted_owners.get(0,set())),
            'all_matched_sites':len(old_sites.keys() & new_sites.keys()),
            'all_matched_distinct_owners':len({k[0] for k in old_sites.keys()&new_sites.keys()}),
            'nonzero_shift_histogram':{str(k):v for k,v in sorted(shifts.items()) if k!=0},
            'nonzero_shift_owner_counts':{str(k):len(v) for k,v in shifted_owners.items() if k!=0},
            'old_refs_truncated':bool(old.get('owner_refs_truncated')),
            'new_refs_truncated':bool(target.get('owner_refs_truncated')),
            'source_slot_rva':old.get('slot_rva'),'target_slot_rva':target.get('slot_rva'),
            'matching_site_examples':sorted(examples,key=lambda x:(abs(x['shift']),x['target_owner_rva'],x['site_offset']))[:40]}


def best_windows(source,target,vt):
    old=source.get('pointer_slots') or []
    new=target.get('pointer_slots') or []
    if not old or not new:return None
    variants=[compare_sites(a,b,vt) for a in old for b in new]
    return max(variants,key=lambda d:(d['exact_distinct_owners'],d['exact_sites'],
               d['all_matched_distinct_owners'],d['all_matched_sites'],
               d['target_slot_rva'] or ''))


def run(ctx):
    if FILEEXISTS not in ctx['groups']:
        return response('fileexists','INSUFFICIENT_DATA',warnings=['Source FileExists RVA not in unresolved snapshot'])
    if not export_present(ctx,'v154'):
        return response('fileexists','INSUFFICIENT_DATA',warnings=['Need v0.15.4 owner export for both binaries',ctx['feature_errors'].get('v154','')])
    source=ctx['v154']['known'][FILEEXISTS]
    outcomes=[]
    for rv in sorted(ctx['candidates'][FILEEXISTS]):
        t=ctx['v154']['target'].get(rv)
        obs=best_windows(source,t,ctx['vt']) if t is not None else None
        outcomes.append({'target_rva':hx(rv),'evidence':obs,'observed':obs is not None})
    ranked=sorted((r for r in outcomes if r['evidence'] is not None),
                 key=lambda r:(-r['evidence']['exact_distinct_owners'],
                               -r['evidence']['exact_sites'],
                               -r['evidence']['all_matched_distinct_owners'],
                               -r['evidence']['all_matched_sites'],r['target_rva']))
    top=ranked[0] if ranked else None
    second=ranked[1] if len(ranked)>1 else None
    strong=(top is not None and (not second or top['evidence']['exact_distinct_owners']>second['evidence']['exact_distinct_owners'])
            and top['evidence']['exact_distinct_owners']>=5
            and not top['evidence']['old_refs_truncated'] and not top['evidence']['new_refs_truncated']
            and len(ranked)==len(outcomes))
    status='STRONG_CANDIDATE' if strong else 'AMBIGUOUS' if ranked else 'INSUFFICIENT_DATA'
    g=ctx['groups'][FILEEXISTS]
    summary={'source_rva':hx(FILEEXISTS),'name':'; '.join(g['names']),
       'previous_rva':g.get('best_rva'),
       'leader_rva':top['target_rva'] if top else None,
       'runner_rva':second['target_rva'] if second else None,
       'competing_candidates':len(outcomes),'with_pointer_windows':len(ranked),
       'leader_unique_owners':top['evidence']['exact_distinct_owners'] if top else 0,
       'leader_same_delta_sites':top['evidence']['exact_sites'] if top else 0,
       'leader_all_site_matches':top['evidence']['all_matched_sites'] if top else 0,
       'leader_all_site_owners':top['evidence']['all_matched_distinct_owners'] if top else 0,
       'requires_table_identity':True,'requires_method_index':True,
       'candidate_status':status,'confirmed_rva':None}
    return response('fileexists',status,[summary],outcomes,
        warnings=['Shared owner-reference locations are structural evidence, not proof of a matching interface or slot.',
                  'Same-site shifted table offsets must be explained before accepting RVA.',
                  'All 98 alternatives stay in the candidate ledger; no automatic exclusions.'])
