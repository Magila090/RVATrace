"""v0.10.7: diagnostic layout evidence and global injective RVA assignment.

This module never changes the accepted v0.10.6 proposals or a TOML file.
A maximum-weight assignment is a *hypothesis*, not proof of equivalence.
Unresolved source groups are matched injectively; aliases were merged by
joint_graph.  Preserve baseline targets and do not use Dispatch at all.
"""
import csv
from collections import Counter, defaultdict
from pathlib import Path
from app.reports.report_layout import report_root

from app.core.cache_engine import atomic_json
from app.analysis.structural_recovery import _safe_anchors, hx, ri

SCHEMA = 'dll_analyzer_global_consistency_v1'
EXCLUDED_NAME = 'IClientRemoteStorage::Dispatch'
MAX_VISIBLE = 100
PAIR_SOURCE_RADIUS = 0x20000
LOCAL_ANCHOR_RADIUS = 0x30000
ANCHOR_TOLERANCE = 0x20
FORBIDDEN_COST = 10**12


def _nearby_anchors(source_rva, anchors):
    before = sorted((s for s in anchors if 0 < source_rva - s <= LOCAL_ANCHOR_RADIUS),
                    key=lambda s: source_rva-s)[:4]
    after = sorted((s for s in anchors if 0 < s - source_rva <= LOCAL_ANCHOR_RADIUS),
                   key=lambda s: s-source_rva)[:4]
    return [(s, anchors[s]) for s in (before+after)]


def _layout_votes(source_rva, dest_rva, local):
    shift = dest_rva-source_rva
    supports = [(s,t) for s,t in local if abs((t-s)-shift)<=ANCHOR_TOLERANCE]
    left = sum(s < source_rva for s,t in supports)
    right = sum(s > source_rva for s,t in supports)
    # This is intentionally a small *positive* feature.  A moved function
    # must not be disqualified by its old position.
    reward = (min(4, 2*len(supports)) + (1 if left and right else 0)) if len(supports)>=2 else 0
    return {'anchor_votes':len(supports),'anchor_left':left,'anchor_right':right,
            'anchor_support_rvas':[hx(s) for s,_ in supports],
            'layout_bonus':reward}


def _hungarian_max(rows, locked, blocked=None):
    """Exact maximum sum of independent candidate scores, with per-row NULL.

    Deterministic pure-Python rectangular Hungarian algorithm.  The NULL
    column for every source permits leaving a group unmatched.  No arbitrary
    tie-breaking reward is included in the objective.
    """
    blocked = blocked or set()
    dests = sorted({t for row in rows for t in row['weights'] if t not in locked})
    n = len(rows)
    if not n:
        return [], 0
    columns = [('rva',d) for d in dests]+[('null',i) for i in range(n)]
    m = len(columns)
    # Match all n rows to m>=n columns. Missing edges get a prohibitively
    # expensive cost; each row always has its own legal NULL column.
    costs = []
    for i, row in enumerate(rows):
        costs.append([(-row['weights'][value] if (kind=='rva' and
                       value in row['weights'] and value not in locked and
                       (i,value) not in blocked) else
                       0 if kind=='null' and value==i else FORBIDDEN_COST)
                      for kind,value in columns])
    u=[0]*(n+1); v=[0]*(m+1); p=[0]*(m+1); way=[0]*(m+1)
    for i in range(1,n+1):
        p[0]=i; j0=0; minv=[FORBIDDEN_COST*10]*(m+1); used=[False]*(m+1)
        while True:
            used[j0]=True
            i0=p[j0]; delta=FORBIDDEN_COST*10; j1=0
            for j in range(1,m+1):
                if not used[j]:
                    cur=costs[i0-1][j-1]-u[i0]-v[j]
                    if cur<minv[j]:
                        minv[j]=cur; way[j]=j0
                    if minv[j]<delta:
                        delta=minv[j]; j1=j
            for j in range(m+1):
                if used[j]:
                    u[p[j]]+=delta; v[j]-=delta
                else:
                    minv[j]-=delta
            j0=j1
            if p[j0]==0:
                break
        while True:
            j1=way[j0]; p[j0]=p[j1]; j0=j1
            if j0==0:
                break
    selected = [None]*n
    for j in range(1,m+1):
        if p[j] and columns[j-1][0]=='rva':
            selected[p[j]-1]=columns[j-1][1]
    optimum=sum(rows[i]['weights'][t] for i,t in enumerate(selected) if t is not None)
    return selected, optimum


def _pair_layout(pending):
    """Inspect nearby *unresolved* source pairs without assuming either is right.

    Reward only a uniquely matching pair among enumerated options; if several
    combinations have the same source distance, show the ambiguity, not a
    manufactured winner.  Truncated candidate pools cannot prove uniqueness.
    """
    by_src={row['src']:row for row in pending}
    vals=sorted(by_src)
    count=0
    for i,src in enumerate(vals):
        for neighbor in vals[i+1:]:
            delta=neighbor-src
            if delta>PAIR_SOURCE_RADIUS:
                break
            first=by_src[src]; second=by_src[neighbor]
            # Only the nearest three groups each way, reducing incidental
            # alignments on distant unrelated functions.
            if sum(src < s < neighbor for s in vals)>2:
                break
            options=[]
            # Use ALL retained candidates; if the file was truncated, any
            # uniqueness conclusion is explicitly suppressed.
            tolerance=max(0x10, min(0x80, delta//40))
            for t in first['candidates']:
                for u in second['candidates']:
                    if t == u:
                        continue
                    err=abs((u-t)-delta)
                    if err <= tolerance:
                        options.append((t,u,err))
            if not options:
                continue
            count+=1
            unique=(len(options)==1 and not first['truncated'] and not second['truncated'])
            for t,u,err in options:
                for source,target,other in ((src,t,neighbor),(neighbor,u,src)):
                    rec=by_src[source]['candidates'][target]
                    rec['pair_layout'].append({
                        'neighbor_source_rva':hx(other),
                        'neighbor_target_rva':hx(u if source==src else t),
                        'relative_distance_error':err,
                        'pair_options':len(options),
                        'pair_is_unique_among_retained':unique,
                        'source_gap':hx(delta)})
    return count


def evaluate(joint, adaptive, locations=None):
    pair=joint.get('pair_identity')
    if pair != adaptive.get('pair_identity') or not isinstance(pair,dict):
        raise ValueError('Global consistency: joint and adaptive results describe different DLL pairs')
    excluded=set(joint.get('summary',{}).get('excluded_interior_sections') or [])
    anchors=_safe_anchors(adaptive, locations)
    for x in adaptive.get('items',[]):
        if x.get('name')==EXCLUDED_NAME:
            anchors.pop(ri(x.get('reference_rva')),None)
            excluded.add(x['section'])
    # Old proposed RVA groups are immutable. Exclude every claimed target from
    # the new global solution, including potential collisions among old claims.
    locked=defaultdict(list)
    pending=[]
    for row in joint.get('items',[]):
        if row.get('names') and EXCLUDED_NAME in row['names']:
            excluded.update(row['sections']);continue
        src=ri(row.get('source_rva'))
        if src is None:continue
        if row.get('decision')=='BASELINE_PRESERVED':
            for t in row.get('baseline_proposals',[]):
                v=ri(t)
                if v is not None:locked[v].append(src)
            continue
        cands={}
        for c in row.get('ranked_candidates',[]):
            t=ri(c.get('rva'))
            if t is None:continue
            cands[t]={**c,'pair_layout':[]}
        pending.append({'src':src,'source_rva':hx(src),'sections':row['sections'],
                        'names':row['names'],'old_decision':row['decision'],
                        'candidate_count':row.get('candidate_count',len(cands)),
                        'truncated':row.get('candidate_count',len(cands))>len(cands),
                        'candidates':cands,'local_anchors':_nearby_anchors(src,anchors)})
    # Source groups (and aliases) are never split into separate claimants.
    pending.sort(key=lambda x:x['src'])
    pair_count=_pair_layout(pending)
    for row in pending:
        for t,c in row['candidates'].items():
            layout=_layout_votes(row['src'],t,row['local_anchors'])
            c.update(layout)
            exact_unique_pair=any(x['pair_is_unique_among_retained'] and
                                  x['relative_distance_error']<=0x10
                                  for x in c['pair_layout'])
            # At most two points for an unverified pair to avoid circularity;
            # a pair with many possible placements provides no positive score.
            pair_bonus=2 if exact_unique_pair else 0
            c['pair_bonus']=pair_bonus
            c['global_score']=round(float(c.get('score') or 0)+layout['layout_bonus']+pair_bonus,3)
            c['baseline_target_collision']=t in locked
        row['candidate_order']=sorted(row['candidates'],
           key=lambda t:(-row['candidates'][t]['global_score'],t))
        row['weights']={t:int(round(c['global_score']*1000))
                        for t,c in row['candidates'].items()}
    selected,optimum=_hungarian_max(pending,set(locked))
    results=[]
    for i,row in enumerate(pending):
        chosen=selected[i]
        margin=None
        if chosen is not None:
            _,alternative=_hungarian_max(pending,set(locked),blocked={(i,chosen)})
            margin=round((optimum-alternative)/1000,3)
        ranked=[row['candidates'][t] for t in row['candidate_order']]
        chosen_record=row['candidates'].get(chosen) if chosen is not None else None
        visible=ranked[:MAX_VISIBLE]
        # Never call a global optimum a verified RVA. Jointly consistent
        # identical-code possibilities remain ambiguous when margin is low.
        has_distinction=bool(chosen_record and (
            chosen_record.get('anchor_matched',0)>=2 or
            chosen_record.get('anchor_votes',0)>=2 or
            chosen_record.get('semantic_match') or
            chosen_record.get('normalized_match') or
            chosen_record.get('rare_strings',0)>=2))
        caution=[]
        if row['truncated']:caution.append('CANDIDATE_LIST_TRUNCATED')
        if any(row['candidates'][t]['baseline_target_collision'] for t in row['candidates']):
            caution.append('BASELINE_TARGET_CONFLICT_IN_POOL')
        if chosen is None:
            decision='UNASSIGNED_REVIEW'
        elif row['truncated'] and margin is not None and margin>=5:
            # The best alternative may have been omitted from joint_graph's
            # display-limited candidate list. Do not present a false lead.
            decision='TRUNCATED_POOL_REVIEW'
        elif len(row['candidates'])==1:
            # A sole candidate is not a proved match; the alternative search
            # may have missed the real function completely.
            decision='SINGLE_CANDIDATE_REVIEW'
        elif margin is None or margin<5:
            decision='GLOBAL_AMBIGUOUS_REVIEW'
        elif has_distinction:
            decision='GLOBAL_CONTEXT_LEAD_REVIEW'
        else:
            decision='GLOBAL_UNVERIFIED_LEAD'
        results.append({
          'source_rva':row['source_rva'],'sections':row['sections'],
          'names':row['names'],'old_decision':row['old_decision'],
          'decision':decision,
          'global_scenario_rva':hx(chosen) if chosen is not None else None,
          'global_margin':margin,'candidate_count':row['candidate_count'],
          'candidates_evaluated':len(row['candidates']),
          'local_anchor_count':len(row['local_anchors']),
          'chosen_evidence':chosen_record,
          'top_candidates':visible,'warnings':caution})
    counts=Counter(x['decision'] for x in results)
    return {'schema':SCHEMA,'pair_identity':pair,
            'summary':{
                'prior_groups_locked':len(joint.get('items',[]))-len(pending),
                'previous_proposals_unchanged':True,
                'pending_groups':len(pending),
                'candidate_pairs_with_layout_agreement':pair_count,
                'global_scenario_assigned':sum(x['global_scenario_rva'] is not None for x in results),
                'strong_context_leads':counts['GLOBAL_CONTEXT_LEAD_REVIEW'],
                'ambiguous':counts['GLOBAL_AMBIGUOUS_REVIEW'],
                'excluded_sections':sorted(excluded),
                'locked_target_collisions':sum(len(v)>1 for v in locked.values()),
                'decision_counts':dict(counts),
                'assignment_objective':round(optimum/1000,3)},
            'items':results,
            'warning':('The global solution is a DIAGNOSTIC collision-free scenario '
                       'over the RETAINED candidate list, not ground truth. '
                       'Pairs of unresolved functions do not verify each other. '
                       'No previously proposed RVA or TOML is changed.')}


def write_review(out,payload):
    out=report_root(out);out.mkdir(parents=True,exist_ok=True)
    atomic_json(out/'global_consistency_review.json',payload)
    summary_keys=['source_rva','sections','names','old_decision','decision',
                  'global_scenario_rva','global_margin','candidate_count',
                  'candidates_evaluated','local_anchor_count','warnings']
    with (out/'global_consistency_summary.csv').open('w',encoding='utf-8-sig',newline='') as fp:
        w=csv.DictWriter(fp,fieldnames=summary_keys);w.writeheader()
        for x in payload['items']:
            row={k:x.get(k,'') for k in summary_keys}
            for k in ('sections','names','warnings'):row[k]=';'.join(row[k] or [])
            w.writerow(row)
    columns=['source_rva','names','candidate_rva','rank','joint_score','global_score',
             'anchor_votes','anchor_left','anchor_right','layout_bonus',
             'pair_bonus','pair_layout_count','pair_layout_unique',
             'anchor_matched','rare_strings','baseline_target_collision','chosen_in_scenario']
    with (out/'global_consistency_candidates.csv').open('w',encoding='utf-8-sig',newline='') as fp:
        w=csv.DictWriter(fp,fieldnames=columns);w.writeheader()
        for x in payload['items']:
            for i,c in enumerate(x['top_candidates'],1):
                row={'source_rva':x['source_rva'],'names':';'.join(x['names']),
                     'candidate_rva':c['rva'],'rank':i,'joint_score':c.get('score'),
                     'global_score':c['global_score'],'anchor_votes':c['anchor_votes'],
                     'anchor_left':c['anchor_left'],'anchor_right':c['anchor_right'],
                     'layout_bonus':c['layout_bonus'],'pair_bonus':c['pair_bonus'],
                     'pair_layout_count':len(c['pair_layout']),
                     'pair_layout_unique':sum(v['pair_is_unique_among_retained'] for v in c['pair_layout']),
                     'anchor_matched':c.get('anchor_matched'),'rare_strings':c.get('rare_strings'),
                     'baseline_target_collision':c['baseline_target_collision'],
                     'chosen_in_scenario':c['rva']==x['global_scenario_rva']}
                w.writerow(row)
    return {'status':'ok',**payload['summary'],
            'files':['global_consistency_review.json','global_consistency_summary.csv',
                     'global_consistency_candidates.csv']}


def run_global_consistency(joint,adaptive,out,locations=None,progress=print):
    result=evaluate(joint,adaptive,locations)
    stats=write_review(out,result)
    progress('Global consistency: {} unresolved groups; {} contextual leads; {} ambiguous.'.format(
        stats['pending_groups'],stats['strong_context_leads'],stats['ambiguous']))
    return stats
