"""v0.10.5: conservative graph/context recovery for heavily rearranged binaries.

The entire function inventory is searched when BSim/VT/sig return NO candidates.
A result here is *only a ranked inspection lead*, never automatic ground truth
or a TOML export proposal. Function caller/callee relationships are evaluated
against independent stable *source locations* rather than function names.
"""
from app.core.analysis_control import measured
import csv
import json
from collections import Counter, defaultdict
from pathlib import Path
from app.reports.report_layout import report_root

from app.core.cache_engine import atomic_json

SCHEMA='dll_analyzer_structural_recovery_v1'
MAX_DISPLAY=40
MAX_SCAN=300000


def ri(value):
    if isinstance(value, int) and not isinstance(value, bool):
        return value
    if isinstance(value, str):
        try: return int(value, 0)
        except ValueError: pass
    return None


def hx(value):
    return '0x%X' % value


def _calls(row):
    return {n for v in (row.get('direct_call_targets') or []) if (n:=ri(v)) is not None}


def _strings(row):
    return {v for v in (row.get('string_reference_tokens') or []) if isinstance(v,str) and v.startswith('S:')}


def _shape(a,b):
    """Aggregate structural likeness, not a proof of matching semantics."""
    ratios=[]
    for name in ('body_bytes','instruction_count','call_instructions',
                 'branch_instructions','terminal_instructions','cfg_blocks','cfg_edges'):
        x,y=a.get(name),b.get(name)
        if not isinstance(x,int) or not isinstance(y,int) or x<0 or y<0:
            continue
        ratios.append(1.0 if x==y==0 else min(x,y)/max(x,y) if max(x,y) else 0.0)
    return round(sum(ratios)/len(ratios),4) if ratios else None


def _hmatch(a,b,key):
    va,vb=a.get(key),b.get(key)
    return (isinstance(va,str) and len(va)==64 and va==vb)


def _safe_anchors(adaptive,locations=None):
    """Use only stable two-sided local proposals, not weak cross-method picks.

    Exclude suspected/interior source locations and aliases that disagree.
    """
    suspicious={x['section'] for x in (locations or {}).get('items', [])
                if x.get('interpretation') in ('SUSPECTED_INTERIOR','INSIDE_FUNCTION')}
    pairs=defaultdict(set)
    for x in adaptive.get('items', []):
        if x['section'] in suspicious or x.get('decision') != 'EXISTING_LOCAL_REVIEW':
            continue
        s,t=ri(x.get('reference_rva')),ri(x.get('preferred_rva'))
        if s is not None and t is not None:
            pairs[s].add(t)
    good={s:next(iter(ts)) for s,ts in pairs.items() if len(ts)==1}
    reverse=Counter(good.values())
    return {s:t for s,t in good.items() if reverse[t]==1}


def _candidate(a,b,src_rva,dst_rva,anchors,known_by_rva,target_by_rva,callers,rare_freq):
    source_calls=_calls(a)
    target_calls=_calls(b)
    outgoing=[s for s in anchors if s in source_calls and s != src_rva]
    out_matches=[s for s in outgoing if anchors[s] in target_calls]
    incoming=[s for s in callers.get(src_rva,()) if s in anchors and s != src_rva]
    in_matches=[s for s in incoming if dst_rva in _calls(target_by_rva.get(anchors[s], {}))]
    matched=set(out_matches)|set(in_matches)
    tested=set(outgoing)|set(incoming)
    shared=_strings(a)&_strings(b)
    rare=sorted(t for t in shared if rare_freq[t] <= 8)
    semantic=_hmatch(a,b,'semantic_sha256')
    normalized=_hmatch(a,b,'normalized_sha256')
    mnemonic=_hmatch(a,b,'mnemonic_sha256')
    shape=_shape(a,b)
    # Strong shared graphs, rare string references, or whole-function hashes
    # remain separate signals. Do not call these independent probabilities.
    score=(9 if semantic else 0)+(7 if normalized else 0)+(3 if mnemonic else 0) + \
          6*len(matched)+5*min(3,len(rare))+(3*shape if shape is not None else 0)
    if tested and len(matched)<len(tested):
        score-=min(5,len(tested)-len(matched))
    return {'target_rva':hx(dst_rva),'score':round(score,3),
            'semantic_match':semantic,'normalized_match':normalized,
            'mnemonic_match':mnemonic,'shape_similarity':shape,
            'matched_graph_anchors':len(matched),'tested_graph_anchors':len(tested),
            'matched_outgoing':len(out_matches),'matched_incoming':len(in_matches),
            'rare_shared_strings':len(rare),
            'supports':{'graph_anchor_source_rvas':[hx(v) for v in sorted(matched)],
                        'rare_string_token_sha256':rare[:5]}}


def evaluate(matching, adaptive, known_inventory, target_inventory, locations=None):
    known={ri(x.get('rva')):x for x in known_inventory if ri(x.get('rva')) is not None}
    target={ri(x.get('rva')):x for x in target_inventory if ri(x.get('rva')) is not None}
    if len(target)>MAX_SCAN: raise ValueError('Target inventory exceeds safe scan limit')
    anchors=_safe_anchors(adaptive,locations)
    callers=defaultdict(set)
    for source,row in known.items():
        for callee in _calls(row):callers[callee].add(source)
    rare_freq=Counter(token for row in target.values() for token in _strings(row))
    matching_map={x['section']:x for x in matching.get('items',[])}
    results=[]
    for record in measured(adaptive.get('items',[]), 'Структурное восстановление'):
        if record.get('preferred_rva'):
            continue
        section=record['section']
        m=matching_map.get(section, {})
        src_rva=ri(record['reference_rva'])
        source=known.get(src_rva)
        if source is None:
            results.append({'section':section,'name':record['name'],
                'source_rva':record['reference_rva'],'decision':'SOURCE_NOT_IN_INVENTORY',
                'initial_candidates':record['candidate_count'],'candidate_count':0,'candidates':[]})
            continue
        old_candidates={ri(x.get('target_function_rva')) for x in m.get('matching_candidates',[])}
        old_candidates.discard(None)
        source_strings=_strings(source)
        if old_candidates:
            targets=[(t,target[t]) for t in sorted(old_candidates) if t in target]
        else:
            # Scan the full inventory and display *possible* discoveries. No
            # strict distance requirement: a function can be relocated far away.
            # De-duplicate by RVA before ranking; cap only output, never search.
            targets=list(target.items())
        candidates=[]
        for t,body in targets:
            c=_candidate(source,body,src_rva,t,anchors,known,target,callers,rare_freq)
            # With no original candidates, do not flood output with identical
            # shape-only functions. Require one distinguishing code/context
            # feature. This intentionally may return no results.
            strong=(c['semantic_match'] or c['normalized_match'] or
                    c['matched_graph_anchors']>=1 or c['rare_shared_strings']>=1)
            if not old_candidates and not strong:
                continue
            candidates.append(c)
        candidates.sort(key=lambda x:(-x['score'],-x['matched_graph_anchors'],
                                       -x['rare_shared_strings'],ri(x['target_rva'])))
        top=candidates[0] if candidates else None
        second=candidates[1] if len(candidates)>1 else None
        # A two-anchor agreement, *plus* distinguishing code or strings,
        # is a useful review lead. Never a confirmed or exportable match.
        lead=bool(top and top['matched_graph_anchors']>=2 and
                  (top['semantic_match'] or top['normalized_match'] or top['rare_shared_strings'])
                  and (second is None or top['score']-second['score']>=5))
        decision=('GRAPH_CONTEXT_REVIEW' if lead else 'ALTERNATIVES_FOUND' if candidates
                  else 'NO_DISTINGUISHING_CANDIDATES')
        results.append({'section':section,'name':record['name'],
                        'source_rva':record['reference_rva'],
                        'decision':decision,'initial_candidates':len(old_candidates),
                        'candidate_count':len(candidates),
                        'candidate_limit_hit':len(candidates)>MAX_DISPLAY,
                        'best_rva':top['target_rva'] if top else None,
                        'best_score':top['score'] if top else None,
                        'candidates':candidates[:MAX_DISPLAY]})
    return {'schema':SCHEMA,'pair_identity':matching.get('pair_identity'),
            'summary':{'pending_entries':len(results),'graph_context_leads':sum(
                    x['decision']=='GRAPH_CONTEXT_REVIEW' for x in results),
                    'zero_candidate_entries':sum(x['initial_candidates']==0 for x in results),
                    'discoveries_in_zero_candidate_entries':sum(x['initial_candidates']==0 and
                           x['candidate_count']>0 for x in results),
                    'anchors_used':len(anchors),'decision_counts':dict(Counter(x['decision'] for x in results))},
            'items':results,
            'warning':('Ranked inspection leads ONLY. No TOML export and no assertion of '
                       'function equivalence. The source anchors are provisional VT-based matches.')}


def write_review(out,payload):
    out=report_root(out);out.mkdir(parents=True,exist_ok=True)
    atomic_json(out/'structural_recovery_review.json',payload)
    with (out/'structural_recovery_summary.csv').open('w',encoding='utf-8-sig',newline='') as fp:
        fields=['section','name','source_rva','decision','initial_candidates','candidate_count',
                'candidate_limit_hit','best_rva','best_score']
        writer=csv.DictWriter(fp,fieldnames=fields);writer.writeheader()
        writer.writerows({k:x.get(k) for k in fields} for x in payload['items'])
    with (out/'structural_recovery_candidates.csv').open('w',encoding='utf-8-sig',newline='') as fp:
        fields=['section','name','source_rva','target_rva','score','semantic_match',
                'normalized_match','mnemonic_match','shape_similarity','matched_graph_anchors',
                'tested_graph_anchors','matched_outgoing','matched_incoming','rare_shared_strings']
        writer=csv.DictWriter(fp,fieldnames=fields);writer.writeheader()
        for x in payload['items']:
            for c in x['candidates']:
                writer.writerow({**{k:c.get(k) for k in fields},
                                 **{k:x.get(k) for k in ('section','name','source_rva')}})
    return {'status':'ok',**payload['summary'],
            'files':['structural_recovery_review.json','structural_recovery_summary.csv',
                     'structural_recovery_candidates.csv']}


def run_structural_recovery(matching,adaptive,known_inventory,target_inventory,out,
                            locations=None,progress=print):
    result=evaluate(matching,adaptive,known_inventory,target_inventory,locations)
    stats=write_review(out,result)
    progress('Structural recovery: {} pending, {} graph-supported leads, {} zero-candidate discoveries'.format(
        stats['pending_entries'],stats['graph_context_leads'],stats['discoveries_in_zero_candidate_entries']))
    return stats
