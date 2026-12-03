"""v0.12.1 — evidence-aware, wrapper-aware RVA adjudication.

This is NOT a proof of source-level semantic equivalence.  It compares every
observed rival, keeps uncertainty explicit, asks for selective Ghidra recovery
of genuinely truncated features, and never modifies an input TOML.
"""
from collections import Counter
from pathlib import Path
from app.reports.report_layout import report_root
import csv

from app.core.cache_engine import atomic_json
from app.analysis.structural_recovery import hx, ri, _shape
from app.analysis.automatic_recovery import (_index, _groups, _baseline_anchors, _sources,
    _evaluate_candidate, _pool_for_group, discover, _validate_reports, _strings)
from app.analysis.rva_challenge import anchor_audit, _candidate_features

SCHEMA = 'dll_analyzer_evidence_resolution_v120_v1'


def _table_evidence(reports):
    """Map candidate to positional proof, preserving the shared table pair ID.

    Other candidates in the same table family are not independent evidence.
    """
    answer={}
    items=(reports.get('table_crossvalidation_review.json') or {}).get('items') or []
    for item in items:
        src=ri(item.get('source_rva'))
        if src is None:continue
        for cand in item.get('candidates',[]):
            r=ri(cand.get('target_rva'))
            if r is None:continue
            pair=cand.get('best_pair') or {}
            train=pair.get('training') or {}; hold=pair.get('heldout') or {}
            status=bool(cand.get('complete') and pair.get('same_center_index') is True
                  and train.get('match',0)>=10 and hold.get('match',0)>=4
                  and train.get('conflict',0)==0 and hold.get('conflict',0)==0)
            key=(src,r)
            new={'qualified':status,'train_matches':train.get('match',0),
                 'holdout_matches':hold.get('match',0),
                 'holdout_unmapped':hold.get('unmapped',0),
                 'same_center_index':pair.get('same_center_index'),
                 'source_table':pair.get('source_run_start_rva'),
                 'target_table':pair.get('target_run_start_rva'),
                 'status':item.get('status')}
            if key not in answer or new['train_matches']>answer[key]['train_matches']:
                answer[key]=new
    return answer


def _decision_rival(leader, rival):
    """Classify comparability, never equating short code with a false RVA.

    An explicitly audited terminal no-transfer stub is *context-disfavored*
    only relative to a substantially more complex and independently supported
    leader. This is a guarded hypothesis, not a semantic proof.
    """
    if 'MISSING_INVENTORY_ROW' in rival['warnings']:
        return 'UNKNOWN_MISSING_INVENTORY'
    if 'TRUNCATED_FEATURES' in rival['warnings']:
        return 'UNKNOWN_TRUNCATED_FEATURES'
    if 'REFERENCE_CAPTURE_ERROR' in rival['warnings'] or 'CFG_CAPTURE_ERROR' in rival['warnings']:
        return 'UNKNOWN_CAPTURE_ERROR'
    if 'FUNCTION_TOO_SMALL' in rival['warnings']:
        wrapper = rival.get('short_wrapper') or {}
        kind = wrapper.get('kind')
        if kind == 'PURE_DIRECT_JUMP':
            # A true target entrypoint may intentionally be a jump thunk.
            if (wrapper.get('chain_complete') is True and
                wrapper.get('endpoint_rva') == leader.get('rva')):
                return 'WRAPPER_ALIASES_LEADER_POSSIBLE_ENTRY'
            return 'UNKNOWN_SHORT_DIRECT_JUMP_WRAPPER'
        if kind == 'TERMINAL_NO_TRANSFER' and wrapper.get('complete') is True:
            leader_strong = (leader.get('code_match') == 'UNIQUE_BYTES' or
               (leader.get('graph_matched_count',0) >= 2 and leader.get('rare_count',0) >= 2))
            # We do not reject a short optimized equivalent merely because
            # its CFG is small.  Require a highly asymmetric, multi-family
            # context before classing a terminal stub as a weak *rival*.
            if (leader_strong and leader.get('shape_similarity') is not None
                and leader['shape_similarity'] >= .70
                and rival.get('shape_similarity') is not None
                and rival['shape_similarity'] <= .20
                and not rival.get('code_match')
                and not rival.get('graph_matched_count')
                and not rival.get('rare_count')
                and not (rival.get('table') or {}).get('qualified')):
                return 'SHORT_TERMINAL_CONTEXT_DISFAVORED'
            return 'UNKNOWN_SHORT_TERMINAL_POSSIBLE_OPTIMIZATION'
        if kind == 'INDIRECT_TRANSFER':
            return 'UNKNOWN_SHORT_INDIRECT_TRANSFER'
        if kind == 'DIRECT_JUMP_WITH_SETUP':
            return 'UNKNOWN_SHORT_JUMP_CHANGES_ARGUMENTS'
        return 'UNKNOWN_SHORT_FUNCTION_OR_WRAPPER' 
    if any(w in rival['warnings'] for w in ('INCOMPLETE_TARGET_CALLER',)):
        return 'UNKNOWN_CALLER_FEATURES'
    if not rival['complete']:
        return 'UNKNOWN_OTHER_INCOMPLETE'
    if rival['graph_conflict_sources']:
        return 'GRAPH_CONFLICT_WITH_TRUSTED_ANCHOR'
    code_strength={None:0,'UNIQUE_NORMALIZED':1,'UNIQUE_SEMANTIC':2,'UNIQUE_BYTES':3}
    if (rival['code_match'] and code_strength.get(rival['code_match'],0) >=
            code_strength.get(leader['code_match'],0)):
        return 'COMPARABLE_OR_STRONGER_CODE_RIVAL'
    if rival['table']['qualified'] and not leader['table']['qualified']:
        return 'TABLE_SUPPORTED_RIVAL'
    a=leader['graph_matched_count']; b=rival['graph_matched_count']
    c=leader['rare_count']; d=rival['rare_count']
    ls=leader['shape_similarity'];rs=rival['shape_similarity']
    lt=leader['table']['qualified'];rt=rival['table']['qualified']
    # Comparable means same-or-better independent support AND comparable shape.
    if b>=a and d>=c and (not lt or rt) and (ls is None or rs is None or rs>=max(.55,ls-.15)):
        return 'COMPETING_COMPARABLE_EVIDENCE'
    if ls is not None and rs is not None and ls>=.85 and rs<=.25 and not rival['code_match'] and not rt:
        return 'LARGE_SHAPE_DISAGREEMENT_WEAK_RIVAL'
    if a>b or c>d or (lt and not rt):
        return 'LESS_SUPPORT_THAN_LEADER'
    return 'NOT_DISTINGUISHED'


def _evidence_row(src, cand, known, target, usable, anchors, table, wrappers=None):
    dst=ri(cand['rva'])
    f=_candidate_features(src,dst,known,target,usable,anchors)
    a=known['rva'].get(src);b=target['rva'].get(dst)
    shape=_shape(a,b) if a and b else None
    f['shape_similarity']=round(shape,5) if shape is not None else None
    f['rare_count']=len(f['rare_shared_tokens'])
    f['graph_matched_count']=len(f['graph_matched_sources'])
    f['graph_conflict_count']=len(f['graph_conflict_sources'])
    f['score']=cand['score']
    f['table']=table.get((src,dst),{'qualified':False,'train_matches':0,'holdout_matches':0,
                                     'source_table':None,'target_table':None})
    f['target_instruction_count']=(b or {}).get('instruction_count')
    f['target_is_thunk']=(b or {}).get('is_thunk')
    f['short_wrapper']=(wrappers or {}).get(dst)
    # A cached record is never a fingerprint of source/target equivalence.
    for row in (a,b):
        if row and row.get('reference_features_status') == 'ERROR':
            if 'REFERENCE_CAPTURE_ERROR' not in f['warnings']:
                f['warnings'].append('REFERENCE_CAPTURE_ERROR')
            f['complete']=False
        if row and row.get('cfg_status') == 'ERROR':
            if 'CFG_CAPTURE_ERROR' not in f['warnings']:
                f['warnings'].append('CFG_CAPTURE_ERROR')
            f['complete']=False
    # Distinguish incomplete capture from a genuinely short function.
    f['target_direct_calls']=(b or {}).get('direct_call_targets') if f['target_instruction_count'] is not None and f['target_instruction_count']<8 else None
    return f



def _hard_negative_controls(known, target, usable, max_controls=40, rivals_per_source=8):
    """Hard decoys are discovered WITHOUT the tested source's old candidates.

    Uses provisional source anchors as controls, not ground-truth labels.
    Search from the whole target inventory indexes; sort difficult impostors by
    score and shape. An impostor satisfying the strong evidence gate is a
    safety warning, never a measured 'false positive rate'.
    """
    items=[]; tested=0; dangerous=0; scarce=0
    for src,reference in sorted(usable.items())[:max_controls]:
        anchors={s:d for s,d in usable.items() if s!=src}
        discoveries,coverage=discover(src,known,target,anchors)
        pool={r:{'origins':{'CONTROL_INVENTORY'},'matching':None,
                 'joint':None,'table_lead':False} for r in discoveries}
        a=known['rva'].get(src)
        if reference not in target['rva'] or a is None:
            scarce+=1;continue
        ranking=sorted((_evaluate_candidate(src,dst,meta,known,target,anchors)
                        for dst,meta in pool.items()),
            key=lambda c:(-c['score'],ri(c['rva'])))
        reference_candidate=next((x for x in ranking if ri(x['rva'])==reference),None)
        reference_score=reference_candidate['score'] if reference_candidate else None
        others=[x for x in ranking if ri(x['rva'])!=reference]
        # These are difficult *discovered* decoys, not arbitrarily swapped RVA.
        for c in others[:rivals_per_source]:
            features=_candidate_features(src,ri(c['rva']),known,target,anchors,anchors)
            shape=_shape(a,target['rva'].get(ri(c['rva'])))
            strong=bool(features['complete'] and not features['graph_conflict_sources'] and
                  (features['code_match']=='UNIQUE_BYTES' or
                   (len(features['graph_matched_sources'])>=2 and
                    len(features['rare_shared_tokens'])>=2 and
                    shape is not None and shape>=.7)))
            near=(reference_score is not None and c['score']>=reference_score-4)
            if strong:dangerous+=1
            tested+=1
            items.append({'source_rva':hx(src),'withheld_provisional_rva':hx(reference),
                'difficult_decoy_rva':c['rva'],'decoy_score':c['score'],
                'reference_score':reference_score,
                'near_reference_score':near,
                'code_match':features['code_match'],
                'shared_rare_tokens':len(features['rare_shared_tokens']),
                'matched_graph_anchors':len(features['graph_matched_sources']),
                'shape_similarity':round(shape,5) if shape is not None else None,
                'passes_strong_evidence_gate':strong,
                'search_complete':coverage.get('status')=='COMPLETE'})
    return {'mode':'HARD_INVENTORY_DECOYS_WITH_WITHHELD_PROVISIONAL_REFERENCE',
            'tested':tested,'dangerous_decoys':dangerous,'insufficient_controls':scarce,
            'items':items,'warning':('Provisional RVA is not independent truth. Decoys are nearest '
             'inventory-retrieved rivals, not independently labeled wrong; this is a '
             'stress test, not empirical false-positive accuracy.')}


def evaluate_resolution(reports, known_rows, target_rows, base_result, challenge_result, short_wrappers=None):
    """Run a full-rival, multi-family adjudication over SHA-validated inventories."""
    _validate_reports(reports)
    if known_rows is None or target_rows is None:
        return {'schema':SCHEMA,'pair_identity':base_result['pair_identity'],
          'inventory_mode':'UNAVAILABLE','summary':{'pending_groups':len([x for x in base_result.get('items',[]) if x.get('decision')!='BASELINE_PRESERVED_PROVISIONAL']),'guarded_proposals':0,
                'focused_target_rvas':0,'total_competitors':0},
          'items':[],'competitors':[],'focused_requests':{'known':[],'target':[]},
          'warning':'No complete inventories. Never accept RVA from report-only evidence.'}
    known=_index(known_rows);target=_index(target_rows)
    groups,_=_groups(reports['adaptive_review.json'])
    anchors=_baseline_anchors(groups,reports)
    usable,_=anchor_audit(anchors,known,target)
    reserved=set(anchors.values())
    table=_table_evidence(reports)
    sources=_sources(reports)
    items=[];competitors=[];needed_source=set();needed_target=set()
    old={ri(x['source_rva']):x for x in challenge_result.get('items',[])}
    hard_negatives=_hard_negative_controls(known,target,usable)
    for src,g in sorted(groups.items()):
        if g['baseline_rva'] is not None and not g['baseline_ambiguous']:continue
        discovered, coverage=discover(src,known,target,anchors)
        pool=_pool_for_group(g,sources,target,discovered)
        ranked=sorted((_evaluate_candidate(src,dst,meta,known,target,anchors)
                       for dst,meta in pool.items()),
            key=lambda c:(-c['score'],0 if ri(c['rva'])==g.get('legacy_best_rva') else 1,ri(c['rva'])))
        evidence=[_evidence_row(src,c,known,target,usable,anchors,table,short_wrappers) for c in ranked]
        lead=evidence[0] if evidence else None
        rival_counts=Counter()
        for rank,r in enumerate(evidence):
            reason='LEADER' if rank==0 else _decision_rival(lead,r)
            r['rank']=rank+1;r['comparison']=reason
            row_copy={k:r.get(k) for k in ('rva','rank','score','code_match','complete',
                 'warnings','shape_similarity','rare_count','graph_matched_count',
                 'graph_conflict_count','target_instruction_count','target_is_thunk','comparison')}
            wrapper=(r.get('short_wrapper') or {})
            row_copy['wrapper_kind']=wrapper.get('kind')
            row_copy['wrapper_endpoint']=wrapper.get('endpoint_rva')
            row_copy['wrapper_path_status']=wrapper.get('path_status')
            row_copy.update({'source_rva':hx(src),'table_qualified':r['table']['qualified'],
                 'table_train':r['table']['train_matches'],'table_heldout':r['table']['holdout_matches']})
            competitors.append(row_copy)
            if rank:rival_counts[reason]+=1
            if any(w in r['warnings'] for w in ('TRUNCATED_FEATURES','REFERENCE_CAPTURE_ERROR','CFG_CAPTURE_ERROR')) and ri(r['rva']) in target['rva']:
                needed_target.add(ri(r['rva']))
        src_row=known['rva'].get(src)
        if src_row and (src_row.get('reference_features_truncated') or src_row.get('direct_call_targets_truncated')
                        or src_row.get('reference_features_status')=='ERROR' or src_row.get('cfg_status')=='ERROR'):
            needed_source.add(src)
        count_unknown=sum(n for key,n in rival_counts.items() if key.startswith('UNKNOWN_'))
        count_competing=sum(n for key,n in rival_counts.items() if key in
            ('COMPARABLE_OR_STRONGER_CODE_RIVAL','TABLE_SUPPORTED_RIVAL',
             'COMPETING_COMPARABLE_EVIDENCE','NOT_DISTINGUISHED',
             'WRAPPER_ALIASES_LEADER_POSSIBLE_ENTRY'))
        margin=(ranked[0]['score']-ranked[1]['score']) if len(ranked)>1 else None
        prior=old.get(src) or {}
        decision='INSUFFICIENT_EVIDENCE'
        reason=''; code=lead['code_match'] if lead else None
        if not lead:
            decision='NO_CANDIDATES';reason='No candidate after complete inventory scan'
        elif g['baseline_ambiguous']:
            decision='ALIAS_CONFLICT';reason='Multiple TOML aliases disagree'
        elif coverage.get('status')!='COMPLETE':
            decision='INCOMPLETE_DISCOVERY';reason='Candidate discovery not exhaustive within configured limits'
        elif not lead['complete']:
            decision='LEADER_FEATURES_INCOMPLETE';reason=','.join(lead['warnings'])
        elif ri(lead['rva']) in reserved:
            decision='BASELINE_COLLISION';reason='Target RVA claimed by another provisional source'
        elif lead['graph_conflict_sources']:
            decision='GRAPH_CONTRADICTION';reason='A trusted fingerprint-based call link contradicts leader'
        elif count_unknown:
            decision=('NEEDS_FOCUSED_GHIDRA' if (rival_counts['UNKNOWN_TRUNCATED_FEATURES'] or rival_counts['UNKNOWN_CAPTURE_ERROR'])
                      else 'UNRESOLVED_INCOMPLETE_RIVALS')
            reason='Some competitors lack comparable features; no silent exclusion'
        elif count_competing or (margin is not None and margin<4):
            decision='GENUINELY_AMBIGUOUS'
            reason='Comparable competitor, uncertain table identity, or insufficient scoring margin'
        else:
            # Guarded hypotheses require distinct evidence kinds.  A shared
            # positional table alone is never counted as multiple witnesses.
            robust_code=code=='UNIQUE_BYTES' and (margin is None or margin>=12)
            robust_graph=(lead['graph_matched_count']>=2 and lead['rare_count']>=2 and
                          (margin is None or margin>=8) and
                          lead['shape_similarity'] is not None and lead['shape_similarity']>=.7)
            robust_semantic=(code=='UNIQUE_SEMANTIC' and lead['table']['qualified'] and
                             (margin is None or margin>=12) and
                             lead['shape_similarity'] is not None and lead['shape_similarity']>=.85)
            if robust_code or robust_graph or robust_semantic:
                decision='GUARDED_AUTO_HYPOTHESIS'
                reason=('Distinctive code+position' if robust_semantic else
                        'Globally unique machine bytes' if robust_code else
                        'At least two code/data-anchored calls and two rare strings')
            else:
                decision='PROMISING_NOT_VALIDATED'
                reason='No independently discriminative combination meets the conservative gate'
        # Blind and adversarial controls are required before any promotion.
        controls=challenge_result.get('blind_controls') or {}
        swaps=challenge_result.get('synthetic_swap_controls') or {}
        if decision=='GUARDED_AUTO_HYPOTHESIS' and (controls.get('disagreements',0)>0 or
              swaps.get('strong_gate_hits',0)>0 or hard_negatives['dangerous_decoys']>0):
            decision='CONTROL_VETO';reason='Provisional blind or negative-stress control disagreed'
        row={'source_rva':hx(src),'names':g['names'],'sections':g['sections'],
             'best_rva':lead['rva'] if lead else None,
             'previous_challenge_decision':prior.get('decision'),
             'decision':decision,'reason':reason,'candidate_count':len(evidence),
             'candidate_search':coverage,'score_margin':round(margin,3) if margin is not None else None,
             'leader':lead,'rival_reasons':dict(rival_counts),'unknown_rivals':count_unknown,
             'comparably_competing_rivals':count_competing,
             'focused_target_requests':sorted(hx(ri(r['rva'])) for r in evidence[1:]
                 if 'TRUNCATED_FEATURES' in r['warnings']),
             'selected_for_review_only':decision=='GUARDED_AUTO_HYPOTHESIS'}
        items.append(row)
    # Collisions among all newly guarded proposals must be rejected; aliases
    # are already grouped by source RVA and are allowed to share one target.
    selected=Counter(r['best_rva'] for r in items if r['selected_for_review_only'])
    for r in items:
        if r['selected_for_review_only'] and selected[r['best_rva']]>1:
            r['decision']='CROSS_SOURCE_COLLISION';r['selected_for_review_only']=False
            r['reason']='Different source RVA groups claim the same target RVA'
    counts=Counter(i['decision'] for i in items)
    return {'schema':SCHEMA,'pair_identity':base_result['pair_identity'],
      'inventory_mode':'FULL_INVENTORY_VERIFIED','summary':{'pending_groups':len(items),
         'total_competitors':len(competitors),'guarded_proposals':counts['GUARDED_AUTO_HYPOTHESIS'],
         'decision_counts':dict(counts),'focused_target_rvas':len(needed_target),
         'focused_known_rvas':len(needed_source),
         'short_wrapper_records_used':len(short_wrappers or {}),
         'hard_negative_decoys_tested':hard_negatives['tested'],
         'dangerous_hard_negative_decoys':hard_negatives['dangerous_decoys'],
         'previous_guarded':challenge_result.get('summary',{}).get('guarded_auto_selections',0),
         'all_candidates_evaluated':len(competitors)},
      'items':items,'competitors':competitors,'hard_negative_controls':hard_negatives,
      'focused_requests':{'known':[hx(x) for x in sorted(needed_source)],
                          'target':[hx(x) for x in sorted(needed_target)]},
      'controls':{'blind':{'tested':(challenge_result.get('blind_controls') or {}).get('tested',0),
                          'disagreements':(challenge_result.get('blind_controls') or {}).get('disagreements',0)},
                  'swapped':{'tested':(challenge_result.get('synthetic_swap_controls') or {}).get('tested',0),
                             'strong_gate_hits':(challenge_result.get('synthetic_swap_controls') or {}).get('strong_gate_hits',0)}},
      'warning':('GUARDED_AUTO_HYPOTHESIS is an automatic code/context hypothesis, NOT verified '
                 'function identity. Short-function rivals and truncated evidence are never silently dismissed. '
                 'No automatic TOML writing, no manual RVA decisions, Dispatch excluded.')}


def _csv(path,fields,items):
    with Path(path).open('w',encoding='utf-8-sig',newline='') as f:
        writer=csv.DictWriter(f,fieldnames=fields,extrasaction='ignore');writer.writeheader()
        writer.writerows(items)


def write_resolution_reports(out,report):
    out=report_root(out);out.mkdir(parents=True,exist_ok=True)
    atomic_json(out/'evidence_resolution_review.json',report)
    summary=[]
    for i in report['items']:
        summary.append({'source_rva':i['source_rva'],'names':'; '.join(i['names']),
           'best_rva':i['best_rva'],'decision':i['decision'],'reason':i['reason'],
           'candidate_count':i['candidate_count'],'margin':i['score_margin'],
           'unknown_rivals':i['unknown_rivals'],
           'competing_rivals':i['comparably_competing_rivals'],
           'previous_decision':i['previous_challenge_decision']})
    _csv(out/'evidence_resolution_summary.csv',
         ['source_rva','names','best_rva','decision','reason','candidate_count','margin',
          'unknown_rivals','competing_rivals','previous_decision'],summary)
    rows=[]
    for r in report['competitors']:
        c=dict(r);c['warnings']='; '.join(c.get('warnings') or [])
        rows.append(c)
    _csv(out/'evidence_resolution_all_rivals.csv',
         ['source_rva','rva','rank','score','comparison','complete','code_match',
          'shape_similarity','rare_count','graph_matched_count','graph_conflict_count',
          'table_qualified','table_train','table_heldout','target_instruction_count',
          'target_is_thunk','wrapper_kind','wrapper_endpoint','wrapper_path_status','warnings'],rows)
    requests=[{'role':role,'rva':rva} for role,items in report['focused_requests'].items()
              for rva in items]
    _csv(out/'evidence_resolution_focused_requests.csv',['role','rva'],requests)
    _csv(out/'evidence_resolution_hard_negatives.csv',
         ['source_rva','withheld_provisional_rva','difficult_decoy_rva','decoy_score',
          'reference_score','near_reference_score','code_match','shared_rare_tokens',
          'matched_graph_anchors','shape_similarity','passes_strong_evidence_gate',
          'search_complete'],report.get('hard_negative_controls',{}).get('items',[]))
    return ['evidence_resolution_review.json','evidence_resolution_summary.csv',
            'evidence_resolution_all_rivals.csv','evidence_resolution_focused_requests.csv',
            'evidence_resolution_hard_negatives.csv']
