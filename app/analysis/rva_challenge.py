"""v0.11.1: evidence-level rival challenges and inventory-only masked controls.

This is a second-stage conservative *automatic* verifier for selected RVAs.
There is no human approval and no TOML writing. Every challenge considers all
observed rivals, not only the first 40 in automatic_recovery_review.json.

A cryptographically identical function is strong machine evidence, not formal
semantic equivalence. Baseline anchors remain provisional, even when their
fingerprints validate uniquely across these two binaries.
"""
from collections import Counter
from pathlib import Path
from app.reports.report_layout import report_root
import csv
import json

from app.core.cache_engine import atomic_json
from app.analysis.structural_recovery import hx, ri, _shape
from app.analysis.automatic_recovery import (_index, _groups, _sources, _baseline_anchors,
    _pool_for_group, _evaluate_candidate, discover, _calls, _strings,
    _validate_reports)

SCHEMA = 'dll_analyzer_evidence_challenge_v111_v1'
BLIND_MIN = 12
EPS = 1e-7


def _unique_fingerprint(a, b, known, target, field):
    """Only nontrivial, global one-to-one fingerprint matches qualify."""
    if not a or not b:
        return False
    h = a.get(field)
    if not isinstance(h, str) or len(h) != 64 or h != b.get(field):
        return False
    if min(a.get('instruction_count') or 0, b.get('instruction_count') or 0) < 12:
        return False
    return (len(known['hash'][field].get(h, ())) == 1 and
            len(target['hash'][field].get(h, ())) == 1)


def anchor_audit(anchors, known, target):
    """Derive usable anchors *without looking at any unresolved candidate*.

    Verified means sufficiently distinctive MACHINE EVIDENCE, not independently
    established function identity. Graph support from provisional anchors is
    therefore still identified as dependent in the reports.
    """
    usable = {}
    details = []
    for source, target_rva in sorted(anchors.items()):
        a = (known or {}).get('rva', {}).get(source)
        b = (target or {}).get('rva', {}).get(target_rva)
        reason = 'NOT_FOUND_IN_INVENTORY'
        if a and b:
            if _unique_fingerprint(a, b, known, target, 'byte_sha256'):
                reason = 'GLOBAL_UNIQUE_MACHINE_BYTES'
            elif (_unique_fingerprint(a, b, known, target, 'semantic_sha256') and
                  not a.get('reference_features_truncated') and
                  not b.get('reference_features_truncated') and
                  len(_strings(a) & _strings(b)) >= 2 and
                  (_shape(a,b) or 0) >= .9):
                reason = 'GLOBAL_UNIQUE_SEMANTIC_AND_DATA'
            else:
                reason = 'NO_SUFFICIENTLY_DISTINCTIVE_CROSS_BINARY_EVIDENCE'
        accepted = reason.startswith('GLOBAL_UNIQUE')
        if accepted:
            usable[source] = target_rva
        details.append({'source_rva': hx(source), 'provisional_target_rva': hx(target_rva),
                        'usable_for_graph_challenge': accepted, 'reason': reason})
    return usable, details


def _candidate_features(src, dst, known, target, usable, all_anchors):
    """Actual evidence sets for one candidate; no rank-based pseudo-evidence."""
    a = known['rva'].get(src)
    b = target['rva'].get(dst)
    out = {'rva': hx(dst), 'complete': False, 'code_match': None,
           'rare_shared_tokens': [], 'rare_source_count': 0,
           'graph_matched_sources': [], 'graph_conflict_sources': [],
           'graph_tested_count': 0, 'graph_untrusted_count': 0,
           'warnings': []}
    if not a or not b:
        out['warnings'].append('MISSING_INVENTORY_ROW')
        return out
    if (a.get('reference_features_truncated') or b.get('reference_features_truncated') or
        a.get('direct_call_targets_truncated') or b.get('direct_call_targets_truncated')):
        out['warnings'].append('TRUNCATED_FEATURES')
        return out
    if min(a.get('instruction_count') or 0, b.get('instruction_count') or 0) < 8:
        out['warnings'].append('FUNCTION_TOO_SMALL')
        return out
    out['complete'] = True
    for field, label in [('byte_sha256','UNIQUE_BYTES'),
                         ('semantic_sha256','UNIQUE_SEMANTIC'),
                         ('normalized_sha256','UNIQUE_NORMALIZED')]:
        if _unique_fingerprint(a,b,known,target,field):
            out['code_match'] = label
            break
    candidates = sorted(t for t in _strings(a) & _strings(b) if
                        len(known['strings'].get(t, ())) <= 8 and
                        len(target['strings'].get(t, ())) <= 8)
    out['rare_shared_tokens'] = candidates
    out['rare_source_count'] = len([t for t in _strings(a) if
        len(known['strings'].get(t, ())) <= 8 and len(target['strings'].get(t, ())) <= 8])
    a_out = _calls(a)
    b_out = _calls(b)
    a_callers = known['incoming'].get(src, ())
    checked = set()
    agreed = set()
    contradicted = set()
    for source_anchor, target_anchor in sorted(usable.items()):
        if source_anchor == src:
            continue
        relations = []
        if source_anchor in a_out:
            relations.append(target_anchor in b_out)
        if source_anchor in a_callers:
            t_caller = target['rva'].get(target_anchor)
            if t_caller and not t_caller.get('direct_call_targets_truncated'):
                relations.append(dst in _calls(t_caller))
            else:
                out['warnings'].append('INCOMPLETE_TARGET_CALLER')
        if relations:
            checked.add(source_anchor)
            if all(relations):
                agreed.add(source_anchor)
            else:
                contradicted.add(source_anchor)
    out['graph_matched_sources'] = [hx(x) for x in sorted(agreed)]
    out['graph_conflict_sources'] = [hx(x) for x in sorted(contradicted)]
    out['graph_tested_count'] = len(checked)
    # These provisional anchors must never be described as verified independent ground truth.
    out['graph_untrusted_count'] = len((set(all_anchors) - set(usable)) & (a_out | set(a_callers)))
    out['shape_similarity'] = _shape(a,b)
    return out


def _challenger_candidates(src, group, source_maps, kidx, tidx, anchors):
    discovered, coverage = discover(src, kidx, tidx, anchors)
    pool = _pool_for_group(group, source_maps, tidx, discovered)
    result = sorted((_evaluate_candidate(src, dst, meta, kidx, tidx, anchors)
                     for dst, meta in pool.items()),
                    key=lambda c: (-c['score'],
                       0 if ri(c['rva'])==group.get('legacy_best_rva') else 1,
                       ri(c['rva'])))
    return result, coverage


def _signature(f):
    # A signature is a count of *distinct* referenced anchors and strings.
    # High frequencies from one interface do not count as independent families.
    return (len(f['graph_matched_sources']), len(f['rare_shared_tokens']),
            f.get('code_match'))


def _challenge_one(g, ranked, coverage, known, target, usable, all_anchors, reserved):
    report = {'names': g['names'], 'sections': g['sections'],
              'source_rva': g['source_rva'], 'old_leader_rva':
              hx(g['legacy_best_rva']) if g.get('legacy_best_rva') is not None else None,
              'candidate_count': len(ranked), 'search': coverage,
              'best_rva': ranked[0]['rva'] if ranked else None,
              'decision':'NO_CANDIDATES', 'why': '', 'unique_discriminative':False,
              'leader': None, 'rivals': []}
    if not ranked:
        report['why']='No candidates in exhaustive observed union'
        return report
    src = ri(g['source_rva'])
    feats = [_candidate_features(src, ri(c['rva']), known, target, usable, all_anchors)
             for c in ranked]
    leader = feats[0]
    report['leader'] = leader
    leader_score = ranked[0]['score']
    runner_score = ranked[1]['score'] if len(ranked)>1 else None
    report['score_margin'] = round(leader_score - runner_score, 3) if runner_score is not None else None
    # Every candidate is evaluated (including beyond the first 40), but only
    # expose bounded rows in JSON/CSV to keep results readable.
    report['rivals'] = feats[1:31]
    report['all_rivals_evaluated'] = len(feats)-1
    sig = _signature(leader)
    better_or_equal = [f for f in feats[1:] if
        f['complete'] and
        len(f['graph_matched_sources'])>=sig[0] and
        len(f['rare_shared_tokens'])>=sig[1] and
        (not sig[2] or f.get('code_match'))]
    report['equal_or_stronger_raw_evidence_rivals'] = len(better_or_equal)
    report['unique_discriminative'] = not better_or_equal
    if g.get('baseline_ambiguous'):
        report['decision']='ALIAS_BASELINE_CONFLICT';report['why']='Conflicting baseline proposals at one source RVA'
    elif coverage.get('status') != 'COMPLETE':
        report['decision']='INCOMPLETE_DISCOVERY';report['why']='Candidate retrieval incomplete'
    elif not leader['complete']:
        report['decision']='INCOMPLETE_EVIDENCE';report['why']=','.join(leader['warnings'])
    elif any(not f['complete'] for f in feats[1:]):
        report['decision']='INCOMPLETE_RIVAL_EVIDENCE'
        report['why']='At least one rival lacks complete evidence, and could not be excluded safely'
    elif ri(leader['rva']) in reserved:
        report['decision']='BASELINE_COLLISION';report['why']='Target RVA used by a different baseline source'
    elif runner_score is not None and leader_score-runner_score < 4:
        report['decision']='AMBIGUOUS_RANKING';report['why']='No robust top candidate'
    elif not report['unique_discriminative']:
        report['decision']='CONTESTED_BY_RIVAL';report['why']='Another candidate has equal/stronger evidence counts'
    elif leader['graph_conflict_sources']:
        report['decision']='GRAPH_CONTRADICTION';report['why']='Independent fingerprint-anchored graph links disagree'
    elif leader['code_match']=='UNIQUE_BYTES' and (runner_score is None or leader_score-runner_score>=12):
        report['decision']='GUARDED_AUTO_SELECTION'
        report['why']='Globally unique exact function bytes, full rival check, no contradiction'
    elif (len(leader['graph_matched_sources'])>=2 and
          len(leader['rare_shared_tokens'])>=2 and
          (runner_score is None or leader_score-runner_score>=8)):
        # This is an automatic strong *hypothesis*: anchors are validated using
        # code/data, not a manually provided semantic oracle. No TOML export.
        report['decision']='GUARDED_AUTO_SELECTION'
        report['why']='At least 2 fingerprint-backed graph links plus 2 rare data tokens, distinct from all rivals'
    else:
        report['decision']='PROMISING_BUT_UNPROVEN'
        report['why']='Insufficient distinct independent evidence families'
    return report


def blind_inventory_control(groups, known, target, usable, max_tests=40):
    """Hide ALL old candidates, table leads, scores and reports of tested groups.

    Candidate retrieval is performed only by discover() against full inventories;
    the held source is removed from the anchor map. Not ground-truth accuracy.
    """
    trials=[]
    for src, group in sorted(groups.items()):
        if src not in usable:continue
        if len(trials)>=max_tests:break
        remaining={s:d for s,d in usable.items() if s!=src}
        choices,coverage=discover(src,known,target,remaining)
        # Crucial: no matching_review, joint_graph, positional table lead or
        # adaptive candidate list is even passed to this stage.
        pool={r:{'origins':set(['BLIND_INVENTORY_ONLY']), 'matching':None,
                 'joint':None, 'table_lead':False} for r in choices}
        scores=sorted((_evaluate_candidate(src,r,meta,known,target,remaining)
                       for r,meta in pool.items()),
                      key=lambda c:(-c['score'],ri(c['rva'])))
        top=scores[0] if scores else None
        tie=len(scores)>1 and abs(scores[0]['score']-scores[1]['score'])<=EPS
        label='ABSTAINS' if not top or tie else (
            'AGREES_WITH_WITHHELD_PROVISIONAL' if ri(top['rva'])==usable[src] else
            'DIFFERS_FROM_WITHHELD_PROVISIONAL')
        reference_discovered=usable[src] in choices
        trials.append({'source_rva':hx(src),'withheld_provisional_rva':hx(usable[src]),
             'best_rva':top['rva'] if top else None,'best_score':top['score'] if top else None,
             'candidate_count':len(scores),'reference_discovered':reference_discovered,
             'top_tie':tie,'outcome':label,'search_complete':coverage.get('status')=='COMPLETE',
             'full_candidate_lists_hidden':True})
    c=Counter(t['outcome'] for t in trials)
    return {'mode':'INVENTORY_ONLY_BLIND_PROVISIONAL_CONSISTENCY',
            'tested':len(trials),'retrieved_reference':sum(x['reference_discovered'] for x in trials),
            'agreements':c['AGREES_WITH_WITHHELD_PROVISIONAL'],
            'disagreements':c['DIFFERS_FROM_WITHHELD_PROVISIONAL'],
            'abstentions':c['ABSTAINS'],'items':trials,
            'warning':('Each test removes ALL candidate reports and table hints for the hidden group. '
             'The withheld RVA comes from an unverified prior proposal, NOT independent truth. '
             'Do not infer accuracy from agreement.')}


def swapped_anchor_controls(usable, known, target, limit=1000):
    """Synthetic mismatched source/target anchors: negative stress probes.

    These are not independently labeled wrong pairs. We merely ask whether
    unrelated provisional mappings would spuriously satisfy the same strong
    evidence gate. This prevents an untested heuristic from auto-accepting.
    """
    items=[]
    values=sorted(usable.items())
    for source, _ in values:
        for other, dest in values:
            if other == source or len(items) >= limit:
                continue
            f=_candidate_features(source,dest,known,target,usable,usable)
            suspicious=bool(f['complete'] and not f['graph_conflict_sources'] and (
                f['code_match']=='UNIQUE_BYTES' or
                (len(f['graph_matched_sources'])>=2 and len(f['rare_shared_tokens'])>=2)))
            items.append({'source_rva':hx(source),'swapped_target_rva':hx(dest),
                          'from_source_rva':hx(other),'strong_evidence_gate_passed':suspicious})
        if len(items)>=limit:break
    hits=sum(x['strong_evidence_gate_passed'] for x in items)
    return {'mode':'SYNTHETIC_CROSS_ANCHOR_MISMATCH_CHALLENGE',
        'tested':len(items),'strong_gate_hits':hits,'items':items,
        'warning':('Swapped provisional anchor targets are stress controls, not externally verified '
                   'negative labels. A gate hit triggers a conservative veto, not an accuracy estimate.')}


def evaluate_challenges(reports, known_rows, target_rows, base_result):
    _validate_reports(reports)
    if known_rows is None or target_rows is None:
        preview=[{'names':item.get('names',[]),'sections':item.get('sections',[]),
            'source_rva':item['source_rva'],'best_rva':item.get('best_rva'),
            'candidate_count':item.get('candidate_count',0),
            'prior_main_leader':item.get('best_rva'),
            'changed_best_from_prior_lead':None, 'leader':None,'rivals':[],
            'decision':'REPORT_ONLY','why':'Full validated inventories unavailable'}
            for item in base_result.get('items',[])
            if item.get('decision')!='BASELINE_PRESERVED_PROVISIONAL']
        return {'schema':SCHEMA,'pair_identity':base_result['pair_identity'],
            'inventory_mode':'UNAVAILABLE','summary':{'pending_groups':len(preview),
            'guarded_auto_selections':0,'blind_tests':0,'synthetic_swap_hits':0},
            'items':preview,'anchor_audit':[],
            'blind_controls':{'tested':0,'items':[]},
            'synthetic_swap_controls':{'tested':0,'strong_gate_hits':0,'items':[]},
            'warning':'SHA-256 verified full inventory required; no new selections'}
    known=_index(known_rows);target=_index(target_rows)
    groups,excluded=_groups(reports['adaptive_review.json'])
    anchors=_baseline_anchors(groups,reports)
    usable,audit=anchor_audit(anchors,known,target)
    base_items={ri(item['source_rva']):item for item in base_result['items']}
    workstreams=_sources(reports)
    reserved=set(anchors.values())
    items=[]
    for src,g in sorted(groups.items()):
        if g['baseline_rva'] is not None and not g['baseline_ambiguous']:
            continue
        ranked,coverage=_challenger_candidates(src,g,workstreams,known,target,anchors)
        item=_challenge_one(g,ranked,coverage,known,target,usable,anchors,reserved)
        old=base_items.get(src,{})
        item['previous_decision']=old.get('decision')
        item['prior_main_leader'] = old.get('best_rva')
        item['workstream']=old.get('workstream')
        item['changed_best_from_prior_lead']=(ri(item['best_rva'])!=g['legacy_best_rva']
                                             if g.get('legacy_best_rva') is not None else None)
        items.append(item)
    # Cross-claim collisions always veto automatic promotions.
    cnt=Counter(x['best_rva'] for x in items if x['decision']=='GUARDED_AUTO_SELECTION')
    for item in items:
        if item['decision']=='GUARDED_AUTO_SELECTION' and cnt[item['best_rva']]>1:
            item['decision']='CROSS_GROUP_COLLISION'
            item['why']='Two independent source groups claimed same target RVA'
    blind=blind_inventory_control(groups,known,target,usable)
    swaps=swapped_anchor_controls(usable,known,target)
    # If any distinct provisional reference was confidently contradicted under
    # a blind inventory-only test, suppress *all* guarded promotions.
    clear_disagreement=blind['disagreements']>0
    if clear_disagreement or swaps['strong_gate_hits']:
        for item in items:
            if item['decision']=='GUARDED_AUTO_SELECTION':
                item['decision']='ADVERSARIAL_CONTROL_CONFLICT'
                item['why']='Blind provisional comparison or synthetic swapped-anchor stress test failed; no promotion.'
    counts=Counter(x['decision'] for x in items)
    return {'schema':SCHEMA,'pair_identity':base_result['pair_identity'],
      'inventory_mode':'FULL_INVENTORY_VERIFIED',
      'summary':{'pending_groups':len(items),'guarded_auto_selections':counts['GUARDED_AUTO_SELECTION'],
        'decision_counts':dict(counts),'usable_provisional_anchors':len(usable),
        'all_provisional_anchors':len(anchors),'blind_tests':blind['tested'],
        'synthetic_swap_tests':swaps['tested'], 'synthetic_swap_hits':swaps['strong_gate_hits'],
        'blind_sample_sufficient_for_regression':blind['tested']>=BLIND_MIN,
        'changed_main_leader_vs_prior':sum(x['changed_best_from_prior_lead'] is True for x in items),
        'all_candidates_challenged':sum(x['candidate_count'] for x in items)},
      'items':items,'anchor_audit':audit,'blind_controls':blind,
      'synthetic_swap_controls':swaps,
      'warning':('GUARDED_AUTO_SELECTION is a code-and-context-backed AUTOMATIC HYPOTHESIS. '
        'It does NOT prove semantic equivalence; provisional anchors are not verified truth. '
        'The blind controls hide source candidate lists, but reference RVA is provisional. '
        'No user selection, no TOML writing, Dispatch excluded.')}


def _csv(out, name, fields, rows):
    with (out/name).open('w',encoding='utf-8-sig',newline='') as fp:
        writer=csv.DictWriter(fp,fieldnames=fields,extrasaction='ignore')
        writer.writeheader()
        writer.writerows(rows)


def write_challenge_reports(out, result):
    out=report_root(out);out.mkdir(parents=True,exist_ok=True)
    atomic_json(out/'rva_challenge_review.json',result)
    summary=[]; candidates=[]
    for item in result['items']:
        summary.append({'source_rva':item['source_rva'],
            'name':'; '.join(item['names']),'best_rva':item['best_rva'],
            'decision':item['decision'],'why':item['why'],
            'candidate_count':item['candidate_count'],
            'graph_matched':len((item['leader'] or {}).get('graph_matched_sources',[])),
            'rare_tokens':len((item['leader'] or {}).get('rare_shared_tokens',[])),
            'equal_or_stronger_rivals':item.get('equal_or_stronger_raw_evidence_rivals',0),
            'prior_main_leader':item['prior_main_leader'],
            'changed_best_from_prior':item['changed_best_from_prior_lead']})
        for idx,c in enumerate(([item['leader']] if item.get('leader') else [])+item.get('rivals',[])):
            candidates.append({'source_rva':item['source_rva'],'candidate_rva':c['rva'],
                'rank':idx+1,'complete':c['complete'], 'code_match':c['code_match'],
                'rare_shared_count':len(c['rare_shared_tokens']),
                'matched_graph_anchors':';'.join(c['graph_matched_sources']),
                'conflicting_graph_anchors':';'.join(c['graph_conflict_sources']),
                'warnings':';'.join(c['warnings'])})
    _csv(out,'rva_challenge_summary.csv',
        ['source_rva','name','best_rva','decision','why','candidate_count','graph_matched',
         'rare_tokens','equal_or_stronger_rivals','prior_main_leader','changed_best_from_prior'],summary)
    _csv(out,'rva_challenge_candidates.csv',
        ['source_rva','candidate_rva','rank','complete','code_match','rare_shared_count',
         'matched_graph_anchors','conflicting_graph_anchors','warnings'],candidates)
    _csv(out,'rva_challenge_anchors.csv',
        ['source_rva','provisional_target_rva','usable_for_graph_challenge','reason'],result['anchor_audit'])
    _csv(out,'rva_challenge_blind_controls.csv',
        ['source_rva','withheld_provisional_rva','best_rva','best_score','candidate_count',
         'reference_discovered','top_tie','outcome','search_complete','full_candidate_lists_hidden'],
        result['blind_controls'].get('items',[]))
    _csv(out,'rva_challenge_swap_controls.csv',
        ['source_rva','swapped_target_rva','from_source_rva','strong_evidence_gate_passed'],
        result.get('synthetic_swap_controls',{}).get('items',[]))
    return ['rva_challenge_review.json','rva_challenge_summary.csv','rva_challenge_candidates.csv',
            'rva_challenge_anchors.csv','rva_challenge_blind_controls.csv',
            'rva_challenge_swap_controls.csv']
