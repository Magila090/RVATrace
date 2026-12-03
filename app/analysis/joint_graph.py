"""v0.10.6: graph-aware *diagnostic* reranking for ordinary RVA entries.

Never turns a graph similarity into a verified address. Keep all previous
proposals intact. Anchors come from stable local proposals only; unresolved
candidate-to-candidate links cannot silently become ground-truth anchors.
"""
from app.core.analysis_control import measured
import csv
import json
from collections import Counter, defaultdict
from pathlib import Path
from app.reports.report_layout import report_root

from app.core.cache_engine import atomic_json
from app.analysis.structural_recovery import _safe_anchors, _shape, ri, hx

SCHEMA = 'dll_analyzer_joint_graph_v1'
EXCLUDED_NAME = 'IClientRemoteStorage::Dispatch'
DISPLAY_LIMIT = 100


def _calls(record):
    return {n for x in (record.get('direct_call_targets') or [])
            if (n := ri(x)) is not None}


def _strings(record):
    return {t for t in (record.get('string_reference_tokens') or [])
            if isinstance(t, str) and t.startswith('S:')}


def _hash_match(a, b, key):
    x, y = a.get(key), b.get(key)
    return isinstance(x, str) and len(x) == 64 and x == y


def _safe_row(record):
    """A truncated inventory may prove a present edge, never an absent edge."""
    return (record.get('direct_call_targets_truncated') is not True and
            record.get('reference_features_truncated') is not True)


def _build_index(rows):
    mapping = {ri(x.get('rva')): x for x in rows if ri(x.get('rva')) is not None}
    incoming = defaultdict(set)
    for rva, row in mapping.items():
        for dst in _calls(row):
            incoming[dst].add(rva)
    return mapping, incoming


def _all_candidates(entry, matching_by_section, recovery_by_section):
    """Union of all original and structural candidates; never discard baseline."""
    cands = {}
    for section in entry['sections']:
        m = matching_by_section.get(section, {})
        for row in m.get('matching_candidates', []):
            rva = ri(row.get('target_function_rva'))
            if rva is not None:
                c = cands.setdefault(rva, {'origins': set(), 'match': {}, 'structural': {}})
                c['origins'].add('VT_BSIM_MATCHING')
                if not c['match'] or (row.get('ranking_score') or 0) > (c['match'].get('ranking_score') or 0):
                    c['match'] = row
        rec = recovery_by_section.get(section, {})
        for row in rec.get('candidates', []):
            rva = ri(row.get('target_rva'))
            if rva is not None:
                c = cands.setdefault(rva, {'origins': set(), 'match': {}, 'structural': {}})
                c['origins'].add('STRUCTURAL_RECOVERY')
                c['structural'] = row
    return cands


def _candidate_evidence(src, dst, src_rva, dst_rva, anchors, known, target,
                        incoming_known, incoming_target, target_token_freq,
                        known_token_freq, existing):
    candcalls = _calls(dst)
    srccalls = _calls(src)
    # All anchors are stable source groups, never other unresolved guesses.
    outtested = {a for a in srccalls & anchors.keys() if a != src_rva}
    outmatched = {a for a in outtested if anchors[a] in candcalls}
    intested = {a for a in incoming_known.get(src_rva, set()) & anchors.keys()
                if a != src_rva}
    inmatched = {a for a in intested if dst_rva in _calls(target.get(anchors[a], {}))}
    graph_matched = outmatched | inmatched
    # Absences count only when the relevant inventory lists were not truncated.
    known_complete = _safe_row(src) and _safe_row(dst)
    reliable_tested = len(outtested) + len(intested) if known_complete else 0
    missing = len((outtested - outmatched) | (intested - inmatched)) if known_complete else 0
    shared = _strings(src) & _strings(dst)
    rare = sorted(t for t in shared if target_token_freq[t] <= 8 and known_token_freq[t] <= 8)
    exact_semantic = _hash_match(src, dst, 'semantic_sha256')
    normalized = _hash_match(src, dst, 'normalized_sha256')
    mnemonic = _hash_match(src, dst, 'mnemonic_sha256')
    sim = _shape(src, dst)
    matching = existing.get('match') or {}
    methods = matching.get('vt_methods') or []
    strong_vt = any(x in methods for x in ('Exact Function Bytes Match',
                                          'Exact Function Instructions Match'))
    bsim = matching.get('bsim_similarity')
    strong_bsim = isinstance(bsim, (int, float)) and bsim >= .98
    # Score is a rank, not probability. Code-family evidence capped to avoid
    # treating VT, BSim and matching hashes as independent votes.
    code_score = (8 if exact_semantic else 7 if normalized else 4 if mnemonic else 0)
    if strong_vt or strong_bsim:
        code_score += 3 if strong_vt and strong_bsim else 1
    score = (code_score + 6 * min(len(graph_matched), 5) + 3 * min(len(rare), 5)
             + 3 * (sim or 0) - 2 * min(missing, 4))
    return {'rva': hx(dst_rva), 'score': round(score, 3),
            'source_methods': sorted(existing['origins']),
            'semantic_match': exact_semantic, 'normalized_match': normalized,
            'mnemonic_match': mnemonic, 'strong_vt': strong_vt,
            'strong_bsim': strong_bsim,
            'cfg_shape': sim,
            'anchor_matched': len(graph_matched),
            'anchor_tested': reliable_tested,
            'anchor_missing': missing,
            'anchor_sources': [hx(n) for n in sorted(graph_matched)],
            'rare_strings': len(rare),
            'rare_string_tokens': rare[:8],
            'joint_links': 0, 'joint_unique_links': 0,
            'joint_link_details': [],
            'collision_sources': []}


def _compatible(a, t, b, u, known, target):
    """Check directed edges in both directions. Positive edges only."""
    s1, s2 = known.get(a, {}), known.get(b, {})
    t1, t2 = target.get(t, {}), target.get(u, {})
    forward = b in _calls(s1)
    backward = a in _calls(s2)
    if not (forward or backward):
        return False
    return ((forward and u in _calls(t1)) or (backward and t in _calls(t2)))


def evaluate(matching, adaptive, recovery, known_inventory, target_inventory, locations=None):
    pair = matching.get('pair_identity')
    if adaptive.get('pair_identity') != pair or (recovery and recovery.get('pair_identity') != pair):
        raise ValueError('Matching, adaptive and structural reviews describe different DLL pairs')
    known, incoming_known = _build_index(known_inventory)
    target, incoming_target = _build_index(target_inventory)
    target_token_freq = Counter(t for r in target.values() for t in _strings(r))
    known_token_freq = Counter(t for r in known.values() for t in _strings(r))
    anchors = _safe_anchors(adaptive, locations)
    # Explicitly exclude Dispatch from both this pass and its anchor map.
    for row in adaptive.get('items', []):
        if row.get('name') == EXCLUDED_NAME:
            anchors.pop(ri(row.get('reference_rva')), None)
    # Distinct source groups; aliases with the same source RVA must be reviewed together.
    groups = {}
    excluded = []
    for entry in adaptive.get('items', []):
        if entry.get('name') == EXCLUDED_NAME:
            excluded.append(entry['section'])
            continue
        srva = ri(entry.get('reference_rva'))
        if srva is None:
            continue
        g = groups.setdefault(srva, {'source_rva': hx(srva), 'sections': [],
                                       'names': [], 'entries': []})
        g['sections'].append(entry['section'])
        g['names'].append(entry['name'])
        g['entries'].append(entry)
    matching_sections = {x['section']: x for x in matching.get('items', [])}
    recovery_sections = {x['section']: x for x in (recovery or {}).get('items', [])}
    loc_sections = {x.get('section'): x for x in (locations or {}).get('items', [])}
    baseline = {}
    pending = {}
    for srva, g in groups.items():
        preferred = {ri(x.get('preferred_rva')) for x in g['entries'] if x.get('preferred_rva')}
        no_preferred = any(not x.get('preferred_rva') for x in g['entries'])
        suspect = any(loc_sections.get(s, {}).get('interpretation') in
                      ('SUSPECTED_INTERIOR', 'INSIDE_FUNCTION') for s in g['sections'])
        g['old_proposals'] = [hx(x) for x in sorted(preferred)]
        g['alias_disagreement'] = len(preferred) > 1 or (bool(preferred) and no_preferred)
        if preferred and not g['alias_disagreement'] and not suspect:
            baseline[srva] = next(iter(preferred))
        else:
            pending[srva] = g
    # Detect existing cross-group collisions (aliases are already merged).
    claims = defaultdict(list)
    for s, t in baseline.items():
        claims[t].append(s)
    baseline_conflicts = {t: v for t, v in claims.items() if len(v) > 1}
    pools = {}
    for srva, g in measured(pending.items(), 'Граф кандидатов'):
        if srva not in known:
            pools[srva] = {}
            continue
        pool = {}
        for dst_rva, existing in _all_candidates(g, matching_sections, recovery_sections).items():
            if dst_rva not in target:
                continue
            pool[dst_rva] = _candidate_evidence(known[srva], target[dst_rva], srva,
                       dst_rva, anchors, known, target, incoming_known,
                       incoming_target, target_token_freq, known_token_freq, existing)
        pools[srva] = pool
    # Soft candidate-to-candidate graph evidence. If another source has many
    # possible destinations, a single matching edge is not claimed as unique.
    # This never changes anchors and cannot make a final export proposal.
    neighbors = defaultdict(set)
    for src in pending:
        for dst in _calls(known.get(src, {})):
            if dst in pending and dst != src:
                neighbors[src].add(dst)
                neighbors[dst].add(src)
    for src, candidates in pools.items():
        for dst, c in candidates.items():
            for other in sorted(neighbors[src]):
                otherpool = pools[other]
                if not otherpool:
                    continue
                compatible = [u for u in otherpool
                              if _compatible(src, dst, other, u, known, target)]
                if compatible:
                    c['joint_links'] += 1
                    if len(compatible) == 1:
                        c['joint_unique_links'] += 1
                    c['joint_link_details'].append({
                        'source_neighbor': hx(other),
                        'compatible_target_count': len(compatible),
                        'unique_target': hx(compatible[0]) if len(compatible) == 1 else None})
            # Cap weak candidate-to-candidate evidence. A cycle among unverified
            # proposals must not be enough to assert correctness.
            c['score'] = round(c['score'] + min(4, c['joint_unique_links'] * 2)
                               + min(2, max(0,c['joint_links']-c['joint_unique_links'])), 3)
            c['collision_sources'] = [hx(other) for other in claims.get(dst, ()) if other != src]
            if c['collision_sources']:
                c['score'] = round(c['score'] - 10, 3)
    entries = []
    for srva, g in groups.items():
        item = {'sections': g['sections'], 'names': g['names'],
                'source_rva': g['source_rva'], 'baseline_proposals': g['old_proposals'],
                'alias_disagreement': g['alias_disagreement']}
        if srva in baseline:
            item.update({'decision': 'BASELINE_PRESERVED',
                         'best_rva': hx(baseline[srva]), 'candidate_count': 0,
                         'ranked_candidates': [], 'margin': None})
            if baseline[srva] in baseline_conflicts:
                item['warnings'] = ['BASELINE_COLLISION_WITH_DISTINCT_SOURCE']
        else:
            candidates = sorted(pools.get(srva, {}).values(),
                key=lambda x:(-x['score'], -x['anchor_matched'],
                              -x['joint_unique_links'],ri(x['rva'])))
            top = candidates[0] if candidates else None
            runner_up = candidates[1] if len(candidates)>1 else None
            margin = round(top['score']-runner_up['score'],3) if runner_up else None
            lead = (top is not None and not top['collision_sources'] and
                    not g['alias_disagreement'] and (margin is None or margin >= 5) and
                    ((top['anchor_matched'] >= 2 and (top['rare_strings'] or top['normalized_match'] or top['semantic_match']))
                     or (top['anchor_matched'] >= 1 and top['rare_strings'] >= 2)))
            status = ('JOINT_CONTEXT_LEAD_REVIEW' if lead else
                      'AMBIGUOUS_CANDIDATES' if top and runner_up and margin is not None and margin < 5 else
                      'CANDIDATES_FOR_REVIEW' if top else 'NO_CANDIDATES')
            if g['alias_disagreement']:
                status = 'ALIAS_DISAGREEMENT'
            item.update({'decision': status, 'best_rva':top['rva'] if top else None,
                         'candidate_count':len(candidates),
                         'ranked_candidates':candidates[:DISPLAY_LIMIT],
                         'margin':margin,
                         'warnings':(['TARGET_ALREADY_CLAIMED_BY_BASELINE'] if top and top['collision_sources'] else []),
                         'joint_supported_candidates':sum(c['joint_links']>0 for c in candidates),
                         'anchor_supported_candidates':sum(c['anchor_matched']>0 for c in candidates)})
        entries.append(item)
    decision_counts = dict(Counter(x['decision'] for x in entries))
    return {'schema': SCHEMA, 'pair_identity': pair,
            'summary': {'source_groups':len(groups), 'excluded_interior_sections':excluded,
                        'baseline_groups_preserved':len(baseline),
                        'pending_groups':len(pending),
                        'stable_anchors':len(anchors),
                        'new_joint_context_leads':decision_counts.get('JOINT_CONTEXT_LEAD_REVIEW',0),
                        'pending_with_candidates':sum(x['candidate_count']>0 for x in entries if x['decision']!='BASELINE_PRESERVED'),
                        'baseline_collisions':len(baseline_conflicts),
                        'decision_counts':decision_counts},
            'items':entries,
            'warning': ('Diagnostic ranking only: no new automatic TOML export proposals. '
                        'Stable VT-derived locations are provisional, and unresolved links are not independent anchors.')}


def write_review(out, result):
    out = report_root(out)
    out.mkdir(parents=True,exist_ok=True)
    atomic_json(out/'joint_graph_review.json', result)
    fields = ['sections','names','source_rva','decision','baseline_proposals',
              'best_rva','candidate_count','margin','joint_supported_candidates',
              'anchor_supported_candidates','warnings']
    with (out/'joint_graph_summary.csv').open('w',encoding='utf-8-sig',newline='') as fp:
        writer = csv.DictWriter(fp,fieldnames=fields);writer.writeheader()
        for x in result['items']:
            row = {k:x.get(k,'') for k in fields}
            for k in ('sections','names','baseline_proposals','warnings'):
                row[k] = ';'.join(row[k] or [])
            writer.writerow(row)
    cols=['sections','names','source_rva','candidate_rva','rank','score','anchor_matched',
          'anchor_tested','anchor_missing','joint_links','joint_unique_links',
          'rare_strings','normalized_match','semantic_match','cfg_shape',
          'source_methods','collision_sources']
    with (out/'joint_graph_candidates.csv').open('w',encoding='utf-8-sig',newline='') as fp:
        writer=csv.DictWriter(fp,fieldnames=cols);writer.writeheader()
        for item in result['items']:
            for rank,c in enumerate(item['ranked_candidates'],1):
                row={'sections':';'.join(item['sections']),
                     'names':';'.join(item['names']),
                     'source_rva':item['source_rva'],
                     'candidate_rva':c['rva'],'rank':rank,
                     **{k:v for k,v in c.items() if k in cols}}
                row['source_methods']=';'.join(row.get('source_methods') or [])
                row['collision_sources']=';'.join(row.get('collision_sources') or [])
                writer.writerow(row)
    return {'status':'ok',**result['summary'],
            'files':['joint_graph_review.json','joint_graph_summary.csv','joint_graph_candidates.csv']}


def run_joint_graph(matching,adaptive,recovery,known_inventory,target_inventory,out,
                    locations=None,progress=print):
    report=evaluate(matching,adaptive,recovery,known_inventory,target_inventory,locations)
    stats=write_review(out,report)
    progress('Joint graph: {} prior groups preserved; {} diagnostic leads; {} unresolved groups with candidates.'.format(
        stats['baseline_groups_preserved'],stats['new_joint_context_leads'],stats['pending_with_candidates']))
    return stats
