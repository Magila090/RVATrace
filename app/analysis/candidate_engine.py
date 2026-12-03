"""v0.9.4 diagnostic candidate union and contrastive ranking.

This is NOT ground truth, an address relocation API, or a confidence model.
Never writes to the binaries or the user's TOML.  All old candidates survive.
"""
from app.core.analysis_control import measured
from collections import Counter, defaultdict
from copy import deepcopy
import csv
import hashlib
import json
import os
from pathlib import Path
from app.reports.report_layout import report_root

from app.analysis.comparison_evidence import (_anchor_map, _callset, _code_evidence, _context,
                                 _cfg_diagnostics, _abi_risk, _rva)
from app.analysis.context_diagnostics import (frequency_index, reference_evidence,
                                 local_layout_evidence, rank_contrastive)

MATCHING_SCHEMA = 1


def _hex(value):
    try:
        n = _rva(value)
        if 0 <= n <= 0xffffffff:
            return '0x{:X}'.format(n)
    except (ValueError, TypeError, OverflowError):
        pass
    return None


def _ratio(a, b):
    try:
        if a is None or b is None:
            return None
        a, b = float(a), float(b)
        if a < 0 or b < 0 or not max(a, b):
            return None
        return min(a, b) / max(a, b)
    except (ValueError, TypeError):
        return None


def _structural_features(source, target):
    """Shape diagnostics, never pretend to compare basic-block sequence order."""
    if not source or not target:
        return {'available': False, 'similarity': None, 'parts': {}, 'cfg_exact': None}
    fields = ('body_bytes', 'instruction_count', 'call_instructions',
              'branch_instructions', 'terminal_instructions')
    parts = {k: _ratio(source.get(k), target.get(k)) for k in fields}
    if source.get('cfg_status') == target.get('cfg_status') == 'OK':
        for k in ('cfg_blocks', 'cfg_edges', 'cfg_terminal_blocks', 'cfg_backward_edges'):
            parts[k] = _ratio(source.get(k), target.get(k))
        cfg_exact = all(source.get(k) == target.get(k) for k in
                        ('cfg_blocks', 'cfg_edges', 'cfg_terminal_blocks', 'cfg_backward_edges'))
    else:
        cfg_exact = None
    good = [x for x in parts.values() if x is not None]
    return {'available': bool(good), 'similarity': round(sum(good) / len(good), 5) if good else None,
            'parts': {k: round(v, 5) if v is not None else None for k, v in parts.items()},
            'cfg_exact': cfg_exact}


def _inventory_context(known_rows, target_rows):
    if known_rows is None or target_rows is None:
        return None
    source = {_rva(x['rva']): x for x in known_rows}
    target = {_rva(x['rva']): x for x in target_rows}
    anchors = _anchor_map(known_rows, target_rows)
    callers_known = defaultdict(set)
    for record in known_rows:
        calls = _callset(record)
        if calls is not None:
            for dst in calls:
                callers_known[dst].add(_rva(record['rva']))
    return {'sources': source, 'targets': target, 'anchors': anchors,
            'callers': callers_known,
            'known_freq': frequency_index(known_rows),
            'target_freq': frequency_index(target_rows),
            'sorted_anchors': sorted(anchors.items()),
            'anchor_positions': sorted(anchors)}


def _enrich(c, source_row, target_row, ctx):
    if source_row and target_row and ctx:
        c['code_evidence'] = _code_evidence(source_row, target_row)
        c['cfg_differences'] = _cfg_diagnostics(source_row, target_row)
        c['abi_hypothesis_differs'] = _abi_risk(source_row, target_row)
        c.update(_context(source_row, target_row, ctx['anchors'], ctx['callers'], ctx['targets']))
        c.update(reference_evidence(source_row, target_row,
                                    ctx['known_freq'], ctx['target_freq']))
        c.update(local_layout_evidence(_rva(source_row['rva']), _rva(target_row['rva']),
                                       ctx['sorted_anchors'], ctx['anchor_positions']))
    c['shape'] = _structural_features(source_row, target_row)
    return c


def _score(c, bsim_many, bsim_gap):
    """Heuristic *ordering* score, not likelihood or probability. Keep channels capped.

    VT and signature matching are correlated (both inspect instructions).
    BSim tied at similarity 1 must NOT dominate the ranking.
    """
    reasons, warnings = [], []
    code = c.get('code_evidence')
    signatures = {'EXACT_INSTRUCTIONS': 46, 'SEMANTIC_OPERANDS': 35,
                  'NORMALIZED_SHAPE': 25, 'MNEMONIC_SHAPE': 17}
    score = signatures.get(code, 0)
    if code:
        reasons.append('Код: ' + code)
    matched = max(0, c.get('context_anchor_agreements') or 0)
    tested = max(0, c.get('context_anchor_tested') or 0)
    if tested:
        bonus = min(22, matched * 6)
        score += bonus
        if matched:
            reasons.append('Подтверждённых рёбер вызовов: {}/{}'.format(matched, tested))
        missed = max(0, tested - matched)
        if missed:
            score -= min(14, 3 * missed)
            warnings.append('Часть привязанных рёбер вызовов не совпала')
    contrast = c.get('contrastive_anchor_matches') or 0
    if contrast:
        score += min(10, contrast * 5)
        reasons.append('Различающие рёбра: {}'.format(contrast))
    strings = c.get('contrastive_string_matches') or 0
    if strings:
        score += min(9, strings * 3)
        reasons.append('Различающие строковые ссылки: {}'.format(strings))
    elif (c.get('strings_shared') or 0) > 0:
        score += min(5, (c['strings_shared'] or 0) * 2)
        reasons.append('Общие редкие строки: {}'.format(c['strings_shared']))
    types = c.get('data_types_shared') or 0
    if types:
        score += min(3, types)
    shape = c.get('shape') or {}
    shape_similarity = shape.get('similarity')
    if shape_similarity is not None:
        # The aggregate is deliberately weak: short wrappers share the same shape.
        score += int(round(8 * shape_similarity))
        if shape_similarity >= .97:
            reasons.append('Близкие агрегатные размеры/CFG')
        elif shape_similarity < .65:
            warnings.append('Различается размер/CFG')
            score -= 5
    if c.get('cfg_differences'):
        score -= 5
        warnings.append('CFG различается')
    if c.get('abi_hypothesis_differs') is True:
        score -= 9
        warnings.append('Различается гипотеза ABI')
    nearby = c.get('local_layout_nearby_anchors') or 0
    support = c.get('local_layout_supporting_anchors') or 0
    if nearby >= 2 and support:
        # Preserve layout as a small contextual hint, not an address-delta rule.
        bonus = min(5, 1 + support // 4)
        score += bonus
        reasons.append('Локальные якоря: {}/{}'.format(support, nearby))
    vt_methods = c.get('vt_methods') or []
    if vt_methods:
        # Count the VT family once, not three independent votes.
        score += 5
        reasons.append('VT: ' + ', '.join(vt_methods[:3]))
    similarity = c.get('bsim_similarity')
    if similarity is not None:
        try:
            sim = float(similarity)
            if 0 <= sim <= 1:
                if bsim_many == 1:
                    bonus = 5
                elif bsim_gap is not None and bsim_gap >= 0.05:
                    bonus = 3
                else:
                    bonus = 1
                score += bonus
                reasons.append('BSim similarity={:.4f}, результатов={}'.format(sim, bsim_many))
                if bsim_many >= 32:
                    warnings.append('BSim может ограничиваться max-results')
        except (TypeError, ValueError):
            pass
    if not code and not tested and not vt_methods and similarity is None:
        warnings.append('Нет достаточно информативных признаков для этого кандидата')
    return score, reasons, warnings


def evidence_digest(evidence):
    return hashlib.sha256(json.dumps(evidence, sort_keys=True,
                                     ensure_ascii=False).encode('utf-8')).hexdigest()


def build_matching_review(evidence, known_rows=None, target_rows=None, pair_identity=None):
    """Evaluate existing report using union(own, VT, BSim), without modifying it."""
    ctx = _inventory_context(known_rows, target_rows)
    records = []
    counts = Counter()
    all_candidate_count = 0
    baseline_unique = 0
    union_extra = 0
    for item in measured(evidence['items'], 'Кандидаты'):
        pools = {}
        rejected = []
        for i, existing in enumerate(item.get('candidates') or []):
            k = _hex(existing.get('target_function_rva'))
            if not k:
                rejected.append({'source': 'OWN', 'rva': str(existing.get('target_function_rva')),
                                 'reason': 'BAD_RVA'})
                continue
            c = pools.setdefault(k, {'target_function_rva': k, 'sources': [],
                                      'original_rank': None})
            c.update(deepcopy(existing))
            c['target_function_rva'] = k
            c['original_rank'] = i + 1
            if 'OWN' not in c['sources']:
                c['sources'].append('OWN')
        for family, rows in (('VT', item.get('vt_matches') or []),
                             ('BSIM', item.get('bsim_matches') or [])):
            for hit in rows:
                k = _hex(hit.get('target_function_rva'))
                if not k:
                    rejected.append({'source': family, 'rva': str(hit.get('target_function_rva')),
                                     'reason': 'BAD_RVA'})
                    continue
                c = pools.setdefault(k, {'target_function_rva': k, 'sources': [],
                                          'original_rank': None})
                if family not in c['sources']:
                    c['sources'].append(family)
                if family == 'VT':
                    c['vt_methods'] = sorted(set(c.get('vt_methods', []) + (hit.get('methods') or [])))
                else:
                    c['bsim_similarity'] = hit.get('similarity')
                    c['bsim_confidence'] = hit.get('confidence')
        baseline = item['candidates'][0]['target_function_rva'] if item.get('candidates') else None
        baseline = _hex(baseline)
        if baseline:
            baseline_unique += 1
        source_rva = _hex(item.get('source_owners', [{}])[0].get('rva')) if len(item.get('source_owners') or []) == 1 else None
        source_row = ctx['sources'].get(_rva(source_rva)) if ctx and source_rva else None
        valid = []
        for rva, c in pools.items():
            target_row = ctx['targets'].get(_rva(rva)) if ctx else None
            if ctx is not None and target_row is None:
                rejected.append({'source': ','.join(c['sources']), 'rva': rva,
                                 'reason': 'NOT_A_TARGET_FUNCTION_START'})
                continue
            if ctx and source_row:
                _enrich(c, source_row, target_row, ctx)
            else:
                c['shape'] = {'available': False, 'similarity': None,
                              'parts': {}, 'cfg_exact': None}
            c['sources'].sort()
            valid.append(c)
        rank_contrastive(valid)
        bsim_hits = [c for c in valid if 'BSIM' in c['sources']]
        bsim_sims = sorted([float(c['bsim_similarity']) for c in bsim_hits
                            if c.get('bsim_similarity') is not None], reverse=True)
        gap = bsim_sims[0] - bsim_sims[1] if len(bsim_sims) >= 2 else None
        for c in valid:
            score, reasons, warnings = _score(c, len(bsim_hits), gap)
            c['diagnostic_score'] = score
            c['rank_reasons'] = reasons
            c['rank_warnings'] = warnings
            c['rank_is_verified'] = False
            c['target_inventory_present'] = bool(ctx)
        ordered = sorted(valid, key=lambda c: (-c['diagnostic_score'],
                        c['original_rank'] if c['original_rank'] is not None else 10**9,
                        _rva(c['target_function_rva'])))
        for rank, c in enumerate(ordered, 1):
            c['matching_rank'] = rank
        top = ordered[0] if ordered else None
        second = ordered[1] if len(ordered) > 1 else None
        margin = top['diagnostic_score'] - second['diagnostic_score'] if second else None
        interior = item.get('location_status') != 'FUNCTION_START'
        verified_source = (item.get('signature_check') == 'SIGNATURE_MATCH' and
                           len(item.get('source_owners') or []) == 1)
        if interior:
            decision = 'INTERIOR_ALIGNMENT_REQUIRED'
        elif not verified_source:
            decision = 'SOURCE_NOT_VERIFIED'
        elif not top:
            decision = 'NO_CANDIDATES'
        elif not ctx:
            decision = 'OFFLINE_LIMITED_REVIEW'
        elif len(ordered) > 1 and (margin <= 4):
            decision = 'NEAR_TIE_REVIEW'
        elif len(ordered) > 1 and (margin <= 12):
            decision = 'AMBIGUOUS_REVIEW'
        elif any(w.startswith('Различается гипотеза ABI') or w.startswith('CFG различается')
                 for w in top['rank_warnings']):
            decision = 'CONTRADICTIONS_REVIEW'
        elif not top.get('code_evidence') and (top.get('context_anchor_agreements') or 0) < 2:
            decision = 'WEAK_EVIDENCE_REVIEW'
        elif len(ordered) > 1:
            decision = 'DISTINGUISHED_REVIEW'
        else:
            decision = 'SINGLE_CANDIDATE_REVIEW'
        top_rva = top['target_function_rva'] if top else None
        union_extra += sum('OWN' not in c['sources'] for c in ordered)
        all_candidate_count += len(ordered)
        record = {'section': item['section'], 'name': item.get('name'),
                  'reference_rva': item.get('reference_rva'),
                  'location_status': item.get('location_status'),
                  'source_validation': item.get('signature_check'),
                  'original_candidate_count': len(item.get('candidates') or []),
                  'union_candidate_count': len(ordered),
                  'original_top_rva': baseline,
                  'matching_top_rva': top_rva,
                  'top_changed': bool(baseline != top_rva),
                  'score_margin': margin, 'decision': decision,
                  'diagnostic_only': True, 'top_claim_conflicts': [],
                  'bsim_result_count': len(item.get('bsim_matches') or []),
                  'vt_result_count': len(item.get('vt_matches') or []),
                  'rejected_rvas': rejected,
                  'matching_candidates': ordered}
        records.append(record)
        counts[decision] += 1
    claims = defaultdict(set)
    for rec in records:
        if rec['matching_top_rva'] and rec['location_status'] == 'FUNCTION_START':
            claims[rec['matching_top_rva']].add(_hex(rec['reference_rva']))
    collisions = 0
    for rec in records:
        if rec['matching_top_rva']:
            rec['top_claim_conflicts'] = sorted(x for x in claims[rec['matching_top_rva']]
                                                if x != _hex(rec['reference_rva']))
            if rec['top_claim_conflicts']:
                collisions += 1
                # Never auto-resolve global contradictions using address proximity.
                rec['decision'] = 'TOP_COLLISION_REVIEW'
    counts = dict(Counter(r['decision'] for r in records))
    return {'schema': MATCHING_SCHEMA, 'source_evidence_sha256': evidence_digest(evidence),
            'pair_identity': pair_identity or {},
            'policy': 'review_only_no_changes_to_toml_or_original_ranking',
            'inventory_context': ctx is not None,
            'summary': {'entries': len(records), 'original_first_candidate_entries': baseline_unique,
                        'union_candidates': all_candidate_count,
                        'added_candidates_from_vt_or_bsim': union_extra,
                        'changed_top_hypotheses': sum(x['top_changed'] for x in records),
                        'top_claim_conflict_entries': collisions,
                        'by_decision': counts},
            'warning': ('Score is a diagnostic ordering heuristic, not a probability. '
                        'For correctness, use independent ground truth. The original '
                        'evidence_report.json and ranking remain unchanged.'),
            'items': records}


def write_matching_review(output_dir, matching):
    out = report_root(output_dir)
    out.mkdir(parents=True, exist_ok=True)
    dest = out/'matching_review.json'
    tmp = dest.with_suffix('.json.partial')
    tmp.write_text(json.dumps(matching, ensure_ascii=False, indent=2), encoding='utf-8')
    os.replace(tmp, dest)
    summary_fields = ('section', 'name', 'reference_rva', 'location_status',
                      'original_candidate_count', 'union_candidate_count', 'original_top_rva',
                      'matching_top_rva', 'top_changed', 'score_margin', 'decision',
                      'top_claim_conflicts', 'bsim_result_count', 'vt_result_count')
    candidates_fields = ('section', 'name', 'reference_rva', 'matching_rank',
                         'target_function_rva', 'original_rank', 'sources', 'diagnostic_score',
                         'code_evidence', 'context_anchor_agreements', 'context_anchor_tested',
                         'contrastive_anchor_matches', 'strings_shared',
                         'contrastive_string_matches', 'local_layout_supporting_anchors',
                         'bsim_similarity', 'bsim_confidence', 'vt_methods',
                         'shape_similarity', 'rank_reasons', 'rank_warnings')
    def save_csv(name, fields, rows):
        path = out/name
        t = path.with_suffix(path.suffix + '.partial')
        with t.open('w', newline='', encoding='utf-8-sig') as f:
            w = csv.DictWriter(f, fieldnames=fields, extrasaction='ignore')
            w.writeheader()
            w.writerows(rows)
        os.replace(t, path)
    save_csv('matching_summary.csv', summary_fields, (
        {**{k: item.get(k) for k in summary_fields},
         'top_claim_conflicts': '; '.join(item.get('top_claim_conflicts', []))}
        for item in matching['items']))
    save_csv('matching_candidates.csv', candidates_fields, (
        {**{k: candidate.get(k) for k in candidates_fields},
         'section': rec['section'], 'name': rec['name'],
         'reference_rva': rec['reference_rva'],
         'sources': '; '.join(candidate.get('sources') or []),
         'vt_methods': '; '.join(candidate.get('vt_methods') or []),
         'shape_similarity': candidate.get('shape', {}).get('similarity'),
         'rank_reasons': '; '.join(candidate.get('rank_reasons') or []),
         'rank_warnings': '; '.join(candidate.get('rank_warnings') or [])}
        for rec in matching['items'] for candidate in rec['matching_candidates']))
    return matching['summary']
