"""DLL Analyzer v0.8.1: contrastive function matching diagnostics.

Candidate RVAs are *not* verified function equivalents, ABI guarantees, or hook
addresses. An interior reference pointer is never transferred by offset.
"""
from app.core.analysis_control import measured
import csv
import json
import os
from collections import Counter, defaultdict
from pathlib import Path

from app.analysis.feature_validation import alias_groups, locate_reference_rva
from app.analysis.context_diagnostics import (explain_difference, frequency_index, local_layout_evidence,
                                 rank_contrastive, rank_key, reference_evidence)

EVIDENCE_SCHEMA = 4
PREVIEW_COUNT = 12


def _index(rows, key):
    result = defaultdict(list)
    for row in rows:
        value = row.get(key)
        if value:
            result[value].append(row)
    return result


def _rva(value):
    return int(value, 0) if isinstance(value, str) else int(value)


def _shape_compatible(a, b):
    x, y = a.get('body_bytes') or 0, b.get('body_bytes') or 0
    nx, ny = a.get('instruction_count') or 0, b.get('instruction_count') or 0
    if not x or not y or nx < 6 or ny < 6:
        return False
    if abs(x - y) / max(x, y) > 0.15 or abs(nx - ny) / max(nx, ny) > 0.10:
        return False
    return True


def _code_evidence(source, target):
    """Code similarities are correlated: report strongest one, not four votes."""
    if (source.get('bytes_readable') and target.get('bytes_readable') and
            source.get('byte_sha256') and source['byte_sha256'] == target.get('byte_sha256')):
        return 'EXACT_INSTRUCTIONS'
    if not _shape_compatible(source, target):
        return None
    if (source.get('semantic_status') == target.get('semantic_status') == 'OK'
            and source.get('semantic_sha256') and
            source['semantic_sha256'] == target.get('semantic_sha256')):
        return 'SEMANTIC_OPERANDS'
    if (source.get('normalized_status') == target.get('normalized_status') == 'OK' and
            source.get('normalized_sha256') and
            source['normalized_sha256'] == target.get('normalized_sha256')):
        return 'NORMALIZED_SHAPE'
    if (source.get('mnemonic_sha256') and
            source['mnemonic_sha256'] == target.get('mnemonic_sha256') and
            (source.get('cfg_status') != 'OK' or target.get('cfg_status') != 'OK' or
             (source.get('cfg_blocks') == target.get('cfg_blocks') and
              source.get('cfg_edges') == target.get('cfg_edges')))):
        return 'MNEMONIC_SHAPE'
    return None


CODE_ORDER = {'EXACT_INSTRUCTIONS': 0, 'SEMANTIC_OPERANDS': 1,
              'NORMALIZED_SHAPE': 2, 'MNEMONIC_SHAPE': 3}


def _anchor_map(known_rows, target_rows):
    """Only globally unique exact-byte matches become contextual anchors."""
    known = _index([r for r in known_rows if r.get('bytes_readable')], 'byte_sha256')
    target = _index([r for r in target_rows if r.get('bytes_readable')], 'byte_sha256')
    return {_rva(v[0]['rva']): _rva(target[h][0]['rva'])
            for h, v in known.items() if h in target and len(v) == len(target[h]) == 1}


def _callset(row):
    if not row or row.get('direct_call_targets_truncated'):
        return None
    data = row.get('direct_call_targets')
    if not isinstance(data, list):
        return None
    try:
        return {_rva(value) for value in data}
    except (ValueError, TypeError):
        return None


def _context(source, target, anchors, callers_known, target_by_rva):
    """Independent-context *hints* based on anchored direct-call edges.

    No data == unknown, never a mismatch. Direct call changes can be legitimate.
    """
    old_calls = _callset(source)
    new_calls = _callset(target)
    outgoing = None
    outgoing_total = 0
    matched_edges = set()
    if old_calls is not None and new_calls is not None:
        expected = {anchors[t] for t in old_calls if t in anchors}
        outgoing_total = len(expected)
        if expected:
            matching = expected & new_calls
            outgoing = len(matching)
            matched_edges.update('OUT:0x{:X}'.format(rva) for rva in matching)

    old_rva = _rva(source['rva'])
    new_rva = _rva(target['rva'])
    incoming = None
    incoming_total = 0
    for old_caller in callers_known.get(old_rva, ()):
        if old_caller not in anchors:
            continue
        new_caller = target_by_rva.get(anchors[old_caller])
        caller_calls = _callset(new_caller)
        if caller_calls is not None:
            incoming_total += 1
            if incoming is None:
                incoming = 0
            if new_rva in caller_calls:
                incoming += 1
                matched_edges.add('IN:0x{:X}'.format(old_caller))
    agreements = (outgoing or 0) + (incoming or 0)
    coverage = outgoing_total + incoming_total
    return {'outgoing_anchor_matches': outgoing, 'outgoing_anchor_total': outgoing_total,
            'incoming_anchor_matches': incoming, 'incoming_anchor_total': incoming_total,
            'context_anchor_agreements': agreements,
            'context_anchor_tested': coverage,
            'matched_anchor_edges': sorted(matched_edges),
            'context_status': ('UNAVAILABLE' if coverage == 0 else
                               'AGREEMENT' if agreements == coverage else
                               'PARTIAL' if agreements > 0 else 'NO_AGREEMENT')}


def _cfg_diagnostics(a, b):
    if a.get('cfg_status') != 'OK' or b.get('cfg_status') != 'OK':
        return None
    return {k: [a.get(k), b.get(k)] for k in
            ('cfg_blocks', 'cfg_edges', 'cfg_terminal_blocks', 'cfg_backward_edges')
            if a.get(k) != b.get(k)}


def _abi_risk(a, b):
    old = a.get('abi_hypothesis')
    new = b.get('abi_hypothesis')
    if not isinstance(old, dict) or not isinstance(new, dict):
        return None
    return any(old.get(k) != new.get(k) for k in ('parameter_count', 'calling_convention'))


def build_evidence(refs, reference_validation, known_rows, target_rows, location_hints=None):
    """Return every candidate in JSON. CSV shows only a short preview.

    `location_hints`: mapping of TOML section IDs to 'INSIDE_FUNCTION', allowing
    a user-known logical interior address despite Ghidra's start boundary.
    """
    location_hints = location_hints or {}
    checks = {r['section']: r for r in reference_validation}
    aliases = alias_groups(refs)
    source_by_rva = {r['rva']: r for r in known_rows}
    target_by_rva = {_rva(r['rva']): r for r in target_rows}
    indices = {field: _index(target_rows, field) for field in
               ('byte_sha256', 'semantic_sha256', 'normalized_sha256', 'mnemonic_sha256')}
    byte_counts_known = Counter(r.get('byte_sha256') for r in known_rows if r.get('byte_sha256'))
    byte_counts_target = Counter(r.get('byte_sha256') for r in target_rows if r.get('byte_sha256'))
    anchors = _anchor_map(known_rows, target_rows)
    reference_frequency_known = frequency_index(known_rows)
    reference_frequency_target = frequency_index(target_rows)
    sorted_anchors = sorted(anchors.items())
    anchor_positions = [x for x, _ in sorted_anchors]
    callers_known = defaultdict(set)
    for row in known_rows:
        calls = _callset(row)
        if calls is not None:
            for rva in calls:
                callers_known[rva].add(_rva(row['rva']))

    records = []
    for ref in measured(refs,"Эталонные записи"):
        location = locate_reference_rva(ref['old_rva'], known_rows)
        owners = location['owners']
        owner = owners[0] if len(owners) == 1 else None
        old = source_by_rva.get(owner['rva']) if owner else None
        signature = checks.get(ref['section'], {}).get('signature_check', 'UNVERIFIED')
        hint = location_hints.get(ref['section'])
        if hint not in (None, 'INSIDE_FUNCTION'):
            raise ValueError('Недопустимая подсказка для секции {}: {}'.format(ref['section'], hint))
        boundary_disagreement = hint == 'INSIDE_FUNCTION' and location['status'] == 'FUNCTION_START'
        actual_location = 'USER_INTERIOR_GHIDRA_START' if boundary_disagreement else location['status']
        candidates = {}
        if old:
            for field in indices:
                key = old.get(field)
                if not key:
                    continue
                for target in indices[field].get(key, ()):
                    code = _code_evidence(old, target)
                    if not code:
                        continue
                    candidate = candidates.get(target['rva'])
                    if candidate is not None:
                        if CODE_ORDER[code] < CODE_ORDER[candidate['code_evidence']]:
                            candidate['code_evidence'] = code
                        continue
                    cfg_diff = _cfg_diagnostics(old, target)
                    info = {
                        'target_function_rva': target['rva'],
                        'target_name': target.get('name', ''),
                        'code_evidence': code,
                        'evidence': [code],
                        'cfg_agrees': cfg_diff == {} if cfg_diff is not None else None,
                        'cfg_differences': cfg_diff,
                        'abi_hypothesis_differs': _abi_risk(old, target),
                    }
                    info.update(_context(old, target, anchors, callers_known, target_by_rva))
                    info.update(reference_evidence(old, target,
                                                   reference_frequency_known, reference_frequency_target))
                    info.update(local_layout_evidence(_rva(old['rva']), _rva(target['rva']),
                                                      sorted_anchors, anchor_positions))
                    candidates[target['rva']] = info
        rank_contrastive(list(candidates.values()))
        ranked = sorted(candidates.values(), key=lambda c: rank_key(c, CODE_ORDER))
        rank_explanation = explain_difference(ranked[0], ranked[1] if len(ranked) > 1 else None,
                                              CODE_ORDER) if ranked else ['Не удалось найти кандидатов.']
        for position, candidate in enumerate(ranked, 1):
            candidate['rank_position'] = position
            candidate['rank_is_verified'] = False


        if signature != 'SIGNATURE_MATCH':
            status = 'SOURCE_NOT_VALIDATED'
        elif len(owners) > 1:
            status = 'AMBIGUOUS_SOURCE_OWNER'
        elif not owners:
            status = 'SOURCE_NOT_LOCATED'
        elif actual_location in ('INSIDE_FUNCTION', 'USER_INTERIOR_GHIDRA_START'):
            status = 'INTERIOR_NEEDS_ALIGNMENT'
        elif not ranked:
            status = 'UNRESOLVED'
        elif len(ranked) != 1:
            status = 'AMBIGUOUS_REVIEW'
        elif ranked[0]['cfg_differences']:
            status = 'CONFLICT_REVIEW'
        elif ranked[0]['abi_hypothesis_differs'] is True:
            status = 'ABI_RISK_REVIEW'
        elif (ranked[0]['code_evidence'] == 'EXACT_INSTRUCTIONS' and old and
              byte_counts_known[old.get('byte_sha256')] == 1 and
              byte_counts_target[old.get('byte_sha256')] == 1):
            status = 'EXACT_BYTES_UNIQUE_REVIEW'
        elif (ranked[0]['context_anchor_agreements'] >= 2 and
              ranked[0]['context_anchor_agreements'] == ranked[0]['context_anchor_tested']):
            status = 'CONTEXT_CORROBORATED_REVIEW'
        else:
            status = 'UNIQUE_CANDIDATE_REVIEW'
        records.append({
            'section': ref['section'], 'name': ref['name'],
            'reference_rva': ref['old_rva_text'], 'signature_check': signature,
            'location_status': actual_location, 'ghidra_location_status': location['status'],
            'user_location_hint': hint, 'source_owners': owners,
            'alias_names': aliases.get(ref['old_rva'], []),
            'candidate_count': len(ranked), 'candidates': ranked,
            'candidates_truncated': False, 'preview_count': min(PREVIEW_COUNT, len(ranked)),
            'top_vs_runner_up': rank_explanation,
            'status': status,
            'warning': ('User/Ghidra boundary disagreement; never transfer an interior offset.'
                        if boundary_disagreement else
                        'Interior RVA not transferred; instruction-level alignment required.'
                        if actual_location == 'INSIDE_FUNCTION' else
                        'Unverified candidate(s), code/CFG features are correlated; ABI not proven.'),
        })

    # Detect competing *distinct source addresses* pointing to the same target.
    # Aliases sharing an original RVA are intentionally not a conflict.
    claims = defaultdict(lambda: defaultdict(set))
    for rec in records:
        for candidate in rec['candidates']:
            claims[_rva(candidate['target_function_rva'])][_rva(rec['reference_rva'])].add(rec['name'])
    conflict_candidates = 0
    for rec in records:
        old_rva = _rva(rec['reference_rva'])
        for candidate in rec['candidates']:
            distinct_claims = claims[_rva(candidate['target_function_rva'])]
            competing = sorted(x for x in distinct_claims if x != old_rva)
            candidate['competing_reference_rvas'] = ['0x{:X}'.format(x) for x in competing]
            if competing:
                conflict_candidates += 1
        rec['top_candidate_has_competitors'] = bool(
            rec['candidates'] and rec['candidates'][0]['competing_reference_rvas'])
    return {
        'evidence_schema': EVIDENCE_SCHEMA,
        'items': records,
        'counts': dict(Counter(r['status'] for r in records)),
        'diagnostics': {'unique_exact_byte_anchors': len(anchors),
                        'total_candidates': sum(r['candidate_count'] for r in records),
                        'candidates_with_competing_sources': conflict_candidates,
                        'entries_with_multiple_candidates': sum(r['candidate_count'] > 1 for r in records),
                        'entries_with_string_support': sum(any((x.get('strings_shared') or 0) > 0 for x in r['candidates']) for r in records),
                        'entries_with_contrastive_context': sum(any((x.get('contrastive_anchor_matches') or 0) > 0 for x in r['candidates']) for r in records),
                        'entries_with_contrastive_strings': sum(any((x.get('contrastive_string_matches') or 0) > 0 for x in r['candidates']) for r in records)},
        'candidate_policy': 'diagnostic_only_no_toml_rewrite',
        'ranking_note': ('Code signatures are correlated; structural and ABI results are diagnostics, '
                         'not independent probabilities. Full candidate lists are retained.'),
    }


def write_evidence(path_json, path_csv, evidence):
    """Atomic JSON and UTF-8-BOM CSV; old JSON is never modified in place."""
    path_json, path_csv = Path(path_json), Path(path_csv)
    path_json.parent.mkdir(parents=True, exist_ok=True)
    path_csv.parent.mkdir(parents=True, exist_ok=True)
    temp_json = path_json.with_name(path_json.name + '.partial')
    temp_json.write_text(json.dumps(evidence, ensure_ascii=False, indent=2), encoding='utf-8')
    os.replace(temp_json, path_json)
    temp_csv = path_csv.with_name(path_csv.name + '.partial')
    columns = ('section', 'name', 'reference_rva', 'signature_check', 'location_status',
               'source_function_rva', 'offset_inside_function', 'alias_names', 'candidate_count',
               'candidate_preview', 'top_code_evidence', 'top_context_anchors',
               'top_candidate_has_competitors', 'status', 'note', 'top_vs_runner_up',
               'top_strings_shared', 'top_contrastive_anchor_matches', 'top_local_layout_support', 'vt_status', 'vt_matches', 'bsim_status', 'bsim_matches')
    with temp_csv.open('w', encoding='utf-8-sig', newline='') as fp:
        writer = csv.DictWriter(fp, fieldnames=columns)
        writer.writeheader()
        for record in evidence['items']:
            owners = record['source_owners']
            preview = record['candidates'][:PREVIEW_COUNT]
            top = preview[0] if preview else None
            writer.writerow({
                'section': record['section'], 'name': record['name'],
                'reference_rva': record['reference_rva'],
                'signature_check': record['signature_check'],
                'location_status': record['location_status'],
                'source_function_rva': owners[0]['rva'] if len(owners) == 1 else '',
                'offset_inside_function': (hex(owners[0]['offset']) if len(owners) == 1 and owners[0]['offset'] else ''),
                'alias_names': '; '.join(record['alias_names']),
                'candidate_count': record['candidate_count'],
                'candidate_preview': '; '.join(c['target_function_rva'] for c in preview),
                'top_code_evidence': top['code_evidence'] if top else '',
                'top_context_anchors': (str(top['context_anchor_agreements']) + '/' +
                                        str(top['context_anchor_tested']) if top else ''),
                'top_candidate_has_competitors': record['top_candidate_has_competitors'],
                'status': record['status'], 'note': record['warning'],
                'top_vs_runner_up': '; '.join(record['top_vs_runner_up']),
                'top_strings_shared': top.get('strings_shared') if top else '',
                'top_contrastive_anchor_matches': top.get('contrastive_anchor_matches') if top else '',
                'top_local_layout_support': top.get('local_layout_supporting_anchors') if top else '',
                'vt_status': record.get('vt_status', ''),
                'vt_matches': '; '.join(x['target_function_rva'] for x in record.get('vt_matches', [])),
                'bsim_status': record.get('bsim_status', ''),
                'bsim_matches': '; '.join(x['target_function_rva'] for x in record.get('bsim_matches', [])),
            })
    os.replace(temp_csv, path_csv)

    # The complete candidate table has one row per candidate (no 12-item limit).
    details = path_json.parent/'candidate_comparison.csv'
    tmp_details = details.with_name(details.name + '.partial')
    columns = ('section', 'name', 'reference_rva', 'rank_position', 'target_function_rva',
               'code_evidence', 'cfg_agrees', 'abi_hypothesis_differs',
               'context_status', 'context_discrimination', 'context_anchor_agreements',
               'context_anchor_tested', 'contrastive_anchor_matches', 'strings_status',
               'strings_shared', 'contrastive_string_matches', 'data_types_shared',
               'local_layout_supporting_anchors', 'local_layout_nearby_anchors',
               'local_layout_delta_hex', 'competing_reference_rvas', 'rank_is_verified',
               'vt_methods', 'bsim_similarity', 'bsim_confidence')
    with tmp_details.open('w', encoding='utf-8-sig', newline='') as fp:
        writer = csv.DictWriter(fp, fieldnames=columns)
        writer.writeheader()
        for rec in evidence['items']:
            for candidate in rec['candidates']:
                writer.writerow({
                    'section': rec['section'], 'name': rec['name'],
                    'reference_rva': rec['reference_rva'],
                    **{field: ('; '.join(candidate.get(field) or []) if field in ('competing_reference_rvas', 'vt_methods')
                               else candidate.get(field)) for field in columns if field not in
                       ('section', 'name', 'reference_rva')},
                })
    os.replace(tmp_details, details)
