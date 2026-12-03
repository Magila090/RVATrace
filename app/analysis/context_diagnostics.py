"""Contrastive evidence for candidate *review*, not automatic RVA relocation.

String tokens and data-type tokens come from a Ghidra inventory, and contain
hashes rather than raw string contents or global addresses. Reference features
are considered unavailable when extraction was incomplete or truncated.
"""
from bisect import bisect_left, bisect_right
from collections import Counter


def as_rva(value):
    return int(value, 0) if isinstance(value, str) else int(value)


def _usable_tokens(row, key):
    if row is None or row.get('reference_features_status') != 'OK' or row.get('reference_features_truncated'):
        return None
    values = row.get(key)
    if not isinstance(values, list):
        return None
    return set(v for v in values if isinstance(v, str) and v.startswith(('S:', 'D:')))


def reference_evidence(old, new, known_frequency, target_frequency):
    """Two independent categories: string identity (strong hint), datatype (weak)."""
    result = {}
    for key, label in (('string_reference_tokens', 'strings'), ('data_reference_tokens', 'data_types')):
        a, b = _usable_tokens(old, key), _usable_tokens(new, key)
        if a is None or b is None:
            result.update({label + '_status': 'UNAVAILABLE',
                           label + '_shared': None, label + '_source': None,
                           label + '_target': None, label + '_matched_tokens': []})
            continue
        # Exclude globally common tokens: an identical 'char[]' alone proves little.
        fa, fb = known_frequency[key], target_frequency[key]
        common_threshold_a = max(8, known_frequency['__total__'] // 100)
        common_threshold_b = max(8, target_frequency['__total__'] // 100)
        informative = lambda token: fa[token] <= common_threshold_a and fb[token] <= common_threshold_b
        fa_tokens = {v for v in a if informative(v)}
        fb_tokens = {v for v in b if informative(v)}
        shared = sorted(fa_tokens & fb_tokens)
        result.update({label + '_status': 'AVAILABLE', label + '_shared': len(shared),
                       label + '_source': len(fa_tokens), label + '_target': len(fb_tokens),
                       label + '_matched_tokens': shared})
    return result


def frequency_index(rows):
    counts = {'__total__': len(rows)}
    for field in ('string_reference_tokens', 'data_reference_tokens'):
        freq = Counter()
        for row in rows:
            values = _usable_tokens(row, field)
            if values is not None:
                freq.update(values)
        counts[field] = freq
    return counts


def local_layout_evidence(source_rva, target_rva, sorted_anchors, old_positions,
                          radius=0x8000):
    """Exact-byte anchor local delta agreement only; cannot validate equivalence."""
    left = bisect_left(old_positions, source_rva - radius)
    right = bisect_right(old_positions, source_rva + radius)
    nearby = sorted_anchors[left:right]
    delta = target_rva - source_rva
    other = [(s, t) for (s, t) in nearby if s != source_rva]
    support = sum(t - s == delta for s, t in other)
    return {'local_layout_status': 'AVAILABLE' if other else 'UNAVAILABLE',
            'local_layout_supporting_anchors': support,
            'local_layout_nearby_anchors': len(other),
            'local_layout_delta_hex': ('+' if delta >= 0 else '-') + '0x{:X}'.format(abs(delta))}


def rank_contrastive(candidates):
    """Add candidate-set relative evidence; common evidence gets no bonus."""
    counts = Counter()
    counts_strings = Counter()
    for candidate in candidates:
        counts.update(set(candidate.get('matched_anchor_edges') or []))
        counts_strings.update(set(candidate.get('strings_matched_tokens') or []))
    length = len(candidates)
    for candidate in candidates:
        edges = set(candidate.get('matched_anchor_edges') or [])
        strings = set(candidate.get('strings_matched_tokens') or [])
        candidate['contrastive_anchor_matches'] = sum(counts[x] < length for x in edges) if length > 1 else None
        candidate['contrastive_string_matches'] = sum(counts_strings[x] < length for x in strings) if length > 1 else None
        if length <= 1:
            candidate['context_discrimination'] = 'SINGLE_CANDIDATE'
        elif not edges:
            candidate['context_discrimination'] = 'UNAVAILABLE'
        elif candidate['contrastive_anchor_matches']:
            candidate['context_discrimination'] = 'DISTINGUISHING'
        else:
            candidate['context_discrimination'] = 'NON_DISCRIMINATING'
        candidate['data_type_note'] = 'Data-type tokens are weak heuristics, not global object identities.'
    return candidates


def rank_key(candidate, code_order):
    # Candidate address is *only* a deterministic tie break, never a rationale.
    return (code_order[candidate['code_evidence']],
            candidate['abi_hypothesis_differs'] is True,
            bool(candidate['cfg_differences']),
            -(candidate.get('contrastive_string_matches') or 0),
            -(candidate.get('contrastive_anchor_matches') or 0),
            -(candidate.get('strings_shared') or 0),
            -(candidate.get('local_layout_supporting_anchors') or 0),
            -(candidate.get('context_anchor_agreements') or 0),
            candidate['context_anchor_tested'] - candidate['context_anchor_agreements'],
            -(candidate.get('data_types_shared') or 0),
            as_rva(candidate['target_function_rva']))


def explain_difference(first, second, code_order):
    if second is None:
        return ['Только один кандидат; независимое подтверждение всё равно требуется.']
    # Use the exact same priority order as rank_key, excluding the RVA tie-break.
    messages = (
        'У первого сильнее совпадение кода',
        'У первого меньше гипотетических рисков ABI',
        'У первого меньше расхождений CFG',
        'У первого больше различающих совпадений строк',
        'У первого больше различающих связей вызовов',
        'У первого больше совпадений строк',
        'У первого больше локальных якорей с тем же сдвигом',
        'У первого больше совпадений якорей',
        'У первого меньше несовпавших якорей',
        'У первого больше совпадений типов данных',
    )
    a, b = rank_key(first, code_order), rank_key(second, code_order)
    for i, message in enumerate(messages):
        if a[i] != b[i]:
            return [message, 'Это диагностический приоритет, не доказательство эквивалентности.']
    return ['Ничего, кроме детерминированного порядка адресов, не различает первых кандидатов.']
