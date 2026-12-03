"""Interpret reference RVAs using actual Ghidra function address sets.

Function bodies can have gaps; do not infer containment from body_bytes alone.
This is a read-only diagnostic mapping, NOT a relocation of interior pointers.
"""
from collections import Counter, defaultdict


def _as_int(value):
    return int(value, 0) if isinstance(value, str) else int(value)


def locate_reference_rva(rva, inventory):
    """Return exact start, interior ownership, missing, or unknown body info.

    Supports multiple overlapping Ghidra function bodies conservatively.
    """
    exact = [row for row in inventory if _as_int(row['rva']) == rva]
    if exact:
        return {'status': 'FUNCTION_START', 'owners': [
            {'rva': row['rva'], 'name': row.get('name', ''), 'offset': 0} for row in exact]}
    inside = []
    missing_ranges = False
    for row in inventory:
        ranges = row.get('body_ranges')
        if ranges is None:
            missing_ranges = True
            continue
        for pair in ranges:
            if (isinstance(pair, list) and len(pair) == 2 and
                    _as_int(pair[0]) <= rva <= _as_int(pair[1])):
                inside.append({'rva': row['rva'], 'name': row.get('name', ''),
                               'offset': rva - _as_int(row['rva'])})
                break
    if inside:
        return {'status': 'INSIDE_FUNCTION' if len(inside) == 1 else 'OVERLAPPING_FUNCTION_BODIES',
                'owners': inside}
    return {'status': 'BODY_RANGES_UNAVAILABLE' if missing_ranges else 'NOT_IN_GHIDRA_FUNCTION',
            'owners': []}


def validate_inventory_features(inventory):
    """Inventory completeness and separately measured feature availability."""
    results = Counter()
    for row in inventory:
        results['functions'] += 1
        if row.get('inventory_schema') == 2:
            results['v2_functions'] += 1
        if row.get('body_ranges') is not None:
            results['body_ranges_available'] += 1
        if row.get('bytes_readable') and row.get('byte_sha256'):
            results['machine_bytes_available'] += 1
        if row.get('semantic_status') == 'OK' and row.get('semantic_sha256'):
            results['semantic_available'] += 1
        if row.get('normalized_status') == 'OK' and row.get('normalized_sha256'):
            results['normalized_available'] += 1
        if row.get('cfg_status') == 'OK':
            results['cfg_available'] += 1
        if row.get('cfg_status') == 'ERROR':
            results['cfg_errors'] += 1
        if row.get('reference_features_status') == 'OK':
            results['references_processed'] += 1
            if row.get('reference_features_truncated'):
                results['references_truncated'] += 1
            else:
                results['reference_features_complete'] += 1
        if row.get('reference_features_status') == 'ERROR':
            results['reference_feature_errors'] += 1
        if row.get('string_reference_tokens'):
            results['functions_with_string_references'] += 1
        if row.get('data_reference_tokens'):
            results['functions_with_data_references'] += 1
        if row.get('abi_hypothesis'):
            results['abi_hypotheses_available'] += 1
    return dict(results)


def alias_groups(refs):
    by_rva = defaultdict(list)
    for ref in refs:
        by_rva[ref['old_rva']].append(ref['name'])
    return {rva: names for rva, names in by_rva.items() if len(names) > 1}
