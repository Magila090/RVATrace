"""Aggregate comparison of independently analyzed DLLs, without hook configurations."""
import json
from collections import defaultdict
from pathlib import Path
import os

COMPARISON_SCHEMA = 3


def _index(rows, field):
    groups = defaultdict(list)
    for row in rows:
        if row.get(field):
            groups[row[field]].append(row)
    return groups


def compare_inventories(old_rows, new_rows):
    old_bytes = _index(old_rows, 'byte_sha256')
    new_bytes = _index(new_rows, 'byte_sha256')
    shared = set(old_bytes) & set(new_bytes)
    exact_unique_keys = {k for k in shared if len(old_bytes[k]) == 1 and len(new_bytes[k]) == 1}
    exact_old_ids = {id(old_bytes[k][0]) for k in exact_unique_keys}
    exact_new_ids = {id(new_bytes[k][0]) for k in exact_unique_keys}
    remaining_old = [row for row in old_rows if id(row) not in exact_old_ids]
    remaining_new = [row for row in new_rows if id(row) not in exact_new_ids]
    old_mnem = _index(remaining_old, 'mnemonic_sha256')
    new_mnem = _index(remaining_new, 'mnemonic_sha256')
    mnem_unique_keys = {k for k in old_mnem.keys() & new_mnem.keys()
                        if len(old_mnem[k]) == 1 and len(new_mnem[k]) == 1}
    structural = 0
    for key in mnem_unique_keys:
        a, b = old_mnem[key][0], new_mnem[key][0]
        # The mnemonic sequence alone is not a verified match; include simple shape constraints.
        x, y = a.get('body_bytes', 0), b.get('body_bytes', 0)
        if a.get('instruction_count') == b.get('instruction_count') and x and y and abs(x-y)/max(x,y) <= 0.10:
            structural += 1
    return {
        'comparison_schema': COMPARISON_SCHEMA,
        'known_functions': len(old_rows),
        'target_functions': len(new_rows),
        'unique_identical_instruction_bytes': len(exact_unique_keys),
        'shared_byte_hash_groups_with_duplicates': len(shared - exact_unique_keys),
        'unpaired_known_functions_after_unique_byte_check': len(remaining_old),
        'unpaired_target_functions_after_unique_byte_check': len(remaining_new),
        'additional_unique_mnemonic_shape_candidates': structural,
        'note': ('Это только агрегатные признаки схожести. Идентичные инструкции не доказывают '
                 'одинаковое назначение или ABI; новых RVA перехватов здесь нет.')
    }


def write_comparison(known_rows, target_rows, path):
    data = compare_inventories(known_rows, target_rows)
    destination = Path(path)
    temp = destination.with_name(destination.name + '.partial')
    temp.write_text(json.dumps(data, ensure_ascii=False, indent=2), encoding='utf-8')
    os.replace(temp, destination)
    return data
