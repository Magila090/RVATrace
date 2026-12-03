"""v0.8 regression: semantic operands, anchored calls, conflicts, full candidate retention."""
import csv
import json
from pathlib import Path
import tempfile

from app.core.analyzer_app import load_location_hints
from app.analysis.comparison_evidence import build_evidence, write_evidence


def row(rva, byte_hash, semantic, normalized, calls=None, **extra):
    return {
        'rva': '0x{:X}'.format(rva), 'name': 'FUN_{:X}'.format(rva),
        'inventory_schema': 2, 'body_ranges': [['0x{:X}'.format(rva), '0x{:X}'.format(rva+0x30)]],
        'byte_sha256': byte_hash, 'bytes_readable': True,
        'mnemonic_sha256': 'm-' + str(semantic), 'normalized_sha256': normalized,
        'normalized_status': 'OK', 'semantic_sha256': semantic,
        'semantic_status': 'OK', 'body_bytes': 48, 'instruction_count': 12,
        'cfg_status': 'OK', 'cfg_blocks': 4, 'cfg_edges': 3, 'cfg_terminal_blocks': 2,
        'cfg_backward_edges': 0, 'abi_hypothesis': {'parameter_count': 2, 'calling_convention': 'default'},
        'direct_call_targets': ['0x{:X}'.format(t) for t in (calls or [])],
        'direct_call_targets_truncated': False,
        **extra,
    }


def ref(section, rva, name):
    return {'section': section, 'old_rva': rva, 'old_rva_text': '0x{:X}'.format(rva), 'name': name}


def run():
    old = [row(0x1000, 'old-A', 'sem-A', 'norm', calls=[0x1100]),
           row(0x1100, 'unique-B', 'sem-B', 'norm-B'),
           row(0x1200, 'unique-CALLER', 'sem-C', 'norm-C', calls=[0x1000]),
           row(0x1300, 'other-source', 'sem-Z', 'norm-D')]
    new = [row(0x2000, 'new-A', 'sem-A', 'norm', calls=[0x2100]),
           row(0x2010, 'new-Y', 'sem-A', 'norm', calls=[]),
           row(0x2100, 'unique-B', 'sem-B', 'norm-B'),
           row(0x2200, 'unique-CALLER', 'sem-C', 'norm-C', calls=[0x2000]),
           row(0x2300, 'new-Z', 'sem-Z', 'norm-D')]
    # The conflicting bodies at 0x2000 and 0x2010 here are only fake input metadata.
    references = [ref('A', 0x1000, 'FuncA'), ref('B', 0x1100, 'FuncB'),
                  ref('ALIAS', 0x1100, 'FuncB_Alias'), ref('D', 0x1300, 'FuncD')]
    checks = [{'section': r['section'], 'signature_check': 'SIGNATURE_MATCH'} for r in references]
    evidence = build_evidence(references, checks, old, new)
    a, b, alias, d = evidence['items']
    assert evidence['evidence_schema'] == 4
    assert a['candidate_count'] == 2
    assert a['status'] == 'AMBIGUOUS_REVIEW'
    assert a['candidates'][0]['target_function_rva'] == '0x2000'
    assert a['candidates'][0]['code_evidence'] == 'SEMANTIC_OPERANDS'
    assert a['candidates'][0]['context_anchor_agreements'] == 2
    assert a['candidates'][0]['context_anchor_tested'] == 2
    assert a['candidates'][1]['context_anchor_agreements'] == 0
    assert b['status'] == 'EXACT_BYTES_UNIQUE_REVIEW'
    assert alias['status'] == 'EXACT_BYTES_UNIQUE_REVIEW'
    assert b['candidates'][0]['competing_reference_rvas'] == []
    assert d['status'] == 'UNIQUE_CANDIDATE_REVIEW'
    assert evidence['diagnostics']['unique_exact_byte_anchors'] == 2

    # Structural contradictions are retained for inspection, not silently discarded.
    conflict_cfg = row(0x9999, 'new-cfg', 'sem-A', 'norm')
    conflict_cfg['cfg_edges'] = 12
    evidence_cfg = build_evidence([ref('A', 0x1000, 'FuncA')], [checks[0]],
                                  [old[0]], [conflict_cfg])
    assert evidence_cfg['items'][0]['candidate_count'] == 1
    assert evidence_cfg['items'][0]['status'] == 'CONFLICT_REVIEW'
    assert evidence_cfg['items'][0]['candidates'][0]['cfg_differences']['cfg_edges'] == [3, 12]

    # Every matching candidate is retained, even if there are far more than 12.
    many = [row(0x3000+i*0x100, 'multi'+str(i), 'sem-else', 'same') for i in range(40)]
    many_result = build_evidence([ref('X', 0x1300, 'Many')],
                                 [{'section': 'X', 'signature_check': 'SIGNATURE_MATCH'}],
                                 [row(0x1300, 'none', 'bad', 'same')], many)
    item = many_result['items'][0]
    assert item['candidate_count'] == len(item['candidates']) == 40
    assert item['preview_count'] == 12 and not item['candidates_truncated']

    # A user can override a Ghidra start interpretation without editing TOML.
    hints_result = build_evidence([ref('A', 0x1000, 'FuncA')], [checks[0]], old, new,
                                  location_hints={'A': 'INSIDE_FUNCTION'})
    hint = hints_result['items'][0]
    assert hint['location_status'] == 'USER_INTERIOR_GHIDRA_START'
    assert hint['ghidra_location_status'] == 'FUNCTION_START'
    assert hint['status'] == 'INTERIOR_NEEDS_ALIGNMENT'

    # Deliberate shared original RVA is allowed; distinct RVAs claiming the same
    # new function are reported as a collision, never silently chosen.
    old_conflict = [row(0x4000, 'old-1', 'same-S', 'same-N'),
                    row(0x5000, 'old-2', 'same-S', 'same-N')]
    new_conflict = [row(0x6000, 'new-1', 'same-S', 'same-N')]
    cr = [ref('ONE', 0x4000, 'One'), ref('TWO', 0x5000, 'Two'),
          ref('ONE_ALIAS', 0x4000, 'OneAlias')]
    cks = [{'section': r['section'], 'signature_check': 'SIGNATURE_MATCH'} for r in cr]
    conflict = build_evidence(cr, cks, old_conflict, new_conflict)
    assert conflict['items'][0]['candidates'][0]['competing_reference_rvas'] == ['0x5000']
    assert conflict['items'][1]['candidates'][0]['competing_reference_rvas'] == ['0x4000']
    assert len(conflict['items'][2]['candidates'][0]['competing_reference_rvas']) == 1

    with tempfile.TemporaryDirectory() as temp:
        root = Path(temp)
        write_evidence(root/'full.json', root/'preview.csv', many_result)
        assert len(json.loads((root/'full.json').read_text())['items'][0]['candidates']) == 40
        with (root/'preview.csv').open(encoding='utf-8-sig', newline='') as f:
            preview = list(csv.DictReader(f))
        assert len(preview) == 1
        assert len(preview[0]['candidate_preview'].split('; ')) == 12
        path = root/'hints.json'
        path.write_text('{"A":"INSIDE_FUNCTION"}')
        assert load_location_hints(path) == {'A':'INSIDE_FUNCTION'}
        path.write_text('{"A":"EXACT"}')
        try:
            load_location_hints(path)
        except ValueError:
            pass
        else:
            raise AssertionError('Unsupported hints must fail')
    # v0.7 inventories without semantic fields remain compatible with v0.8.
    legacy_old = [{k: v for k, v in old[0].items() if not k.startswith('semantic_')}]
    legacy_new = [{k: v for k, v in new[0].items() if not k.startswith('semantic_')}]
    legacy = build_evidence([ref('A', 0x1000, 'FuncA')], [checks[0]], legacy_old, legacy_new)
    assert legacy['items'][0]['candidates'][0]['code_evidence'] == 'NORMALIZED_SHAPE'
    print('PASS v0.8: complete candidates, contextual anchor corroboration, boundary hints, collisions, legacy data')


if __name__ == '__main__':
    run()
