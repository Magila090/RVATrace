"""v0.9.4: synthetic, independently labelled cases (NOT real-world accuracy proof)."""
import csv
from copy import deepcopy
import json
from pathlib import Path
import tempfile

from app.analysis.candidate_engine import build_matching_review, write_matching_review
from app.diagnostics.matching_quality import evaluate_matching_quality, save_matching_quality
from matching_dashboard import load_matching


def inv(rva, byte_hash, call_targets=None, strings=None):
    return {
        'rva': '0x{:X}'.format(rva), 'name': 'FUN_{:X}'.format(rva),
        'byte_sha256': byte_hash, 'bytes_readable': True,
        'semantic_sha256': 'same_sim', 'semantic_status': 'OK',
        'normalized_sha256': 'same_norm', 'normalized_status': 'OK',
        'mnemonic_sha256': 'same_mnem', 'body_bytes': 100,
        'instruction_count': 25, 'call_instructions': len(call_targets or []),
        'branch_instructions': 2, 'terminal_instructions': 1,
        'cfg_status': 'OK', 'cfg_blocks': 3, 'cfg_edges': 2,
        'cfg_terminal_blocks': 1, 'cfg_backward_edges': 0,
        'abi_hypothesis': {'parameter_count': 1, 'calling_convention': 'unknown'},
        'direct_call_targets': ['0x{:X}'.format(n) for n in (call_targets or [])],
        'direct_call_targets_truncated': False,
        'reference_features_status': 'OK', 'reference_features_truncated': False,
        'string_reference_tokens': strings or [], 'data_reference_tokens': [],
    }


def make_fixture():
    # Independently assigned truth (0x210), not inferred from a score.
    known = [inv(0x100, 'source', [0x110], ['S:distinct']),
             inv(0x110, 'unique_anchor', [], []), inv(0x130, 'another_source', [], [])]
    target = [inv(0x210, 'right', [0x310], ['S:distinct']),
              inv(0x220, 'decoy', [], []),
              inv(0x310, 'unique_anchor', [], []),
              inv(0x320, 'other', [], []),
              inv(0x400, 'source_second', [], [])]
    doc = {'evidence_schema': 5, 'items': [
        {'section': 'A', 'name': 'KnownA', 'reference_rva': '0x100',
         'signature_check': 'SIGNATURE_MATCH', 'location_status': 'FUNCTION_START',
         'source_owners': [{'rva': '0x100', 'name': 'FUN_100', 'offset': 0}],
         'candidates': [{'target_function_rva': '0x220', 'code_evidence': 'SEMANTIC_OPERANDS',
                         'bsim_similarity': 1.0, 'vt_methods': []}],
         'vt_matches': [{'target_function_rva': '0x210',
                         'methods': ['Exact Function Instructions Match']}],
         'bsim_matches': [{'target_function_rva': '0x210', 'similarity': 1.0, 'confidence': 0.6},
                          {'target_function_rva': '0x220', 'similarity': 1.0, 'confidence': 0.6},
                          {'target_function_rva': '0x320', 'similarity': 0.9, 'confidence': 0.2}]},
        {'section': 'B', 'name': 'KnownB', 'reference_rva': '0x130',
         'signature_check': 'SIGNATURE_MATCH', 'location_status': 'FUNCTION_START',
         'source_owners': [{'rva': '0x130', 'name': 'FUN_130', 'offset': 0}],
         'candidates': [{'target_function_rva': '0x400', 'code_evidence': 'SEMANTIC_OPERANDS'}],
         'vt_matches': [], 'bsim_matches': []},
    ]}
    truth = {'schema': 'dll_analyzer_ground_truth_v1', 'cases': [
        {'section': 'A', 'target_rvas': ['0x210']},
        {'section': 'B', 'target_rvas': ['0x400']}]}
    return doc, known, target, truth


def run():
    evidence, known, target, truth = make_fixture()
    original = deepcopy(evidence)
    review = build_matching_review(evidence, known, target)
    assert evidence == original, 'original evidence was mutated'
    assert review['inventory_context'] is True
    first = review['items'][0]
    assert first['original_candidate_count'] == 1
    assert first['union_candidate_count'] == 3, first
    assert first['matching_top_rva'] == '0x210', [(x['target_function_rva'], x['diagnostic_score'])
                                                  for x in first['matching_candidates']]
    assert first['top_changed'] is True
    assert first['decision'] == 'DISTINGUISHED_REVIEW', first['decision']
    assert first['matching_candidates'][0]['rank_is_verified'] is False
    assert 'OWN' not in first['matching_candidates'][0]['sources']
    assert sorted(first['matching_candidates'][0]['sources']) == ['BSIM', 'VT']
    # A new BSim-only address remains visible but unverified.
    assert any(c['target_function_rva'] == '0x320' for c in first['matching_candidates'])
    assert not review['items'][1]['top_changed']
    assert review['summary']['added_candidates_from_vt_or_bsim'] == 2
    assert review['summary']['top_claim_conflict_entries'] == 0
    metrics, case_rows = evaluate_matching_quality(evidence, review, truth)
    assert metrics['baseline']['top1_correct'] == 1
    assert metrics['v094']['top1_correct'] == 2
    assert metrics['delta']['top1_correct'] == 1
    assert metrics['baseline']['top3_correct'] == 1
    assert metrics['v094']['top3_correct'] == 2
    assert len(case_rows) == 2
    # The offline review sees the union but must not pretend to have new shape data.
    offline = build_matching_review(evidence)
    assert offline['summary']['union_candidates'] == 4
    assert all(x['decision'] == 'OFFLINE_LIMITED_REVIEW' for x in offline['items'])
    # Wrong/invalid target addresses are rejected when a true target inventory exists.
    foreign = deepcopy(evidence)
    foreign['items'][0]['bsim_matches'].append({'target_function_rva': '0xBADF00D',
                                               'similarity': .99, 'confidence': 1})
    review2 = build_matching_review(foreign, known, target)
    assert 'NOT_A_TARGET_FUNCTION_START' in [x['reason']
        for x in review2['items'][0]['rejected_rvas']]
    # A source interior hint must NEVER be promoted into verified relocation.
    inside = deepcopy(evidence)
    inside['items'][0]['location_status'] = 'USER_INTERIOR_GHIDRA_START'
    interior = build_matching_review(inside, known, target)
    assert interior['items'][0]['decision'] == 'INTERIOR_ALIGNMENT_REQUIRED'
    # Both aliases of the same source RVA may legitimately point to one target.
    aliases = deepcopy(evidence)
    aliases['items'][1]['reference_rva'] = '0x100'
    aliases['items'][1]['source_owners'] = [{'rva':'0x100'}]
    aliases['items'][1]['candidates'][0]['target_function_rva'] = '0x210'
    alias_review = build_matching_review(aliases, known, target)
    assert alias_review['summary']['top_claim_conflict_entries'] == 0
    # Deliberately clashing independent source RVA is a review condition.
    colliding = deepcopy(evidence)
    colliding['items'][1]['candidates'][0]['target_function_rva'] = '0x210'
    collision_review = build_matching_review(colliding, known, target)
    assert collision_review['summary']['top_claim_conflict_entries'] == 2
    assert collision_review['items'][0]['decision'] == 'TOP_COLLISION_REVIEW'
    with tempfile.TemporaryDirectory() as tmp:
        tmp = Path(tmp)
        stats = write_matching_review(tmp, review)
        assert stats['entries'] == 2
        assert load_matching(tmp/'matching_review.json')['items'][0]['matching_top_rva'] == '0x210'
        with (tmp/'matching_candidates.csv').open(encoding='utf-8-sig') as inp:
            assert len(list(csv.DictReader(inp))) == 4
        evidence_path, truth_path = tmp/'evidence_report.json', tmp/'truth.json'
        evidence_path.write_text(json.dumps(evidence), encoding='utf-8')
        truth_path.write_text(json.dumps(truth), encoding='utf-8')
        quality = save_matching_quality(evidence_path, tmp/'matching_review.json',
                                        truth_path, tmp/'quality')
        assert quality['v094']['top1_correct'] == 2
        # Reject mismatched pairs; no accidental ground truth on unrelated reports.
        altered = deepcopy(evidence)
        altered['items'][0]['name'] = 'CHANGED'
        try:
            evaluate_matching_quality(altered, review, truth)
            raise AssertionError('unrelated report accepted')
        except ValueError as err:
            assert 'не соответствует' in str(err)
    print('PASS v0.9.4: union, contrastive ranking, interior/alias/collision guards, truth metrics')


if __name__ == '__main__':
    run()
