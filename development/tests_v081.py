"""v0.8.1 tests: contrastive context, tokens, layout, report completeness."""
import csv
import json
from pathlib import Path
import tempfile

from app.analysis.comparison_evidence import build_evidence, write_evidence
from tests_v08 import row, ref


def with_refs(base, strings=None, data=None, status='OK', truncated=False):
    base = dict(base)
    base['reference_features_status'] = status
    base['reference_features_truncated'] = truncated
    base['string_reference_tokens'] = strings if strings is not None else []
    base['data_reference_tokens'] = data if data is not None else []
    return base


def check_many(candidates, original, anchors=()):
    refs = [ref('SRC', 0x1000, 'Example')]
    matches = [{'section': 'SRC', 'signature_check': 'SIGNATURE_MATCH'}]
    return build_evidence(refs, matches, [original] + [x for x, _ in anchors],
                          candidates + [y for _, y in anchors])['items'][0]


def run():
    # Identical links to the same globally verified callee do not distinguish candidates.
    old = row(0x1000, 'old', 'same', 'same-normalized', calls=[0x110000])
    unique_old = row(0x110000, 'anchor-byte', 'anchor', 'anc-norm')
    unique_new = row(0x210000, 'anchor-byte', 'anchor', 'anc-norm')
    targets = [row(0x2000 + i*0x100, 'new'+str(i), 'same', 'same-normalized',
                   calls=[0x210000]) for i in range(3)]
    result = check_many(targets, old, [(unique_old, unique_new)])
    assert result['candidate_count'] == 3
    assert result['status'] == 'AMBIGUOUS_REVIEW'
    for cand in result['candidates']:
        assert cand['context_anchor_agreements'] == 1
        assert cand['context_discrimination'] == 'NON_DISCRIMINATING'
        assert cand['contrastive_anchor_matches'] == 0
    assert result['top_vs_runner_up'][0].startswith('Ничего, кроме')

    # One unique string inside a valid complete inventory distinguishes a target.
    token = 'S:' + 'abc123'
    typed = 'D:' + 'typeA'
    src = with_refs(old, strings=[token], data=[typed])
    absent = with_refs(targets[0], strings=[], data=[])
    present = with_refs(targets[1], strings=[token], data=[typed])
    result = check_many([absent, present], src)
    assert result['candidates'][0]['target_function_rva'] == present['rva']
    assert result['candidates'][0]['strings_shared'] == 1
    assert result['candidates'][0]['contrastive_string_matches'] == 1
    assert result['candidates'][0]['data_types_shared'] == 1
    assert result['candidate_count'] == 2
    assert result['status'] == 'AMBIGUOUS_REVIEW'
    assert any('строк' in explanation for explanation in result['top_vs_runner_up'])

    # Missing, failed or truncated extraction must never count as a mismatch.
    incomplete = with_refs(targets[2], strings=[], status='ERROR')
    result = check_many([incomplete], src)
    candidate = result['candidates'][0]
    assert candidate['strings_status'] == 'UNAVAILABLE'
    assert candidate['strings_shared'] is None
    assert candidate['data_types_shared'] is None
    truncated = with_refs(targets[2], strings=[token], truncated=True)
    result = check_many([truncated], src)
    assert result['candidates'][0]['strings_status'] == 'UNAVAILABLE'

    # Nearby exact-byte anchors provide a layout *hint* but never auto-resolve.
    src = row(0x1000, 'src-byte', 'same', 'same-norm')
    exact_old = row(0x1200, 'unique-bytes', 'anc-sem', 'anc-norm')
    exact_new = row(0x2200, 'unique-bytes', 'anc-sem', 'anc-norm')
    targets2 = [row(0x3000, 'target-a', 'same', 'same-norm'),
                row(0x2000, 'target-b', 'same', 'same-norm')]
    result = check_many(targets2, src, [(exact_old, exact_new)])
    assert result['candidates'][0]['target_function_rva'] == '0x2000'
    assert result['candidates'][0]['local_layout_supporting_anchors'] == 1
    assert result['candidates'][1]['local_layout_supporting_anchors'] == 0
    assert result['status'] == 'AMBIGUOUS_REVIEW'

    # Test reports keep every candidate and one CSV line per candidate.
    many = [with_refs(row(0x6000+i*0x100, 'b'+str(i), 'identical-sem', 'identical-norm'))
            for i in range(20)]
    base = with_refs(row(0x1000, 's', 'identical-sem', 'identical-norm'))
    refs = [ref('SRC', 0x1000, 'Example')]
    report = build_evidence(refs, [{'section':'SRC', 'signature_check':'SIGNATURE_MATCH'}], [base], many)
    assert report['evidence_schema'] == 4
    assert report['items'][0]['candidate_count'] == 20
    assert report['diagnostics']['total_candidates'] == 20
    with tempfile.TemporaryDirectory() as d:
        p = Path(d)
        write_evidence(p/'evidence_report.json', p/'evidence_report.csv', report)
        assert len(json.loads((p/'evidence_report.json').read_text())['items'][0]['candidates']) == 20
        with (p/'candidate_comparison.csv').open(encoding='utf-8-sig', newline='') as f:
            details = list(csv.DictReader(f))
        assert len(details) == 20
        assert [int(x['rank_position']) for x in details] == list(range(1,21))
        assert all(x['rank_is_verified'] == 'False' for x in details)
        with (p/'evidence_report.csv').open(encoding='utf-8-sig', newline='') as f:
            preview = list(csv.DictReader(f))
        assert len(preview[0]['candidate_preview'].split('; ')) == 12
        assert 'top_vs_runner_up' in preview[0]
    print('PASS v0.8.1: non-discriminating anchors, string rarity, missing refs, local layouts, full CSV')


if __name__ == '__main__':
    run()
