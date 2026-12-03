"""Version Tracking evidence bridge (v0.9).

Only accepts CSVs exported by ExportVersionTrackingReview.java. Requires matching
per-binary MD5, uses original function-entry RVAs, keeps VT scores per correlator,
and never creates new hook RVAs or writes source TOML.
"""
import csv
import hashlib
from collections import Counter, defaultdict
from pathlib import Path

EXPECTED_COLUMNS = {'source_md5', 'target_md5', 'correlator',
                    'source_rva', 'target_rva', 'similarity', 'confidence'}
MAX_ROWS = 500_000


def md5_file(path):
    hashobj = hashlib.md5()
    with Path(path).open('rb') as fp:
        for part in iter(lambda: fp.read(1024 * 1024), b''):
            hashobj.update(part)
    return hashobj.hexdigest()


def _parse_rva(value, row):
    text = (value or '').strip()
    if not (text.lower().startswith('0x') and 1 <= len(text) - 2 <= 16):
        raise ValueError('VT CSV row {} has invalid hex RVA {}'.format(row, text))
    try:
        return int(text, 16)
    except ValueError as exc:
        raise ValueError('VT CSV row {} has invalid hex RVA {}'.format(row, text)) from exc


def load_vt_csv(path, expected_source_md5, expected_target_md5):
    """Reject swapped binaries and incomplete/alien exports; never guess direction."""
    rows = defaultdict(lambda: defaultdict(set))
    methods = Counter()
    unique = set()
    path = Path(path)
    if path.stat().st_size > 125 * 1024 * 1024:
        raise ValueError('VT CSV too large')
    with path.open('r', encoding='utf-8-sig', newline='') as fp:
        reader = csv.DictReader(fp)
        if not reader.fieldnames or not EXPECTED_COLUMNS <= set(reader.fieldnames):
            raise ValueError('VT CSV missing mandatory columns')
        for i, row in enumerate(reader, 2):
            if i > MAX_ROWS + 1:
                raise ValueError('VT CSV exceeds {} entries'.format(MAX_ROWS))
            if (row['source_md5'].strip().lower() != expected_source_md5.lower() or
                    row['target_md5'].strip().lower() != expected_target_md5.lower()):
                raise ValueError('VT CSV row {} is not from selected DLL versions (MD5 mismatch)'.format(i))
            method = (row['correlator'] or '').strip()
            if not method or len(method) > 128:
                raise ValueError('VT CSV row {} invalid correlator'.format(i))
            source, dest = _parse_rva(row['source_rva'], i), _parse_rva(row['target_rva'], i)
            ident = (source, dest, method)
            if ident in unique:
                continue
            unique.add(ident)
            rows[source][dest].add(method)
            methods[method] += 1
    if not unique:
        raise ValueError('VT CSV has zero function matches; check Ghidra export')
    return rows, {'vt_rows': len(unique), 'correlator_counts': dict(methods),
                  'vt_source_md5': expected_source_md5.lower(),
                  'vt_target_md5': expected_target_md5.lower(),
                  'vt_policy': 'diagnostic_only_do_not_sum_correlator_scores'}


def annotate_vt(evidence, mappings, metrics):
    """Decorate existing candidates without treating VT as proof of equivalence.

    In particular, a user-marked interior address does not inherit a function
    entry match, even when Ghidra incorrectly sees it as FUNCTION_START.
    """
    decisions = Counter()
    for item in evidence['items']:
        item['status_pre_vt'] = item['status']
        item['vt_matches'] = []
        item['vt_status'] = 'UNAVAILABLE'
        for candidate in item['candidates']:
            candidate['vt_methods'] = []
        if item['location_status'] not in ('FUNCTION_START',):
            item['vt_status'] = 'INTERIOR_OR_UNKNOWN_NOT_TRANSFERABLE'
        elif len(item['source_owners']) != 1:
            item['vt_status'] = 'SOURCE_OWNER_AMBIGUOUS'
        else:
            old_rva = int(item['reference_rva'], 0)
            possibilities = mappings.get(old_rva, {})
            for new_rva, methods in sorted(possibilities.items()):
                item['vt_matches'].append({'target_function_rva': '0x{:X}'.format(new_rva),
                                           'methods': sorted(methods)})
            possible = set(possibilities)
            candidate_rvas = {int(c['target_function_rva'], 0) for c in item['candidates']}
            for candidate in item['candidates']:
                candidate['vt_methods'] = sorted(possibilities.get(
                    int(candidate['target_function_rva'], 0), ()))
            if possible:
                top = int(item['candidates'][0]['target_function_rva'], 0) if item['candidates'] else None
                if top in possible and len(possible) == 1:
                    item['vt_status'] = 'AGREES_WITH_TOP_REVIEW'
                    # Retain ambiguity for multi-candidate items.
                    if item['candidate_count'] == 1 and item['status'] in (
                            'UNIQUE_CANDIDATE_REVIEW', 'CONTEXT_CORROBORATED_REVIEW',
                            'EXACT_BYTES_UNIQUE_REVIEW'):
                        item['status'] = 'VT_AGREEMENT_REVIEW'
                elif top in possible:
                    item['vt_status'] = 'MULTIPLE_VT_ALTERNATIVES'
                elif candidate_rvas & possible:
                    item['vt_status'] = 'DISAGREES_WITH_TOP'
                    item['status'] = 'VT_DISAGREEMENT_REVIEW'
                else:
                    item['vt_status'] = 'OUTSIDE_OWN_CANDIDATES'
                    item['status'] = 'VT_CONFLICT_REVIEW'
        decisions[item['vt_status']] += 1
    evidence['evidence_schema'] = max(evidence.get('evidence_schema', 0), 4)
    evidence['vt_summary'] = {**metrics, 'by_vt_status': dict(decisions)}
    evidence['counts'] = dict(Counter(item['status'] for item in evidence['items']))
    evidence['candidate_policy'] = 'diagnostic_only_no_toml_rewrite_vt_not_proof'
    return evidence


def annotate_global_conflicts(evidence):
    """Flag distinct source entries whose #1 candidate is the same destination.

    Source aliases (identical reference RVA) are intentionally allowed.
    Findings are diagnostic because identical-code folding can be legitimate.
    """
    target_claims = defaultdict(set)
    for record in evidence['items']:
        if (record['candidates'] and record.get('signature_check') == 'SIGNATURE_MATCH'
                and record.get('location_status') == 'FUNCTION_START'):
            top = int(record['candidates'][0]['target_function_rva'], 0)
            target_claims[top].add(int(record['reference_rva'], 0))
    conflicts = 0
    for record in evidence['items']:
        record['top_claim_conflicts'] = []
        if not record['candidates'] or record.get('location_status') != 'FUNCTION_START':
            continue
        target = int(record['candidates'][0]['target_function_rva'], 0)
        origin = int(record['reference_rva'], 0)
        others = sorted(x for x in target_claims[target] if x != origin)
        record['top_claim_conflicts'] = ['0x{:X}'.format(v) for v in others]
        if others:
            conflicts += 1
            if (record['candidate_count'] == 1 and
                    record['status'] not in ('INTERIOR_NEEDS_ALIGNMENT', 'SOURCE_NOT_VALIDATED',
                                              'AMBIGUOUS_SOURCE_OWNER', 'SOURCE_NOT_LOCATED')):
                record['status'] = 'GLOBAL_CONFLICT_REVIEW'
    evidence.setdefault('diagnostics', {})['entries_with_top_conflicts'] = conflicts
    evidence['counts'] = dict(Counter(r['status'] for r in evidence['items']))
    return evidence
