"""v0.9.5 targeted read-only CFG review. Diagnostic rankings, not ground truth.

Each export is keyed by binary SHA, Ghidra build, exporter code and ordered RVA set.
A bad cache is never deleted or silently accepted. Original evidence/TOML untouched.
"""
from collections import Counter
from difflib import SequenceMatcher
import csv
import hashlib
import json
import os
from pathlib import Path
from app.reports.report_layout import report_root
import re

from app.core.cache_engine import (ExclusiveLock, PROJECT_NAME, atomic_json, execute,
                          find_headless, ghidra_build_fingerprint, resource_dir, sha256)

DEEP_SCHEMA = 1
MAX_CANDIDATES_PER_ENTRY = 8
MAX_ENTRIES = 32


def normalized_rva(value):
    try:
        x = int(value, 0) if isinstance(value, str) else int(value)
        if x < 0 or x > (1 << 32) - 1:
            return None
        return '0x{:X}'.format(x)
    except (TypeError, ValueError, OverflowError):
        return None


def select_deep_targets(matching, max_per_entry=MAX_CANDIDATES_PER_ENTRY,
                        max_entries=MAX_ENTRIES):
    """Focus on the original ambiguous entries, plus explicitly non-start locations.

    These are an intentionally bounded subset of ALL candidates; rankings report
    coverage and never claim that unexported alternatives were ruled out.
    """
    if not 1 <= max_per_entry <= 32 or not 1 <= max_entries <= 128:
        raise ValueError('Selection limits out of range')
    entries = []
    known, target = set(), set()
    for item in matching.get('items', []):
        if len(entries) >= max_entries:
            break
        is_ambiguous = int(item.get('original_candidate_count') or 0) > 1
        is_interior = item.get('location_status') not in ('FUNCTION_START', None)
        if not is_ambiguous and not is_interior:
            continue
        source = normalized_rva(item.get('reference_rva'))
        if not source:
            continue
        seen = set()
        chosen = []
        candidates = item.get('matching_candidates') or []
        for candidate in candidates:
            r = normalized_rva(candidate.get('target_function_rva'))
            if r and r not in seen and len(chosen) < max_per_entry:
                seen.add(r)
                chosen.append(r)
        if not chosen:
            continue
        entries.append({'section': item.get('section'), 'name': item.get('name'),
                        'source_rva': source, 'target_rvas': chosen,
                        'total_union_candidates': len(candidates),
                        'exported_candidates': len(chosen),
                        'original_count': item.get('original_candidate_count'),
                        'baseline_top': normalized_rva(item.get('matching_top_rva')),
                        'location_status': item.get('location_status')})
        known.add(source)
        target.update(chosen)
    return {'schema': DEEP_SCHEMA, 'policy': 'bounded_review_only',
            'selection_max_candidates': max_per_entry,
            'entries': entries,
            'known_rvas': sorted(known, key=lambda x: int(x, 16)),
            'target_rvas': sorted(target, key=lambda x: int(x, 16))}


def _load_export(path, expected):
    expected = set(expected)
    rows = {}
    with Path(path).open('r', encoding='utf-8') as fp:
        for line_no, line in enumerate(fp, 1):
            if not line.strip():
                continue
            obj = json.loads(line)
            if not isinstance(obj, dict) or obj.get('schema') != DEEP_SCHEMA:
                raise ValueError('Invalid deep CFG row {}:{}'.format(path, line_no))
            r = normalized_rva(obj.get('rva'))
            if r not in expected or r in rows:
                raise ValueError('Unexpected or duplicate RVA {} in {}'.format(r, path))
            if obj.get('status') not in ('OK', 'TRUNCATED', 'NOT_FUNCTION', 'BAD_ADDRESS', 'ERROR'):
                raise ValueError('Invalid deep CFG status at {}'.format(r))
            if obj['status'] == 'OK':
                blocks = obj.get('blocks')
                if not isinstance(blocks, list) or not blocks:
                    raise ValueError('Complete CFG row lacks blocks: {}'.format(r))
                for i, block in enumerate(blocks):
                    if (block.get('id') != i or not isinstance(block.get('tokens'), list)
                            or not isinstance(block.get('mnemonics'), list)
                            or len(block['tokens']) != len(block['mnemonics'])
                            or any(not isinstance(t, str) for t in block['tokens'])
                            or any(not isinstance(s, int) or s < 0 or s >= len(blocks)
                                   for s in block.get('successors', []))):
                        raise ValueError('Malformed CFG blocks for {}'.format(r))
            rows[r] = obj
    if set(rows) != expected:
        raise ValueError('Missing selected RVAs: ' + str(sorted(expected-set(rows))))
    return rows


def prepare_selected_export(ghidra_home, project, selection, output_dir, role, progress=print):
    """Produce one selected JSONL per binary / distinct RVA set. No DLL or Ghidra edits."""
    rvas = sorted({normalized_rva(x) for x in selection if normalized_rva(x)}, key=lambda x: int(x, 16))
    if not rvas:
        return {}, {'cache_hit': True, 'requested': 0, 'path': None}
    script = resource_dir()/'ExportSelectedCFG.java'
    if not script.is_file():
        raise FileNotFoundError('Missing bundled ExportSelectedCFG.java')
    build = ghidra_build_fingerprint(ghidra_home)
    exporter = sha256(script)
    fingerprint = hashlib.sha256(json.dumps({
        'schema': DEEP_SCHEMA, 'rvas': rvas, 'binary': project['sha256'],
        'script': exporter, 'ghidra': build, 'program_name': project['program_name']
    }, sort_keys=True).encode('utf-8')).hexdigest()[:24]
    folder = Path(project['project_dir'])/'deep_cfg_exports'
    folder.mkdir(parents=True, exist_ok=True)
    path = folder/('selected_{}.jsonl'.format(fingerprint))
    meta = folder/('selected_{}.meta.json'.format(fingerprint))
    expected_meta = {'schema': DEEP_SCHEMA, 'binary_sha256': project['sha256'],
                     'ghidra_build_fingerprint': build, 'exporter_sha256': exporter,
                     'program_name': project['program_name'], 'rvas': rvas}
    if path.exists() or meta.exists():
        if not (path.is_file() and meta.is_file()):
            raise RuntimeError('Incomplete deep CFG cache: ' + str(path))
        loaded_meta = json.loads(meta.read_text(encoding='utf-8'))
        if any(loaded_meta.get(k) != v for k, v in expected_meta.items()):
            raise RuntimeError('Deep CFG cache provenance mismatch: ' + str(path))
        if loaded_meta.get('complete') is not True or loaded_meta.get('output_sha256') != sha256(path):
            raise RuntimeError('Deep CFG cache checksum mismatch: ' + str(path))
        rows = _load_export(path, rvas)
        progress('Deep CFG {}: читаю кэш ({} адресов).'.format(role, len(rows)))
        return rows, {'cache_hit': True, 'requested': len(rvas), 'path': str(path)}
    with ExclusiveLock(folder/'deep_cfg.lock'):
        temp = folder/('selected_{}.partial.jsonl'.format(fingerprint))
        request = folder/('selected_{}.requests.txt'.format(fingerprint))
        if temp.exists():
            raise RuntimeError('Incomplete deep CFG export (retain for diagnosis): ' + str(temp))
        if request.exists() and request.read_text(encoding='ascii').splitlines() != rvas:
            raise RuntimeError('Deep CFG request file mismatch: ' + str(request))
        request.write_text('\n'.join(rvas) + '\n', encoding='ascii')
        cmd = [str(find_headless(ghidra_home)), str(project['project_dir']), PROJECT_NAME,
               '-process', project['program_name'], '-scriptPath', str(resource_dir()),
               '-postScript', script.name, str(temp), str(request),
               '-noanalysis', '-readOnly', '-max-cpu', '4']
        progress('Deep CFG {}: экспортирую {} выбранных RVA через Ghidra.'.format(role, len(rvas)))
        execute(cmd, report_root(output_dir)/('ghidra_deep_{}.log'.format(role)), progress,
                required_marker='DEEP_CFG_OK:')
        rows = _load_export(temp, rvas)
        os.replace(temp, path)
        atomic_json(meta, {**expected_meta, 'complete': True,
                           'output_sha256': sha256(path), 'row_count': len(rows)})
    return rows, {'cache_hit': False, 'requested': len(rvas), 'path': str(path)}


def _jaccard_counter(a, b):
    a, b = Counter(a), Counter(b)
    all_keys = set(a) | set(b)
    if not all_keys:
        return None
    return sum(min(a[k], b[k]) for k in all_keys)/sum(max(a[k], b[k]) for k in all_keys)


def _flatten(rec, field):
    return [token for block in rec['blocks'] for token in block[field]]


def _block_signature(block):
    return tuple(block['tokens'])


def _unique_edges(a, b):
    """Agreement of internal edges whose endpoints have unique exact block tokens."""
    a_signatures, b_signatures = {}, {}
    for i, block in enumerate(a['blocks']):
        a_signatures.setdefault(_block_signature(block), []).append(i)
    for i, block in enumerate(b['blocks']):
        b_signatures.setdefault(_block_signature(block), []).append(i)
    mapping = {ai[0]: b_signatures[sig][0]
               for sig, ai in a_signatures.items()
               if len(ai) == 1 and len(b_signatures.get(sig, [])) == 1}
    from_a = {(x,y) for x,y in a.get('edges', []) if x in mapping and y in mapping}
    mapped_a = {(mapping[x], mapping[y]) for x,y in from_a}
    mapped_nodes = set(mapping.values())
    from_b = {(x,y) for x,y in b.get('edges', []) if x in mapped_nodes and y in mapped_nodes}
    count = len(from_a) + len(from_b)
    agreement = (2*len(mapped_a & from_b)/count) if count else None
    return agreement, len(mapping), count//2


def compare_cfg(a, b):
    """Read-only structural diagnostics. No invented probability / equivalence claim."""
    if not a or not b:
        return {'status': 'MISSING_EXPORT', 'score': None}
    if a.get('status') != 'OK' or b.get('status') != 'OK':
        return {'status': 'INCOMPLETE_EXPORT', 'score': None,
                'source_status': a.get('status'), 'target_status': b.get('status')}
    aa = _flatten(a, 'tokens')
    bb = _flatten(b, 'tokens')
    if not aa or not bb:
        return {'status': 'EMPTY_FUNCTION', 'score': None}
    # SequenceMatcher on enormous repetitious functions can be quadratic.
    # Report no score rather than silently compare only a prefix.
    if max(len(aa), len(bb)) > 1800:
        return {'status': 'TOO_COMPLEX_FOR_ORDERED_REVIEW', 'score': None,
                'source_instructions': len(aa), 'target_instructions': len(bb)}
    ordered = SequenceMatcher(None, aa, bb, autojunk=True).ratio()
    block_similarity = _jaccard_counter(map(_block_signature, a['blocks']),
                                        map(_block_signature, b['blocks']))
    # Degree profile preserves structural facts without assuming block addresses align.
    def degrees(rec):
        ins = Counter(y for x,y in rec['edges'])
        outs = Counter(x for x,y in rec['edges'])
        return [(min(ins[i],4), min(outs[i],4)) for i in range(len(rec['blocks']))]
    degrees_ratio = _jaccard_counter(degrees(a), degrees(b))
    edge_match, anchors, tested = _unique_edges(a, b)
    def constants(rec):
        # Only small scalar tokens are retained; noise is limited by earlier normalization.
        return re.findall(r'(?:^|[.:])I(-?\d+)(?=\.)', '\n'.join(_flatten(rec, 'tokens')))
    constants_ratio = _jaccard_counter(constants(a), constants(b))
    metrics = {'ordered_tokens': ordered, 'exact_block_bag': block_similarity,
               'degree_profile': degrees_ratio, 'unique_block_edge_agreement': edge_match,
               'small_constants': constants_ratio}
    # Edge agreement is not scored when fewer than three observed mapped edges.
    weights = {'ordered_tokens': .46, 'exact_block_bag': .20,
               'degree_profile': .20, 'small_constants': .14}
    if tested >= 3 and anchors >= 3 and edge_match is not None:
        weights['unique_block_edge_agreement'] = .25
    total_weight = sum(weights[k] for k in weights if metrics[k] is not None)
    score = sum(weights[k]*metrics[k] for k in weights if metrics[k] is not None)/total_weight
    low_information = min(len(aa), len(bb)) < 8
    if low_information:
        status = 'LOW_INFORMATION'
    elif a.get('address_kind') != 'FUNCTION_START' or b.get('address_kind') != 'FUNCTION_START':
        status = 'INTERIOR_LOCATION_REVIEW'
    else:
        status = 'SCORED'
    return {'status': status, 'score': round(score,5),
            'metrics': {k: round(v,5) if v is not None else None for k,v in metrics.items()},
            'source_instructions': len(aa), 'target_instructions': len(bb),
            'source_blocks': len(a['blocks']), 'target_blocks': len(b['blocks']),
            'unique_block_anchors': anchors, 'tested_anchor_edges': tested,
            'limitations': (['Short function: high similarity may be uninformative']
                            if low_information else [])}


def build_deep_review(matching, selection, known_export, target_export):
    items = []
    original_by_section = {str(x.get('section')): x for x in matching['items']}
    changes = 0
    for sel in selection['entries']:
        original = original_by_section[str(sel['section'])]
        candidates_by_rva = {normalized_rva(x['target_function_rva']): x
                             for x in original.get('matching_candidates') or []}
        source = known_export.get(sel['source_rva'])
        scored = []
        for target in sel['target_rvas']:
            measure = compare_cfg(source, target_export.get(target))
            prior = candidates_by_rva[target]
            scored.append({'target_rva': target,
                           'matching_rank': prior.get('matching_rank'),
                           'original_rank': prior.get('original_rank'),
                           'prior_diagnostic_score': prior.get('diagnostic_score'),
                           'deep': measure})
        status_values = {'SCORED'}
        candidates_sorted = sorted(scored, key=lambda c: (
            c['deep'].get('status') not in status_values,
            -(c['deep'].get('score') if c['deep'].get('status') in status_values else -1),
            c['matching_rank'] or 10**9, int(c['target_rva'],16)))
        for i, c in enumerate(candidates_sorted, 1):
            c['deep_rank_among_exported'] = i if c['deep']['status'] == 'SCORED' else None
        eligible = [c for c in candidates_sorted if c['deep']['status'] == 'SCORED']
        first = eligible[0] if eligible else None
        second = eligible[1] if len(eligible)>1 else None
        margin = (round(first['deep']['score'] - second['deep']['score'], 5)
                  if first and second else None)
        changed = bool(first and first['target_rva'] != sel['baseline_top'])
        changes += int(changed)
        if not first:
            decision = 'DETAIL_INSUFFICIENT'
        elif len(eligible) < 2:
            decision = 'ONLY_ONE_COMPARABLE_CANDIDATE'
        elif margin is not None and margin <= .03:
            decision = 'NEAR_TIE'
        elif margin is not None and margin >= .15:
            decision = 'STRUCTURAL_DIFFERENCE_REVIEW'
        else:
            decision = 'REVIEW'
        if sel['exported_candidates'] < sel['total_union_candidates']:
            limitation = 'Selection capped: unseen candidates remain possible'
        else:
            limitation = None
        items.append({**sel, 'deep_top_rva': first['target_rva'] if first else None,
                      'deep_changed_top': changed, 'deep_margin': margin,
                      'comparable_candidates': len(eligible), 'decision': decision,
                      'selection_limit_warning': limitation,
                      'candidates': candidates_sorted})
    counts = dict(Counter(x['decision'] for x in items))
    from app.diagnostics.deep_quality import matching_hash
    return {'schema': DEEP_SCHEMA, 'matching_sha256': matching_hash(matching),
            'policy': 'diagnostic_only_no_toml_or_original_rank_changes',
            'entries': len(items), 'changed_deep_top_among_selected': changes,
            'decision_counts': counts,
            'warning': ('Only a limited candidate subset was exported. Scores are not probabilities; '
                        'unexported alternatives and unresolved interior RVAs remain. '
                        'Independent ground truth is needed to measure accuracy.'),
            'items': items}


def write_deep_review(folder, selection, review, known_meta=None, target_meta=None):
    folder = report_root(folder)
    folder.mkdir(parents=True, exist_ok=True)
    atomic_json(folder/'deep_selection.json', selection)
    atomic_json(folder/'deep_review.json', review)
    summary_fields = ['section','name','source_rva','original_count','total_union_candidates',
                      'exported_candidates','comparable_candidates','baseline_top',
                      'deep_top_rva','deep_changed_top','deep_margin','decision',
                      'selection_limit_warning']
    cand_fields = ['section','name','source_rva','target_rva','matching_rank',
                   'deep_rank_among_exported','prior_diagnostic_score','deep_score','deep_status',
                   'ordered_tokens','exact_block_bag','degree_profile',
                   'unique_block_edge_agreement','small_constants','source_blocks',
                   'target_blocks','unique_block_anchors','tested_anchor_edges']
    def csvout(name, fields, records):
        temp = folder/(name + '.partial')
        with temp.open('w', newline='', encoding='utf-8-sig') as handle:
            w = csv.DictWriter(handle, fieldnames=fields, extrasaction='ignore')
            w.writeheader(); w.writerows(records)
        os.replace(temp, folder/name)
    csvout('deep_summary.csv', summary_fields, review['items'])
    csvout('deep_candidates.csv', cand_fields, (
        {**{k: row.get(k) for k in cand_fields},
         'section': item['section'], 'name': item['name'], 'source_rva': item['source_rva'],
         'deep_score': row['deep'].get('score'), 'deep_status': row['deep']['status'],
         **{k: row['deep'].get('metrics', {}).get(k) for k in
            ('ordered_tokens','exact_block_bag','degree_profile',
             'unique_block_edge_agreement','small_constants')},
         **{k: row['deep'].get(k) for k in ('source_blocks','target_blocks',
                                         'unique_block_anchors','tested_anchor_edges')}}
        for item in review['items'] for row in item['candidates']))
    return {'status': 'ok', 'selected_entries': review['entries'],
            'changed_deep_top_among_selected': review['changed_deep_top_among_selected'],
            'decision_counts': review['decision_counts'], 'known_export': known_meta,
            'target_export': target_meta,
            'files': ['deep_selection.json','deep_review.json','deep_summary.csv','deep_candidates.csv']}


def run_deep_review(ghidra_home, known_project, target_project, matching, output_dir, progress=print):
    selection = select_deep_targets(matching)
    if not selection['entries']:
        progress('Deep CFG: нет многовариантных функций для подробного анализа.')
        return {'status':'skipped', 'reason':'no_ambiguous_entries'}
    known, km = prepare_selected_export(ghidra_home, known_project, selection['known_rvas'],
                                       output_dir, 'known', progress)
    target, tm = prepare_selected_export(ghidra_home, target_project, selection['target_rvas'],
                                        output_dir, 'target', progress)
    review = build_deep_review(matching, selection, known, target)
    return write_deep_review(output_dir, selection, review, km, tm)
