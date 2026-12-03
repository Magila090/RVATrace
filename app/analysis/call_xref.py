"""v0.9.6 read-only function XREF neighborhood review.

New Ghidra exports are content addressed; original results and ranks are left intact.
VT-derived, one-to-one exact-match pairs are *unverified reference anchors*, not
proof that source and target functions have the same semantics.
"""
from collections import Counter, defaultdict
import csv
import hashlib
import json
import os
from pathlib import Path
from app.reports.report_layout import report_root

from app.core.cache_engine import (ExclusiveLock, PROJECT_NAME, atomic_json, execute,
                          find_headless, ghidra_build_fingerprint, resource_dir, sha256)
from app.analysis.deep_cfg import select_deep_targets, normalized_rva
from app.diagnostics.deep_quality import matching_hash

XREF_SCHEMA = 1
MAX_NEIGHBORS = 4096
ANCHOR_METHODS = {'Exact Function Bytes Match': 'BYTES',
                  'Exact Function Instructions Match': 'INSTRUCTIONS'}
ANCHOR_WEIGHTS = {'BYTES': 3, 'INSTRUCTIONS': 2}


def _hex_sort(value):
    return int(value, 16)


def _load_export(path, required):
    expected = set(required)
    observed = {}
    with Path(path).open(encoding='utf-8') as f:
        for line_no, line in enumerate(f, 1):
            if not line.strip():
                continue
            data = json.loads(line)
            if not isinstance(data, dict) or data.get('schema') != XREF_SCHEMA:
                raise ValueError('Некорректная схема XREF {}:{}'.format(path, line_no))
            rva = normalized_rva(data.get('rva'))
            if rva not in expected or rva in observed:
                raise ValueError('Unexpected/duplicate RVA: {}'.format(data.get('rva')))
            status = data.get('status')
            if status not in ('OK', 'TRUNCATED', 'NOT_FUNCTION', 'BAD_ADDRESS', 'ERROR'):
                raise ValueError('Invalid XREF status {} at {}'.format(status, rva))
            if status in ('OK', 'TRUNCATED'):
                entry = normalized_rva(data.get('function_entry_rva'))
                if entry is None or data.get('address_kind') not in ('FUNCTION_START', 'INTERIOR_FUNCTION'):
                    raise ValueError('Invalid entry/kind for {}'.format(rva))
                for side in ('incoming', 'outgoing'):
                    neighbors = data.get(side)
                    if not isinstance(neighbors, list) or len(neighbors) > MAX_NEIGHBORS:
                        raise ValueError('Invalid XREF neighbors for {}'.format(rva))
                    normal = [normalized_rva(n) for n in neighbors]
                    if (None in normal or len(set(normal)) != len(normal) or
                            normal != sorted(normal, key=_hex_sort)):
                        raise ValueError('XREF neighbors not unique / ordered at {}'.format(rva))
                    data[side] = normal
                    if (not isinstance(data.get(side+'_total'), int) or
                            data[side+'_total'] < len(normal)):
                        raise ValueError('Invalid XREF total at {}'.format(rva))
                data['function_entry_rva'] = entry
            data['rva'] = rva
            observed[rva] = data
    if set(observed) != expected:
        raise ValueError('Missing XREF exports for {}'.format(sorted(expected-set(observed))))
    return observed


def prepare_selected_xrefs(ghidra_home, project, selection, output_dir, role, progress=print):
    rvas = sorted({normalized_rva(x) for x in selection if normalized_rva(x)}, key=_hex_sort)
    if not rvas:
        return {}, {'cache_hit': True, 'requested': 0, 'path': None}
    script = resource_dir() / 'ExportSelectedXrefs.java'
    if not script.is_file():
        raise FileNotFoundError('Нет ExportSelectedXrefs.java в поставке')
    build = ghidra_build_fingerprint(ghidra_home)
    exporter = sha256(script)
    meta_expected = {'schema': XREF_SCHEMA, 'binary_sha256': project['sha256'],
                     'ghidra_build_fingerprint': build, 'exporter_sha256': exporter,
                     'program_name': project['program_name'], 'rvas': rvas}
    digest = hashlib.sha256(json.dumps(meta_expected, sort_keys=True).encode()).hexdigest()[:24]
    folder = Path(project['project_dir']) / 'xref_exports'
    folder.mkdir(parents=True, exist_ok=True)
    path = folder / ('selected_{}.jsonl'.format(digest))
    meta = folder / ('selected_{}.meta.json'.format(digest))
    if path.exists() or meta.exists():
        if not (path.is_file() and meta.is_file()):
            raise RuntimeError('Неполный XREF-кэш: ' + str(path))
        saved = json.loads(meta.read_text(encoding='utf-8'))
        if (any(saved.get(k) != v for k, v in meta_expected.items()) or
                saved.get('complete') is not True or
                saved.get('output_sha256') != sha256(path)):
            raise RuntimeError('XREF-кэш повреждён или относится к другому экспорту: ' + str(path))
        result = _load_export(path, rvas)
        progress('XREF {}: загружен кэш ({} RVA).'.format(role, len(result)))
        return result, {'cache_hit': True, 'requested': len(result), 'path': str(path)}
    with ExclusiveLock(folder/'xref.lock'):
        partial = folder / ('selected_{}.partial.jsonl'.format(digest))
        request = folder / ('selected_{}.requests.txt'.format(digest))
        if partial.exists():
            raise RuntimeError('Незавершённый экспорт XREF: ' + str(partial))
        if request.exists() and request.read_text(encoding='ascii').splitlines() != rvas:
            raise RuntimeError('Подмена списка XREF RVA: ' + str(request))
        request.write_text('\n'.join(rvas)+'\n', encoding='ascii')
        cmd = [str(find_headless(ghidra_home)), str(project['project_dir']), PROJECT_NAME,
               '-process', project['program_name'], '-scriptPath', str(resource_dir()),
               '-postScript', script.name, str(partial), str(request),
               '-noanalysis', '-readOnly', '-max-cpu', '4']
        progress('XREF {}: экспортирую связи для {} RVA.'.format(role, len(rvas)))
        execute(cmd, report_root(output_dir)/('ghidra_xref_{}.log'.format(role)), progress,
                required_marker='XREF_EXPORT_OK:')
        result = _load_export(partial, rvas)
        os.replace(partial, path)
        atomic_json(meta, {**meta_expected, 'complete': True,
                           'output_sha256': sha256(path), 'row_count': len(result)})
        return result, {'cache_hit': False, 'requested': len(result), 'path': str(path)}


def _one_to_one(pairs):
    """Drop every conflicting source *and* destination, not just the extra row."""
    sources = defaultdict(set)
    targets = defaultdict(set)
    for source, target in pairs:
        sources[source].add(target)
        targets[target].add(source)
    return {source: next(iter(ts)) for source, ts in sources.items()
            if len(ts) == 1 and len(targets[next(iter(ts))]) == 1}


def load_vt_anchors(csv_path, selected_sources=(), expected_source_md5=None,
                    expected_target_md5=None):
    """Find strict 1:1 bytes and instruction matches, removing disputed RVA anchors.

    The input CSV is the already-validated VT export; MD5 checks are repeated here
    whenever expected values were supplied, and SHA-256 is included in the report.
    """
    if not csv_path:
        return {}, {'status': 'UNAVAILABLE', 'bytes_anchors': 0,
                    'instruction_anchors': 0, 'csv_sha256': None}
    csv_path = Path(csv_path)
    excluded = {normalized_rva(x) for x in selected_sources}
    collected = {name: [] for name in ANCHOR_METHODS}
    with csv_path.open('r', encoding='utf-8-sig', newline='') as f:
        reader = csv.DictReader(f)
        required = {'source_md5', 'target_md5', 'correlator', 'source_rva', 'target_rva'}
        if not required.issubset(reader.fieldnames or []):
            raise ValueError('Неверные столбцы VT CSV для XREF-якорей')
        for line in reader:
            method = line['correlator']
            if method not in collected:
                continue
            if ((expected_source_md5 and line['source_md5'].lower() != expected_source_md5.lower()) or
                    (expected_target_md5 and line['target_md5'].lower() != expected_target_md5.lower())):
                raise ValueError('VT CSV относится к другим DLL')
            a, b = normalized_rva(line['source_rva']), normalized_rva(line['target_rva'])
            if a is not None and b is not None and a not in excluded:
                collected[method].append((a, b))
    anchors = {}
    taken_targets = set()
    counts = Counter()
    # The same source/target may be listed by both methods. Prefer byte evidence.
    for method, tier in ANCHOR_METHODS.items():
        unique = _one_to_one(collected[method])
        for source in sorted(unique, key=_hex_sort):
            target = unique[source]
            if source not in anchors and target not in taken_targets:
                anchors[source] = {'target': target, 'tier': tier}
                taken_targets.add(target)
                counts[tier] += 1
    return anchors, {'status': 'ok', 'bytes_anchors': counts['BYTES'],
                     'instruction_anchors': counts['INSTRUCTIONS'],
                     'csv_sha256': sha256(csv_path), 'excluded_sources': len(excluded),
                     'warning': 'VT exact matches are provisional anchors, not independent ground truth.'}


def compare_xrefs(source, target, anchors):
    if source is None or target is None:
        return {'status': 'MISSING_EXPORT', 'score': None}
    if source.get('status') != 'OK' or target.get('status') != 'OK':
        return {'status': 'INCOMPLETE_EXPORT', 'score': None,
                'source_status': source.get('status'), 'target_status': target.get('status')}
    if (source.get('address_kind') != 'FUNCTION_START' or
            target.get('address_kind') != 'FUNCTION_START'):
        return {'status': 'INTERIOR_LOCATION_REVIEW', 'score': None}
    metrics = {}
    total = 0
    earned = 0
    total_hits = 0
    total_misses = 0
    for kind in ('incoming', 'outgoing'):
        source_links = set(source[kind])
        dest_links = set(target[kind])
        checked = []
        hits = []
        misses = []
        for a in sorted(source_links, key=_hex_sort):
            ref = anchors.get(a)
            if ref is None or a == source['function_entry_rva']:
                continue
            mapped = ref['target']
            # No self-validation through the function itself (or a self-call).
            if mapped == target['function_entry_rva']:
                continue
            weight = ANCHOR_WEIGHTS[ref['tier']]
            checked.append({'source_neighbor': a, 'expected_target_neighbor': mapped,
                            'tier': ref['tier']})
            total += weight
            if mapped in dest_links:
                earned += weight
                hits.append({'source_neighbor': a, 'target_neighbor': mapped, 'tier': ref['tier']})
                total_hits += 1
            else:
                misses.append({'source_neighbor': a, 'expected_target_neighbor': mapped,
                               'tier': ref['tier']})
                total_misses += 1
        metrics[kind] = {'tested': len(checked), 'hits': len(hits), 'misses': len(misses),
                         'matching_neighbors': hits, 'absent_neighbors': misses,
                         'source_total': source[kind+'_total'],
                         'target_total': target[kind+'_total']}
    tested = total_hits + total_misses
    if not tested:
        return {'status': 'NO_ANCHOR_EVIDENCE', 'score': None, 'total_tested': 0,
                'total_hits': 0, 'total_misses': 0, 'directions': metrics}
    # A relative index for COMPARISON of this bounded candidate set; not a probability.
    score = round(earned / total, 5)
    return {'status': 'CONTEXT_REVIEW' if tested >= 2 else 'WEAK_CONTEXT_REVIEW',
            'score': score, 'total_tested': tested,
            'total_hits': total_hits, 'total_misses': total_misses,
            'directions': metrics, 'warning': 'VT-based anchors are not verified truth.'}


def build_xref_review(matching, selection, known_export, target_export, anchors, anchor_meta):
    items = []
    lookup = {str(item['section']): item for item in matching['items']}
    for entry in selection['entries']:
        orig = lookup[str(entry['section'])]
        positions = {normalized_rva(x['target_function_rva']): x
                     for x in orig['matching_candidates']}
        scored = []
        for rva in entry['target_rvas']:
            prior = positions[rva]
            result = compare_xrefs(known_export.get(entry['source_rva']),
                                   target_export.get(rva), anchors)
            scored.append({'target_rva': rva, 'matching_rank': prior.get('matching_rank'),
                           'previous_score': prior.get('diagnostic_score'), 'xref': result})
        # Always preserve prior order in ties; no claim beyond the selected subset.
        scored.sort(key=lambda x: (
            -(x['xref'].get('score') if x['xref'].get('score') is not None else -1),
            -(x['xref'].get('total_tested') or 0),
            x.get('matching_rank') or 999999, _hex_sort(x['target_rva'])))
        comparable = [x for x in scored if x['xref']['status'] == 'CONTEXT_REVIEW']
        best = comparable[0] if comparable else None
        runner = comparable[1] if len(comparable) >= 2 else None
        margin = round(best['xref']['score'] - runner['xref']['score'], 5) if runner else None
        if not comparable:
            decision = 'INSUFFICIENT_ANCHORS'
        elif len(comparable) < 2:
            decision = 'ONLY_ONE_COMPARABLE'
        elif margin == 0:
            decision = 'CONTEXT_TIE'
        elif margin >= .34 and best['xref']['total_hits'] >= 2:
            decision = 'CONTEXT_DIFFERENCE_REVIEW'
        else:
            decision = 'SMALL_CONTEXT_MARGIN_REVIEW'
        top = best['target_rva'] if best else None
        items.append({**entry, 'xref_top_rva': top,
                      'xref_differs_from_matching_top': bool(top and top != entry['baseline_top']),
                      'xref_margin': margin, 'comparable_candidates': len(comparable),
                      'decision': decision, 'candidates': scored,
                      'selection_warning': ('Other union candidates not tested'
                                            if entry['total_union_candidates'] > entry['exported_candidates']
                                            else None)})
    return {'schema': XREF_SCHEMA, 'matching_sha256': matching_hash(matching),
            'anchor_provenance': anchor_meta,
            'policy': 'diagnostic_only_not_ground_truth_does_not_change_prior_ranking',
            'entries': len(items), 'decision_counts': dict(Counter(x['decision'] for x in items)),
            'warning': ('Call graphs may be incomplete (indirect/virtual calls are not resolved). '
                        'VT anchors are not ground truth. Only selected candidates were exported.'),
            'items': items}


def write_xref_review(folder, selection, review, known_meta, target_meta):
    folder = report_root(folder)
    folder.mkdir(parents=True, exist_ok=True)
    atomic_json(folder/'xref_selection.json', selection)
    atomic_json(folder/'xref_review.json', review)
    def save_csv(name, fields, rows):
        dest = folder / name
        temp = dest.with_name(dest.name+'.partial')
        with temp.open('w', encoding='utf-8-sig', newline='') as f:
            writer = csv.DictWriter(f, fieldnames=fields, extrasaction='ignore')
            writer.writeheader()
            writer.writerows(rows)
        os.replace(temp, dest)
    summary_fields = ['section', 'name', 'source_rva', 'baseline_top', 'xref_top_rva',
                      'xref_differs_from_matching_top', 'total_union_candidates',
                      'exported_candidates', 'comparable_candidates', 'xref_margin',
                      'decision', 'selection_warning']
    save_csv('xref_summary.csv', summary_fields, review['items'])
    candidate_fields = ['section','name','source_rva','target_rva','matching_rank',
                        'previous_score','xref_score','xref_status','tested','hits','misses',
                        'incoming_tested','incoming_hits','incoming_misses',
                        'outgoing_tested','outgoing_hits','outgoing_misses']
    rows = []
    for item in review['items']:
        for row in item['candidates']:
            record = {**{k: item.get(k) for k in ('section', 'name', 'source_rva')},
                      'target_rva': row['target_rva'],
                      'matching_rank': row.get('matching_rank'),
                      'previous_score': row.get('previous_score')}
            diag = row['xref']
            record.update(xref_score=diag.get('score'), xref_status=diag['status'],
                          tested=diag.get('total_tested'), hits=diag.get('total_hits'),
                          misses=diag.get('total_misses'))
            for side in ('incoming', 'outgoing'):
                data = diag.get('directions', {}).get(side, {})
                record[side+'_tested'] = data.get('tested')
                record[side+'_hits'] = data.get('hits')
                record[side+'_misses'] = data.get('misses')
            rows.append(record)
    save_csv('xref_candidates.csv', candidate_fields, rows)
    return {'status': 'ok', 'selected_entries': review['entries'],
            'candidate_rows': len(rows), 'decision_counts': review['decision_counts'],
            'anchor_provenance': review['anchor_provenance'],
            'known_export': known_meta, 'target_export': target_meta,
            'files': ['xref_selection.json', 'xref_review.json', 'xref_summary.csv',
                      'xref_candidates.csv']}


def run_xref_review(ghidra_home, known_project, target_project, matching,
                    output_dir, vt_csv=None, known_md5=None, target_md5=None,
                    progress=print):
    selection = select_deep_targets(matching)
    if not selection['entries']:
        return {'status': 'skipped', 'reason': 'No ambiguous sources'}
    anchors, anchor_meta = load_vt_anchors(vt_csv, selection['known_rvas'],
                                          known_md5, target_md5)
    known, km = prepare_selected_xrefs(ghidra_home, known_project, selection['known_rvas'],
                                       output_dir, 'known', progress)
    target, tm = prepare_selected_xrefs(ghidra_home, target_project, selection['target_rvas'],
                                        output_dir, 'target', progress)
    report = build_xref_review(matching, selection, known, target, anchors, anchor_meta)
    return write_xref_review(output_dir, selection, report, km, tm)
