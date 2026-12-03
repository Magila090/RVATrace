"""v0.9.7 read-only data references and potential function pointer arrays.

Exports are keyed by exact binary, Ghidra build, exporter and selected RVAs.
Candidate rankings are provisional diagnostics, never used to rewrite TOML.
"""
from collections import Counter
import csv
import hashlib
import json
import os
from pathlib import Path
from app.reports.report_layout import report_root

from app.core.cache_engine import (ExclusiveLock, PROJECT_NAME, atomic_json, execute,
                          find_headless, ghidra_build_fingerprint, resource_dir, sha256)
from app.analysis.call_xref import load_vt_anchors
from app.analysis.deep_cfg import select_deep_targets, normalized_rva
from app.diagnostics.deep_quality import matching_hash

DATA_SCHEMA = 1
MAX_SLOTS = 256
MAX_REFS = 1024
MAX_NEIGHBORS = 13


def _order(rva):
    return int(rva, 16)


def _validate_export(path, selection):
    required = set(selection)
    found = {}
    with Path(path).open(encoding='utf-8') as stream:
        for number, line in enumerate(stream, 1):
            if not line.strip():
                continue
            data = json.loads(line)
            if not isinstance(data, dict) or data.get('schema') != DATA_SCHEMA:
                raise ValueError('Incorrect data XREF schema at line {}'.format(number))
            key = normalized_rva(data.get('rva'))
            if key not in required or key in found:
                raise ValueError('Unknown/duplicate data XREF RVA {}'.format(data.get('rva')))
            if data.get('status') not in ('OK', 'TRUNCATED', 'NOT_FUNCTION', 'BAD_ADDRESS', 'ERROR'):
                raise ValueError('Invalid data XREF status at {}'.format(key))
            if data['status'] in ('OK', 'TRUNCATED'):
                if (data.get('address_kind') not in ('FUNCTION_START', 'INTERIOR_FUNCTION') or
                        normalized_rva(data.get('function_entry_rva')) is None or
                        data.get('pointer_size') not in (4, 8) or
                        not isinstance(data.get('scan_complete'), bool)):
                    raise ValueError('Invalid data XREF function metadata {}'.format(key))
                slots = data.get('table_slots')
                outbound = data.get('data_refs')
                if not isinstance(slots, list) or not isinstance(outbound, list) or (len(slots) > MAX_SLOTS or len(outbound) > MAX_REFS):
                    raise ValueError('Invalid data XREF lists {}'.format(key))
                for list_name, items in [('table_slots', slots), ('data_refs', outbound)]:
                    total = data.get(list_name+'_total')
                    if not isinstance(total, int) or total < len(items):
                        raise ValueError('Invalid export totals {} {}'.format(key, list_name))
                positions = []
                for slot in slots:
                    if not isinstance(slot, dict) or normalized_rva(slot.get('slot_rva')) is None:
                        raise ValueError('Invalid pointer slot {}'.format(key))
                    positions.append(normalized_rva(slot['slot_rva']))
                    if slot.get('kind') not in ('POINTER_ARRAY_CANDIDATE', 'SINGLE_POINTER'):
                        raise ValueError('Invalid pointer classification {}'.format(key))
                    if not isinstance(slot.get('raw_detected'), bool) or not isinstance(slot.get('ghidra_reference'), bool):
                        raise ValueError('Invalid pointer evidence {}'.format(key))
                    neighbor_list = slot.get('neighbors')
                    if not isinstance(neighbor_list, list) or len(neighbor_list) > MAX_NEIGHBORS:
                        raise ValueError('Invalid neighbor list {}'.format(key))
                    offsets = []
                    for neighbor in neighbor_list:
                        off = neighbor.get('offset')
                        if not isinstance(off, int) or not -6 <= off <= 6 or normalized_rva(neighbor.get('rva')) is None:
                            raise ValueError('Invalid pointer neighbor {}'.format(key))
                        offsets.append(off)
                        neighbor['rva'] = normalized_rva(neighbor['rva'])
                    if offsets != sorted(set(offsets)):
                        raise ValueError('Pointer neighbors not unique/ordered {}'.format(key))
                    slot['slot_rva'] = normalized_rva(slot['slot_rva'])
                if positions != sorted(set(positions), key=_order):
                    raise ValueError('Pointer slots not unique/ordered {}'.format(key))
                for ref in outbound:
                    if not isinstance(ref, dict) or ref.get('kind') not in ('STRING', 'DATA') or normalized_rva(ref.get('data_rva')) is None:
                        raise ValueError('Invalid outgoing data reference {}'.format(key))
                    digest = ref.get('digest')
                    if ref['kind'] == 'STRING' and (not isinstance(digest, str) or len(digest)!=64 or
                                                    any(c not in '0123456789abcdef' for c in digest)):
                        raise ValueError('Invalid string hash {}'.format(key))
                data['function_entry_rva'] = normalized_rva(data['function_entry_rva'])
            data['rva'] = key
            found[key] = data
    if set(found) != required:
        raise ValueError('Missing selected data XREF RVAs: {}'.format(sorted(required-set(found))))
    return found


def prepare_selected_data(ghidra_home, project, selection, output_dir, role, progress=print):
    rvas = sorted({normalized_rva(x) for x in selection if normalized_rva(x)}, key=_order)
    if not rvas:
        return {}, {'cache_hit': True, 'requested': 0, 'path': None}
    script = resource_dir() / 'ExportSelectedDataXrefs.java'
    if not script.is_file():
        raise FileNotFoundError('Не найден ExportSelectedDataXrefs.java')
    payload = {'schema': DATA_SCHEMA, 'binary_sha256': project['sha256'],
               'ghidra_build_fingerprint': ghidra_build_fingerprint(ghidra_home),
               'exporter_sha256': sha256(script), 'program_name': project['program_name'],
               'rvas': rvas}
    digest = hashlib.sha256(json.dumps(payload, sort_keys=True).encode()).hexdigest()[:24]
    folder = Path(project['project_dir']) / 'data_xref_exports'
    folder.mkdir(parents=True, exist_ok=True)
    output = folder / ('selected_{}.jsonl'.format(digest))
    manifest = folder / ('selected_{}.meta.json'.format(digest))
    if output.exists() or manifest.exists():
        if not (output.is_file() and manifest.is_file()):
            raise RuntimeError('Неполный кэш Data XREF: {}'.format(output))
        meta = json.loads(manifest.read_text(encoding='utf-8'))
        if (meta.get('complete') is not True or any(meta.get(k) != v for k, v in payload.items()) or
                meta.get('output_sha256') != sha256(output)):
            raise RuntimeError('Повреждён кэш Data XREF: {}'.format(output))
        data = _validate_export(output, rvas)
        progress('Data XREF {}: использую кэш для {} RVA.'.format(role, len(data)))
        return data, {'cache_hit': True, 'requested': len(data), 'path': str(output)}
    with ExclusiveLock(folder/'data_xref.lock'):
        temp = folder / ('selected_{}.partial.jsonl'.format(digest))
        request = folder / ('selected_{}.requests.txt'.format(digest))
        if temp.exists():
            raise RuntimeError('Незавершённый Data XREF экспорт: {}'.format(temp))
        if request.exists() and request.read_text(encoding='ascii').splitlines() != rvas:
            raise RuntimeError('Подмена списка Data XREF RVA: {}'.format(request))
        request.write_text('\n'.join(rvas)+'\n', encoding='ascii')
        cmd = [str(find_headless(ghidra_home)), str(project['project_dir']), PROJECT_NAME,
               '-process', project['program_name'], '-scriptPath', str(resource_dir()),
               '-postScript', script.name, str(temp), str(request),
               '-noanalysis', '-readOnly', '-max-cpu', '4']
        progress('Data XREF {}: экспорт {} RVA.'.format(role, len(rvas)))
        execute(cmd, report_root(output_dir)/('ghidra_data_{}.log'.format(role)), progress,
                required_marker='DATA_XREF_EXPORT_OK:')
        data = _validate_export(temp, rvas)
        os.replace(temp, output)
        atomic_json(manifest, {**payload, 'complete': True,
                               'output_sha256': sha256(output), 'row_count': len(data)})
        return data, {'cache_hit': False, 'requested': len(data), 'path': str(output)}


def compare_data(source, target, anchors):
    """Score only shared *anchored neighbor offsets* and exact string fingerprints.

    A candidate may have several pointer slots. Compare the best pair, but avoid
    counting one source neighbor twice or treating nearby, unanchored pointers as
    evidence. A missing pointer table is not evidence of different semantics.
    """
    if source is None or target is None:
        return {'status': 'MISSING_EXPORT', 'score': None}
    if source.get('status') != 'OK' or target.get('status') != 'OK':
        return {'status': 'INCOMPLETE_EXPORT', 'score': None}
    if source.get('address_kind') != 'FUNCTION_START' or target.get('address_kind') != 'FUNCTION_START':
        return {'status': 'INTERIOR_LOCATION_REVIEW', 'score': None}
    source_slots = [s for s in source['table_slots'] if s['kind']=='POINTER_ARRAY_CANDIDATE']
    target_slots = [s for s in target['table_slots'] if s['kind']=='POINTER_ARRAY_CANDIDATE']
    best = None
    equal_best = 0
    for src in source_slots:
        expected = {}
        for n in src['neighbors']:
            if n['offset']==0 or n['rva']==source['function_entry_rva']:
                continue
            anchor = anchors.get(n['rva'])
            if anchor is not None and anchor['target'] != target['function_entry_rva']:
                expected[n['offset']] = anchor['target']
        if not expected:
            continue
        for dst in target_slots:
            actual = {n['offset']: n['rva'] for n in dst['neighbors']}
            hits = [off for off, dest in expected.items() if actual.get(off)==dest]
            misses = [off for off in expected if off not in hits]
            candidate = {'tested': len(expected), 'hits':len(hits), 'misses':len(misses),
                         'source_slot':src['slot_rva'], 'target_slot':dst['slot_rva'],
                         'matched_offsets': sorted(hits), 'mismatched_offsets':sorted(misses)}
            quality = (candidate['hits'], -candidate['misses'], candidate['tested'])
            if best is None or quality > (best['hits'], -best['misses'], best['tested']):
                best = candidate
                equal_best = 1
            elif quality == (best['hits'], -best['misses'], best['tested']):
                equal_best += 1
    a_strings = {r['digest'] for r in source['data_refs'] if r['kind']=='STRING'}
    b_strings = {r['digest'] for r in target['data_refs'] if r['kind']=='STRING'}
    both = a_strings & b_strings
    table_tested = best['tested'] if best else 0
    table_hits = best['hits'] if best else 0
    # No scoring for section names, table shape or non-string data: they are
    # too generic or may vary across compiler/linker versions.
    string_tested = len(a_strings)
    string_hits = len(both)
    total = table_tested + string_tested
    hits = table_hits + string_hits
    if not total:
        status = 'NO_DISCRIMINATING_EVIDENCE'
        score = None
    else:
        score = round(hits/total, 5)
        if equal_best > 1 and table_tested and not string_tested:
            status = 'MULTIPLE_EQUAL_TABLE_SLOTS'
        else:
            status = 'DATA_CONTEXT_REVIEW' if total>=2 else 'WEAK_DATA_CONTEXT_REVIEW'
    return {'status':status, 'score':score,
            'total_tested':total, 'total_hits':hits, 'total_misses':total-hits,
            'table':best or {'tested':0,'hits':0,'misses':0},
            'strings': {'tested':string_tested, 'hits':string_hits,
                        'misses':string_tested-string_hits},
            'equal_best_slot_pairs':equal_best,
            'pointer_slots_source':len(source_slots),
            'pointer_slots_target':len(target_slots),
            'warning': ('Pointer arrays are inferred, not proven C++ vtables. '
                        'VT anchors are provisional; content hashes are not semantic proof.')}


def build_data_review(matching, selection, known_rows, target_rows, anchors, anchor_meta):
    index = {str(row['section']):row for row in matching['items']}
    entries = []
    for entry in selection['entries']:
        original = index[str(entry['section'])]
        by_rva = {normalized_rva(c['target_function_rva']):c
                  for c in original['matching_candidates']}
        candidates = []
        for rva in entry['target_rvas']:
            original_candidate = by_rva[rva]
            diag = compare_data(known_rows.get(entry['source_rva']), target_rows.get(rva), anchors)
            candidates.append({'target_rva':rva,
                               'matching_rank':original_candidate.get('matching_rank'),
                               'previous_score': original_candidate.get('diagnostic_score'),
                               'data_xref': diag})
        candidates.sort(key=lambda x:(-(x['data_xref'].get('score') if x['data_xref'].get('score') is not None else -1),
                                      -(x['data_xref'].get('total_tested') or 0),
                                      x.get('matching_rank') or 999999, _order(x['target_rva'])))
        comparable = [c for c in candidates if c['data_xref']['status']=='DATA_CONTEXT_REVIEW']
        top = comparable[0] if comparable else None
        second = comparable[1] if len(comparable)>1 else None
        margin = round(top['data_xref']['score']-second['data_xref']['score'],5) if second else None
        if not top:
            decision = 'INSUFFICIENT_DATA_EVIDENCE'
        elif len(comparable)<2:
            decision = 'ONLY_ONE_COMPARABLE'
        elif margin == 0:
            decision = 'DATA_TIE'
        elif margin is not None and margin >= .34 and top['data_xref']['total_hits'] >= 2:
            decision = 'DATA_DIFFERENCE_REVIEW'
        else:
            decision = 'SMALL_DATA_MARGIN_REVIEW'
        entries.append({**entry, 'data_top_rva':top['target_rva'] if top else None,
                        'data_differs_from_matching_top':bool(top and top['target_rva']!=entry['baseline_top']),
                        'data_margin':margin, 'comparable_candidates':len(comparable),
                        'decision':decision, 'candidates':candidates,
                        'selection_warning':('Other union candidates were not evaluated'
                                             if entry['total_union_candidates']>entry['exported_candidates'] else None)})
    return {'schema':DATA_SCHEMA, 'matching_sha256':matching_hash(matching),
            'anchor_provenance':anchor_meta,
            'entries':len(entries), 'decision_counts':dict(Counter(x['decision'] for x in entries)),
            'policy':'diagnostic_read_only_not_ground_truth_no_TOML_changes',
            'warning':('Only bounded candidates were checked. Raw pointer arrays do not '
                       'prove vtables; string equality and VT anchors are provisional.'),
            'items':entries}


def write_data_review(folder, selection, report, known_meta, target_meta):
    root = report_root(folder)
    root.mkdir(parents=True, exist_ok=True)
    atomic_json(root/'data_selection.json',selection)
    atomic_json(root/'data_review.json',report)
    def save_csv(filename, fields, rows):
        path = root/filename
        partial = path.with_name(path.name+'.partial')
        with partial.open('w',encoding='utf-8-sig',newline='') as fp:
            writer = csv.DictWriter(fp, fieldnames=fields, extrasaction='ignore')
            writer.writeheader()
            writer.writerows(rows)
        os.replace(partial,path)
    summary_columns = ['section','name','source_rva','baseline_top','data_top_rva',
                       'data_differs_from_matching_top','total_union_candidates',
                       'exported_candidates','comparable_candidates','data_margin','decision','selection_warning']
    save_csv('data_summary.csv',summary_columns,report['items'])
    rows=[]
    for entry in report['items']:
        for row in entry['candidates']:
            diag=row['data_xref']
            rows.append({'section':entry['section'],'name':entry.get('name'),
                         'source_rva':entry['source_rva'],'target_rva':row['target_rva'],
                         'matching_rank':row['matching_rank'],'previous_score':row.get('previous_score'),
                         'data_score':diag.get('score'), 'data_status':diag['status'],
                         'tested':diag.get('total_tested'),'hits':diag.get('total_hits'),
                         'misses':diag.get('total_misses'),
                         'table_tested':diag.get('table',{}).get('tested'),
                         'table_hits':diag.get('table',{}).get('hits'),
                         'string_tested':diag.get('strings',{}).get('tested'),
                         'string_hits':diag.get('strings',{}).get('hits'),
                         'source_slots':diag.get('pointer_slots_source'),
                         'target_slots':diag.get('pointer_slots_target')})
    detail_columns=['section','name','source_rva','target_rva','matching_rank','previous_score',
                    'data_score','data_status','tested','hits','misses','table_tested',
                    'table_hits','string_tested','string_hits','source_slots','target_slots']
    save_csv('data_candidates.csv',detail_columns,rows)
    return {'status':'ok','entries':len(report['items']),'candidate_rows':len(rows),
            'decision_counts':report['decision_counts'], 'anchor_provenance':report['anchor_provenance'],
            'known_export':known_meta,'target_export':target_meta,
            'files':['data_selection.json','data_review.json','data_summary.csv','data_candidates.csv']}


def run_data_review(ghidra_home, known_project, target_project, matching,
                    output_dir, vt_csv=None, known_md5=None, target_md5=None,
                    progress=print):
    selection=select_deep_targets(matching)
    if not selection['entries']:
        return {'status':'skipped','reason':'No ambiguous or non-start locations'}
    anchors,anchor_meta=load_vt_anchors(vt_csv,selection['known_rvas'],known_md5,target_md5)
    known,km=prepare_selected_data(ghidra_home,known_project,selection['known_rvas'],output_dir,'known',progress)
    target,tm=prepare_selected_data(ghidra_home,target_project,selection['target_rvas'],output_dir,'target',progress)
    report=build_data_review(matching,selection,known,target,anchors,anchor_meta)
    return write_data_review(output_dir,selection,report,km,tm)
