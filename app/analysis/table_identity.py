"""v0.10.9 Hotfix 1: pointer-run use-site corroboration (diagnostic).

This does NOT recognise C++ vtables, prove method identity or modify a TOML.
It separates exact pointer-slot references from the nearby-slot heuristic in
v0.10.8 and records each mapped caller/site and *observed* pointer run.
An apparent 38-owner advantage can still originate from one pointer array.
"""
import csv
import json
from collections import defaultdict
from pathlib import Path
from app.reports.report_layout import report_root

from app.core.cache_engine import atomic_json
from app.analysis.call_xref import load_vt_anchors
from app.analysis.deep_cfg import normalized_rva
from app.analysis.table_alignment import prepare_table_export
from app.analysis.usage_context import (prepare_usage_export, select_usage_groups, _slot_selection)

SCHEMA = 2
MAX_DETAILS_PER_CANDIDATE = 1024


def number(value):
    v = normalized_rva(value)
    return int(v, 16) if v else None


def sort_rva(value):
    return number(value) or 0


def slot_index(slot, ptrsize):
    at = number(slot.get('slot_rva'))
    base = number(slot.get('run_start_rva'))
    end = number(slot.get('run_end_rva'))
    if at is None or base is None or end is None or ptrsize not in (4, 8):
        return None
    if not base <= at <= end or (at - base) % ptrsize:
        return None
    return (at - base) // ptrsize


def inspect_grouped_references(usage, table):
    """Interpret *observed* pointer runs with explicit quality diagnostics.

    ExportTableAlignment's table_slots_total counts raw slot locations before
    makeSlot() filters them. A larger total is NOT a truncated export when
    status=OK and scan_complete=true. Only the returned slots are usable.

    ExportUsageSites stores step * pointer_size as slot_offset, but the actual
    referenced address is slot - slot_offset (see ExportUsageSites.java).
    """
    errors = []
    warnings = []
    stats = {'raw_slot_locations': None, 'validated_slots': 0,
             'usage_slot_users': 0, 'accepted_references': 0,
             'rejected_references': {}, 'unique_owners': 0}

    if not isinstance(usage, dict):
        errors.append('MISSING_USAGE_EXPORT')
    elif usage.get('status') != 'OK':
        errors.append('USAGE_STATUS_' + str(usage.get('status', 'MISSING')))
    elif usage.get('address_kind') != 'FUNCTION_START':
        errors.append('USAGE_NONSTART_' + str(usage.get('address_kind')))

    if not isinstance(table, dict):
        errors.append('MISSING_TABLE_EXPORT')
    elif table.get('status') != 'OK':
        errors.append('TABLE_STATUS_' + str(table.get('status', 'MISSING')))
    elif table.get('address_kind') != 'FUNCTION_START':
        errors.append('TABLE_NONSTART_' + str(table.get('address_kind')))
    elif table.get('scan_complete') is not True:
        errors.append('TABLE_SCAN_NOT_COMPLETE')

    if errors:
        return None, {'errors': errors, 'warnings': warnings, 'stats': stats}

    size = table.get('pointer_size')
    if size not in (4, 8):
        errors.append('INVALID_POINTER_SIZE')
    raw_slots = table.get('table_slots')
    total = table.get('table_slots_total')
    users = usage.get('slot_users')
    if not isinstance(raw_slots, list):
        errors.append('MISSING_VALIDATED_SLOTS_LIST')
        raw_slots = []
    if not isinstance(users, list):
        errors.append('MISSING_USAGE_REFERENCES_LIST')
        users = []
    stats['validated_slots'] = len(raw_slots)
    stats['usage_slot_users'] = len(users)
    if type(total) is not int or total < len(raw_slots):
        errors.append('INVALID_RAW_SLOT_COUNT')
    else:
        stats['raw_slot_locations'] = total
        if total > len(raw_slots):
            warnings.append('FILTERED_RAW_SLOTS:' + str(total-len(raw_slots)))
    requested = usage.get('requested_slots')
    if type(requested) is int and requested != len(raw_slots):
        # The usage requests are generated from exactly the validated slots.
        # Cache validation should catch this; do not silently compare partial selections.
        errors.append('USAGE_SLOT_SELECTION_MISMATCH')
    if errors:
        return None, {'errors': errors, 'warnings': warnings, 'stats': stats}

    slots = {normalized_rva(slot.get('slot_rva')): slot for slot in raw_slots
             if isinstance(slot, dict) and normalized_rva(slot.get('slot_rva'))}
    rejected = defaultdict(int)
    seen = set()
    by_owner = defaultdict(list)
    for r in users:
        if not isinstance(r, dict):
            rejected['MALFORMED_USAGE_ROW'] += 1
            continue
        slot = slots.get(normalized_rva(r.get('slot_rva')))
        if not slot:
            rejected['UNKNOWN_SLOT'] += 1
            continue
        if slot.get('kind') != 'POINTER_ARRAY_CANDIDATE':
            rejected['SINGLE_POINTER_NOT_ARRAY'] += 1
            continue
        pos = slot_index(slot, size)
        off = r.get('slot_offset')
        if pos is None:
            rejected['INVALID_RUN_BOUNDS'] += 1
            continue
        if type(off) is not int or off % size:
            rejected['MISALIGNED_OFFSET'] += 1
            continue
        slot_at = number(slot['slot_rva'])
        addr = slot_at - off   # Java: inspected = slot - step * ptrSize
        start = number(slot['run_start_rva'])
        end = number(slot['run_end_rva'])
        if not start <= addr <= end or (addr - start) % size:
            rejected['REFERENCE_OUTSIDE_RUN'] += 1
            continue
        owner = normalized_rva(r.get('caller_rva'))
        site = normalized_rva(r.get('site_rva'))
        if not owner or not site:
            rejected['INVALID_OWNER_OR_SITE'] += 1
            continue
        reference_index = (addr - start) // size
        run = (normalized_rva(slot['run_start_rva']), normalized_rva(slot['run_end_rva']))
        unique = (owner, site, run, normalized_rva(slot['slot_rva']), off)
        if unique in seen:
            rejected['DUPLICATE_REFERENCE'] += 1
            continue
        seen.add(unique)
        by_owner[owner].append({
            'owner_rva': owner, 'site_rva': site,
            'slot_rva': normalized_rva(slot['slot_rva']),
            'referenced_rva': '0x' + format(addr, 'X'),
            'run_start_rva': run[0], 'run_end_rva': run[1],
            'run_complete': bool(slot.get('run_complete')),
            'run_slots': slot.get('run_slots'),
            'slot_index': pos, 'referenced_index': reference_index,
            'slot_offset': off, 'exact_slot': off == 0,
            'slot': slot,
        })
    stats['accepted_references'] = sum(map(len, by_owner.values()))
    stats['rejected_references'] = dict(rejected)
    stats['unique_owners'] = len(by_owner)
    if not raw_slots:
        warnings.append('NO_VALIDATED_POINTER_SLOTS')
    if not users:
        warnings.append('NO_USAGE_SITE_REFERENCES')
    if not by_owner and users:
        warnings.append('NO_REFERENCES_IN_VALID_POINTER_RUNS')
    return by_owner, {'errors': [], 'warnings': warnings, 'stats': stats}


def grouped_references(usage, table):
    """Backwards-compatible grouped references accessor."""
    return inspect_grouped_references(usage, table)[0]


def neighbor_alignment(s, t, anchors, excluded_source=None):
    """Describe non-self neighbor matches, never equate them to independent ground truth.

    Only actual neighboring function-pointer slots are compared. Repeated
    occurrences of one source function count once. Exact relative positions
    and order-preserving-but-shifted positions are reported separately.
    """
    src = s['slot'].get('neighbors', [])
    dst = t['slot'].get('neighbors', [])
    target_by_rva = defaultdict(list)
    for n in dst:
        target_by_rva[normalized_rva(n.get('rva'))].append(n['offset'])
    matches = {}
    for n in src:
        function = normalized_rva(n.get('rva'))
        if not function or function == excluded_source or n.get('offset') == 0:
            continue
        anchor = anchors.get(function)
        if not anchor:
            continue
        for target_position in target_by_rva.get(normalized_rva(anchor.get('target')), []):
            if target_position == 0:
                continue
            score = (int(n['offset'] == target_position), -abs(n['offset']-target_position))
            existing = matches.get(function)
            if existing is None or score > existing[0]:
                matches[function] = (score, n['offset'], target_position)
    pairs = sorted(((v[1], v[2], k) for k,v in matches.items()), key=lambda x: x[0])
    # Longest order-preserving (increasing) chain; repetitions of same target
    # offset cannot inflate an apparent positional match.
    chain = []
    for source_offset, target_offset, _ in pairs:
        best = 1 + max((size for last, size in chain if last < target_offset), default=0)
        chain.append((target_offset, best))
    return {'unique_neighbor_anchors': len(matches),
            'same_relative_position': sum(src_off == dst_off for src_off, dst_off, _ in pairs),
            'order_preserving_count': max((size for _,size in chain), default=0),
            'examples': [{'source_neighbor_rva': key, 'source_offset': vals[1],
                          'target_offset': vals[2]} for key, vals in sorted(matches.items(),
                              key=lambda item: sort_rva(item[0]))][:20]}


def compare_candidate(source_rva, target_rva, source_use, target_use,
                      source_table, target_table, anchors):
    result = {'target_rva': target_rva, 'status': 'INSUFFICIENT_EXPORT',
              'matched_owner_count': 0, 'exact_slot_owners': 0,
              'nearby_only_owners': 0, 'observed_run_pairs': 0,
              'exact_run_pairs': 0, 'best_run_neighbor_anchors': 0,
              'best_run_same_position_anchors': 0,
              'root_complete_pairs': 0, 'owner_details': [], 'run_pairs': [],
              'warning': 'Pointer runs are NOT verified interface/vtables; VT anchors are provisional.'}
    src, src_diag = inspect_grouped_references(source_use, source_table)
    dst, dst_diag = inspect_grouped_references(target_use, target_table)
    result['source_export_diagnostics'] = src_diag
    result['target_export_diagnostics'] = dst_diag
    result['export_errors'] = [f'SOURCE:{code}' for code in src_diag['errors']] + [
        f'TARGET:{code}' for code in dst_diag['errors']]
    result['export_warnings'] = [f'SOURCE:{code}' for code in src_diag['warnings']] + [
        f'TARGET:{code}' for code in dst_diag['warnings']]
    if src is None or dst is None:
        return result
    result['status'] = 'NO_TABLE_USE_MATCH'
    matched = defaultdict(dict)
    for source_owner, source_refs in src.items():
        a = anchors.get(source_owner)
        mapped = normalized_rva(a.get('target')) if a else None
        if not mapped or mapped not in dst:
            continue
        for s in source_refs:
            for t in dst[mapped]:
                if s['slot_offset'] != t['slot_offset']:
                    continue
                pair = (s['run_start_rva'], s['run_end_rva'],
                        t['run_start_rva'], t['run_end_rva'])
                # One source owner / table-pair vote regardless of sites/slots.
                key = (source_owner, mapped)
                priority = (int(s['exact_slot'] and t['exact_slot']),
                            int(s['referenced_index'] == t['referenced_index']),
                            int(s['run_complete'] and t['run_complete']),
                            -sort_rva(s['site_rva']), -sort_rva(t['site_rva']))
                old = matched[pair].get(key)
                if old is None or priority > old[0]:
                    matched[pair][key] = (priority, s, t)
    if not matched:
        if not src or not dst:
            result['no_match_reason'] = ('NO_OBSERVED_RUN_REFERENCES' if not src or not dst else None)
        else:
            result['no_match_reason'] = 'NO_MAPPED_OWNER_SAME_OFFSET'
        return result
    rows = []
    owner_all = defaultdict(list)
    for pair, owners in sorted(matched.items(), key=lambda item: tuple(sort_rva(x) for x in item[0])):
        details = []
        anchors_on_run = []
        for (source_owner, target_owner), (_, s, t) in owners.items():
            aligned = neighbor_alignment(s, t, anchors, excluded_source=source_rva)
            anchors_on_run.append(aligned)
            detail = {'source_owner_rva': source_owner,
                      'target_owner_rva': target_owner,
                      'source_call_site_rva': s['site_rva'],
                      'target_call_site_rva': t['site_rva'],
                      'source_slot_rva': s['slot_rva'],
                      'target_slot_rva': t['slot_rva'],
                      'source_referenced_rva': s['referenced_rva'],
                      'target_referenced_rva': t['referenced_rva'],
                      'source_slot_index': s['slot_index'],
                      'target_slot_index': t['slot_index'],
                      'source_referenced_index': s['referenced_index'],
                      'target_referenced_index': t['referenced_index'],
                      'slot_offset': s['slot_offset'],
                      'exact_slot': bool(s['exact_slot'] and t['exact_slot']),
                      'same_run_index': s['referenced_index'] == t['referenced_index'],
                      'both_runs_complete': bool(s['run_complete'] and t['run_complete']),
                      'source_run_start_rva': pair[0],
                      'source_run_end_rva': pair[1],
                      'target_run_start_rva': pair[2],
                      'target_run_end_rva': pair[3],
                      'neighbor_anchors': aligned['unique_neighbor_anchors'],
                      'same_position_neighbor_anchors': aligned['same_relative_position']}
            details.append(detail)
            owner_all[source_owner].append(detail)
        exact = {d['source_owner_rva'] for d in details if d['exact_slot']}
        nonexact = {d['source_owner_rva'] for d in details if not d['exact_slot']}
        run_row = {'source_run_start_rva': pair[0], 'source_run_end_rva': pair[1],
                   'target_run_start_rva': pair[2], 'target_run_end_rva': pair[3],
                   'mapped_owners': len(owners), 'exact_slot_owners': len(exact),
                   'neighbor_only_owners': len(nonexact - exact),
                   'both_runs_complete': all(d['both_runs_complete'] for d in details),
                   'best_neighbor_anchors': max((x['unique_neighbor_anchors'] for x in anchors_on_run), default=0),
                   'best_same_position_neighbor_anchors': max((x['same_relative_position'] for x in anchors_on_run), default=0),
                   'owner_details': sorted(details, key=lambda d: sort_rva(d['source_owner_rva']))}
        rows.append(run_row)
    # One owner counted at most once across all run pairs. For the detailed
    # CSV show its strongest pair, but expose every run pair in the JSON.
    chosen = {}
    for owner, details in owner_all.items():
        chosen[owner] = max(details, key=lambda x:(int(x['exact_slot']),
            x['same_position_neighbor_anchors'], x['neighbor_anchors'],
            int(x['same_run_index']), -sort_rva(x['source_run_start_rva'])))
    exact_owners = {o for o,d in chosen.items() if d['exact_slot']}
    complete_pairs = sum(r['both_runs_complete'] for r in rows)
    result.update(status='TABLE_CONTEXT_OBSERVED', matched_owner_count=len(owner_all),
                  exact_slot_owners=len(exact_owners),
                  nearby_only_owners=len(owner_all)-len(exact_owners),
                  observed_run_pairs=len(rows),
                  exact_run_pairs=sum(r['exact_slot_owners']>0 for r in rows),
                  root_complete_pairs=complete_pairs,
                  best_run_neighbor_anchors=max((r['best_neighbor_anchors'] for r in rows),default=0),
                  best_run_same_position_anchors=max((r['best_same_position_neighbor_anchors'] for r in rows),default=0),
                  owner_details=sorted(chosen.values(),key=lambda x:sort_rva(x['source_owner_rva'])),
                  run_pairs=sorted(rows,key=lambda x:(-x['exact_slot_owners'], -x['mapped_owners'],
                                                -x['best_neighbor_anchors'],sort_rva(x['source_run_start_rva']))))
    if result['exact_slot_owners']==0:
        result['status']='NEIGHBOR_ONLY_NOT_VERIFIED'
    elif result['best_run_neighbor_anchors']>=2 and result['root_complete_pairs']>0:
        result['status']='EXACT_SLOT_AND_NEIGHBOR_REVIEW'
    else:
        result['status']='EXACT_SLOT_CONTEXT_REVIEW'
    return result


def build_table_identity_review(groups, known_use, target_use, known_table, target_table,
                                anchors, source_hash=None, target_hash=None):
    rows = []
    counts = defaultdict(int)
    for group in groups:
        source = group['source_rva']
        candidates = [compare_candidate(source, t, known_use.get(source),target_use.get(t),
                           known_table.get(source),target_table.get(t),anchors) for t in group['target_rvas']]
        # A leader is only a *diagnostic* lead if source and target are complete;
        # no score involving nearby references alone may elect a positive lead.
        valid = [c for c in candidates if c['status'] in
                 ('EXACT_SLOT_CONTEXT_REVIEW','EXACT_SLOT_AND_NEIGHBOR_REVIEW')]
        score = lambda c:(c['exact_slot_owners'],c['best_run_same_position_anchors'],
                            c['best_run_neighbor_anchors'])
        leader = max(valid,key=score) if valid else None
        tied = [c for c in valid if score(c)==score(leader)] if leader else []
        complete = not group.get('upstream_incomplete') and all(c['status']!='INSUFFICIENT_EXPORT' for c in candidates)
        if not complete: decision='INCOMPLETE_COVERAGE'
        elif not leader: decision='NO_EXACT_SLOT_CORROBORATION'
        elif len(tied)>1: decision='TABLE_IDENTITY_TIE'
        elif leader['exact_slot_owners']<2: decision='WEAK_EXACT_SLOT_SUPPORT'
        elif (leader['root_complete_pairs']>=1 and
              leader['best_run_same_position_anchors']>=2): decision='TABLE_CONTEXT_LEAD_REVIEW'
        elif leader['root_complete_pairs']==0: decision='INCOMPLETE_RUN_BOUNDARIES'
        else: decision='SINGLE_TABLE_CONTEXT_REVIEW'
        counts[decision]+=1
        rows.append({**group,'decision':decision,'complete':complete,
                     'leader_for_review':leader['target_rva'] if leader and len(tied)==1 else None,
                     'candidate_count':len(candidates),
                     'candidates':sorted(candidates,key=lambda c:(-c['exact_slot_owners'],
                        -c['best_run_same_position_anchors'],-c['matched_owner_count'],sort_rva(c['target_rva'])))})
    return {'schema':SCHEMA,'pair_identity':{'known_sha256':source_hash,'target_sha256':target_hash},
            'summary':{'groups':len(rows),'candidates':sum(len(x['candidates']) for x in rows),
                       'decisions':dict(counts),
                       'candidates_with_export_errors':sum(bool(c['export_errors']) for x in rows for c in x['candidates']),
                       'candidates_with_filtered_slots':sum(any('FILTERED_RAW_SLOTS' in w for w in c['export_warnings']) for x in rows for c in x['candidates'])},'items':rows,
            'warning':('DIAGNOSTIC ONLY. A pointer run is not proven to be an interface table or vtable. '
                       'Matched owners and neighboring functions rely on provisional VT anchors. '
                       'Even 38 owner matches within one run are not 38 independent table identities. '
                       'No automatic RVA assignment, approval or TOML changes.')}


def write_table_identity_review(out, review):
    folder=report_root(out);folder.mkdir(parents=True,exist_ok=True)
    atomic_json(folder/'table_identity_review.json', review)
    with (folder/'table_identity_summary.csv').open('w',newline='',encoding='utf-8-sig') as f:
        w=csv.writer(f);w.writerow(['section','function','source_rva','decision','leader_for_review','candidate_count','complete'])
        for item in review['items']:
            w.writerow([';'.join(item['sections']),';'.join(item['names']),item['source_rva'],
                        item['decision'],item['leader_for_review'] or '',item['candidate_count'],item['complete']])
    with (folder/'table_identity_candidates.csv').open('w',newline='',encoding='utf-8-sig') as f:
        w=csv.writer(f);w.writerow(['section','function','source_rva','target_rva','status','owners',
            'exact_slot_owners','nearby_only_owners','observed_run_pairs','exact_run_pairs',
            'complete_run_pairs','max_nearby_anchors','same_position_anchors',
            'export_errors','export_warnings','no_match_reason',
            'source_usage_refs_accepted','target_usage_refs_accepted'])
        for item in review['items']:
            for c in item['candidates']:
                w.writerow([';'.join(item['sections']),';'.join(item['names']),item['source_rva'],
                    c['target_rva'],c['status'],c['matched_owner_count'],c['exact_slot_owners'],
                    c['nearby_only_owners'],c['observed_run_pairs'],c['exact_run_pairs'],
                    c['root_complete_pairs'],c['best_run_neighbor_anchors'],c['best_run_same_position_anchors'],
                    ';'.join(c['export_errors']), ';'.join(c['export_warnings']),c.get('no_match_reason',''),
                    c['source_export_diagnostics']['stats']['accepted_references'],
                    c['target_export_diagnostics']['stats']['accepted_references']])
    with (folder/'table_identity_export_diagnostics.csv').open('w',newline='',encoding='utf-8-sig') as f:
        w=csv.writer(f);w.writerow(['function','source_rva','target_rva','side','errors','warnings',
            'raw_slot_locations','validated_slots','usage_slot_users','accepted_references',
            'unique_owners','rejected_references'])
        for item in review['items']:
            for c in item['candidates']:
                for side in ('source','target'):
                    diag=c[side+'_export_diagnostics'];stats=diag['stats']
                    w.writerow([';'.join(item['names']), item['source_rva'],c['target_rva'],side,
                        ';'.join(diag['errors']),';'.join(diag['warnings']),
                        stats['raw_slot_locations'],stats['validated_slots'],stats['usage_slot_users'],
                        stats['accepted_references'],stats['unique_owners'],
                        json.dumps(stats['rejected_references'],ensure_ascii=False,sort_keys=True)])
    with (folder/'table_identity_owner_sites.csv').open('w',newline='',encoding='utf-8-sig') as f:
        w=csv.writer(f);w.writerow(['function','source_rva','target_rva','source_owner_rva',
             'target_owner_rva','source_call_site_rva','target_call_site_rva',
             'source_run_start_rva','target_run_start_rva','source_slot_rva','target_slot_rva',
             'source_referenced_rva','target_referenced_rva','slot_offset','exact_slot',
             'same_run_index','both_runs_complete','neighbor_anchors'])
        for item in review['items']:
            for c in item['candidates']:
                for d in c['owner_details']:
                    w.writerow([';'.join(item['names']),item['source_rva'],c['target_rva'],
                       d['source_owner_rva'],d['target_owner_rva'],d['source_call_site_rva'],
                       d['target_call_site_rva'],d['source_run_start_rva'],d['target_run_start_rva'],
                       d['source_slot_rva'],d['target_slot_rva'],d['source_referenced_rva'],
                       d['target_referenced_rva'],d['slot_offset'],d['exact_slot'],
                       d['same_run_index'],d['both_runs_complete'],d['neighbor_anchors']])
    return {'status':'ok', **review['summary'], 'files':['table_identity_review.json',
        'table_identity_summary.csv','table_identity_candidates.csv','table_identity_owner_sites.csv',
        'table_identity_export_diagnostics.csv']}


def run_table_identity_review(ghidra_home, known_project, target_project, matching, joint, out,
                              vt_csv=None,known_md5=None,target_md5=None,progress=print):
    groups=select_usage_groups(joint,matching)
    sources=sorted({x['source_rva'] for x in groups},key=sort_rva)
    targets=sorted({t for x in groups for t in x['target_rvas']},key=sort_rva)
    if not sources:
        return write_table_identity_review(out,build_table_identity_review([],{}, {},{}, {}, {},
                       known_project['sha256'],target_project['sha256']))
    progress('v0.10.9 Hotfix 1: verifying pointer run provenance for {} groups / {} targets'.format(len(groups),len(targets)))
    source_table, source_meta=prepare_table_export(ghidra_home,known_project,sources,out,'identity_known',progress)
    target_table, target_meta=prepare_table_export(ghidra_home,target_project,targets,out,'identity_target',progress)
    selection_source,_ = _slot_selection(source_table)
    selection_target,_ = _slot_selection(target_table)
    source_use, source_cache=prepare_usage_export(ghidra_home,known_project,selection_source,out,'identity_known',progress)
    target_use, target_cache=prepare_usage_export(ghidra_home,target_project,selection_target,out,'identity_target',progress)
    excluded={normalized_rva(x.get('reference_rva')) for x in matching.get('items', [])}
    anchors,meta=load_vt_anchors(vt_csv,selected_sources=excluded,
                         expected_source_md5=known_md5,expected_target_md5=target_md5)
    review=build_table_identity_review(groups,source_use,target_use,source_table,target_table,anchors,
                                      known_project['sha256'],target_project['sha256'])
    review['provenance']={'source_table_export':source_meta,'target_table_export':target_meta,
        'source_use_export':source_cache,'target_use_export':target_cache,
        'anchor_quality':meta, 'excluded_known_functions':len(excluded)}
    result=write_table_identity_review(out,review)
    return {**result,'source_use_export':source_cache,'target_use_export':target_cache}
