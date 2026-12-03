"""v0.9.9 read-only grouping of inferred pointer arrays and repeated contexts.

Consumes verified schema-2 Ghidra exports from table_alignment. Never labels an
inferred pointer run as C++ vtable; no RTTI/type assertions and no RVA rewrites.
"""
from collections import defaultdict
import csv
import os
from pathlib import Path
from app.reports.report_layout import report_root

from app.core.cache_engine import atomic_json
from app.analysis.deep_cfg import normalized_rva


def _sort_key(rva):
    return int(rva, 16)


def _slot_family(slot):
    if (slot.get('kind') != 'POINTER_ARRAY_CANDIDATE' or
            not slot.get('run_complete')):
        return None
    return (slot.get('section') or 'UNKNOWN',
            normalized_rva(slot.get('run_start_rva')),
            normalized_rva(slot.get('run_end_rva')))


def _family_id(key):
    if not key:
        return None
    return '{}:{}:{}'.format(*key)


def _indexed_slots(exports):
    lookup = {}
    for rva, obj in exports.items():
        if obj.get('status') not in ('OK', 'TRUNCATED'):
            continue
        lookup[rva] = {s['slot_rva']: s for s in obj.get('table_slots', [])}
    return lookup


def build_structure_review(table_review, known_exports, target_exports):
    """Describe table families, repeated anchor support, and cross-method layout.

    Relative positioning checks are conditional on unverified table leaders.
    No entry is re-ranked; repeated evidence is not counted twice.
    """
    known = _indexed_slots(known_exports)
    target = _indexed_slots(target_exports)
    families = defaultdict(lambda: {'members': set(), 'sections': set(),
                                    'slots': set(), 'complete': True})
    items = []
    chosen = []
    for item in table_review.get('items', []):
        section = str(item['section'])
        source_rva = item['source_rva']
        contexts = defaultdict(list)
        candidate_data = []
        for row in item.get('candidates', []):
            target_rva = row['target_rva']
            alignment = row['table_alignment']
            best = alignment.get('best_pair') or {}
            s_slot = known.get(source_rva, {}).get(best.get('source_slot'))
            t_slot = target.get(target_rva, {}).get(best.get('target_slot'))
            sf = _slot_family(s_slot) if s_slot else None
            tf = _slot_family(t_slot) if t_slot else None
            if tf:
                family = families[tf]
                family['members'].add(target_rva)
                family['sections'].add(section)
                family['slots'].add(best['target_slot'])
            # The signature describes identical corroborating *relative offsets*.
            # It is not a fingerprint of identity, RTTI, or independent truth.
            offset_signature = tuple(best.get('matching_offsets') or [])
            if alignment.get('comparable') and sf and tf:
                signature = (best['source_slot'], offset_signature,
                             alignment['table_hits'], alignment['table_tested'])
                contexts[signature].append((target_rva, tf))
            candidate_data.append({
                'target_rva': target_rva,
                'source_table_family': _family_id(sf),
                'target_table_family': _family_id(tf),
                'source_slot': best.get('source_slot'),
                'target_slot': best.get('target_slot'),
                'table_hits': alignment.get('table_hits', 0),
                'table_tested': alignment.get('table_tested', 0),
                'comparable': bool(alignment.get('comparable')),
                'complete_table_pair': bool(sf and tf),
                'rtti_status': 'NOT_ANALYZED',
            })
        repeated = []
        for sig, matches in contexts.items():
            distinct = {m[1] for m in matches}
            if len(matches) > 1 and len(distinct) > 1:
                repeated.append({
                    'source_slot': sig[0],
                    'anchor_offsets': list(sig[1]),
                    'table_hits': sig[2], 'table_tested': sig[3],
                    'target_candidates': sorted((m[0] for m in matches), key=_sort_key),
                    'distinct_table_families': sorted(_family_id(x) for x in distinct),
                    'reason': 'SAME_ANCHOR_OFFSETS_IN_DIFFERENT_POINTER_RUNS',
                })
        leader = item.get('unique_table_leader')
        chosen_info = next((r for r in candidate_data if r['target_rva'] == leader), None)
        if chosen_info and chosen_info['complete_table_pair']:
            chosen.append({'section':section, 'name':item['name'],
                           'source_rva':source_rva, **chosen_info})
        items.append({'section':section, 'name':item['name'],
                      'source_rva':source_rva,
                      'selected_for':item.get('selection_reasons', []),
                      'interior_hint':bool(item.get('interior_hint')),
                      'candidates':candidate_data,
                      'repeated_support_groups':repeated,
                      'repeated_support_group_count':len(repeated),
                      'distinct_target_table_families':len(set(
                          r['target_table_family'] for r in candidate_data
                          if r['target_table_family'])),
                      'table_leader':leader,
                      'table_decision':item.get('decision')})
    # Two tentative leaders originating from the same source pointer run can
    # corroborate *relative* layout or expose a contradiction in the target.
    # This is not independent evidence: leaders were chosen using table anchors.
    layout=[]
    for i,a in enumerate(chosen):
        for b in chosen[i+1:]:
            if a['source_table_family']!=b['source_table_family']:
                continue
            known_delta=_sort_key(b['source_slot'])-_sort_key(a['source_slot'])
            target_delta=_sort_key(b['target_slot'])-_sort_key(a['target_slot'])
            if a['target_table_family']!=b['target_table_family']:
                status='DIFFERENT_TARGET_TABLE'
            elif known_delta==target_delta:
                status='SAME_RELATIVE_SLOT_DELTA'
            else:
                status='DIFFERENT_RELATIVE_SLOT_DELTA'
            layout.append({'source_a':a['section'], 'source_b':b['section'],
                           'name_a':a['name'], 'name_b':b['name'],
                           'known_slot_delta':known_delta,
                           'target_slot_delta':target_delta,
                           'status':status,
                           'known_family':a['source_table_family'],
                           'target_family_a':a['target_table_family'],
                           'target_family_b':b['target_table_family']})
    groups=[]
    for (sec,start,end), info in sorted(families.items(),
                                       key=lambda x:(x[0][0],_sort_key(x[0][1]))):
        groups.append({'id':_family_id((sec,start,end)),
                       'section':sec, 'start_rva':start, 'end_rva':end,
                       'unique_candidate_rvas':sorted(info['members'],key=_sort_key),
                       'source_sections':sorted(info['sections']),
                       'candidate_count':len(info['members']),
                       'slot_count':len(info['slots']),
                       'classification':'INFERRED_POINTER_RUN_NOT_PROVEN_VTABLE',
                       'rtti_status':'NOT_ANALYZED'})
    return {'schema':'dll_analyzer_table_structures_v1',
            'source_table_review_matching_sha256':table_review.get('matching_sha256'),
            'items':items,'families':groups,'relative_layout':layout,
            'selected_entries':len(items),
            'table_families':len(groups),
            'repeated_contexts':sum(x['repeated_support_group_count'] for x in items),
            'relative_layout_checks':len(layout),
            'warnings':[
                'Pointer runs are inferred, not verified C++ vtables.',
                'RTTI is not inspected in this version; NOT_ANALYZED is not absence.',
                'Relative-layout checks reuse tentative leaders and are not independent confirmation.',
                'Complete table run boundaries are inferred from recognised function pointers.',
                'No existing candidate ranking or TOML entries are overwritten.',
            ]}


def write_structure_review(folder,report):
    folder=report_root(folder);folder.mkdir(exist_ok=True,parents=True)
    atomic_json(folder/'table_structures.json', report)

    def save(filename, fields, rows):
        dst=folder/filename
        tmp=folder/(filename+'.partial')
        with tmp.open('w',encoding='utf-8-sig',newline='') as fp:
            writer=csv.DictWriter(fp,fieldnames=fields,extrasaction='ignore')
            writer.writeheader();writer.writerows(rows)
        os.replace(tmp,dst)

    save('table_structures_summary.csv',
         ['section','name','source_rva','selected_for','interior_hint',
          'candidates','distinct_target_table_families',
          'repeated_support_group_count','table_leader','table_decision'],
         [{**item,'selected_for':'; '.join(item['selected_for']),
           'candidates':len(item['candidates'])} for item in report['items']])
    save('table_families.csv',
         ['id','section','start_rva','end_rva','candidate_count','slot_count',
          'source_sections','unique_candidate_rvas','classification','rtti_status'],
         [{**f,'source_sections':'; '.join(f['source_sections']),
           'unique_candidate_rvas':'; '.join(f['unique_candidate_rvas'])}
          for f in report['families']])
    save('table_relative_layout.csv',
         ['source_a','source_b','name_a','name_b','known_slot_delta',
          'target_slot_delta','status','known_family','target_family_a','target_family_b'],
         report['relative_layout'])
    return ['table_structures.json','table_structures_summary.csv',
            'table_families.csv','table_relative_layout.csv']
