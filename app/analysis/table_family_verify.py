"""v0.10.9 HF2: read-only, whole-pointer-run corroboration and reference coverage.

Only examines *observed contiguous function-pointer runs* from the unchanged
Ghidra ExportTableAlignment.java exporter. It does not assert that those runs
are vtables, nor that two runs belong to identical interfaces. Exact owner
pairs are taken from the preceding strict table_identity review. The algorithm
never assigns or exports a target RVA.

Guardrails:
* distinguish raw nearby-slot scans from references inside a run;
* count each distinct neighboring source FUNCTION only once;
* exclude the selected function and any unresolved aliases from VT anchors;
* only compare whole-function hashes if UNIQUE in both full inventories;
* never turn repeated pointers or a single owner into independent evidence;
* fail closed if provenance, run boundaries or cache entries are incomplete.
"""
import csv
from collections import Counter, defaultdict
from pathlib import Path
from app.reports.report_layout import report_root

from app.core.cache_engine import atomic_json
from app.analysis.call_xref import load_vt_anchors
from app.analysis.deep_cfg import normalized_rva
from app.analysis.table_alignment import prepare_table_export
from app.analysis.usage_context import prepare_usage_export, _slot_selection, select_usage_groups
from app.analysis.table_identity import inspect_grouped_references, number, sort_rva

SCHEMA = 1


def _hex(v):
    return normalized_rva(v)


def _int(v):
    return number(v)


def reconstruct_runs(export, expected_rva):
    """Reconstruct complete ordered method-pointer sequences from cached neighbors.

    These neighbors were read directly from the data section by Ghidra. They
    contain *function entry RVAs*, not inferred method identities.
    """
    result = []
    errors = []
    if not isinstance(export, dict) or export.get('status') != 'OK' or \
       export.get('address_kind') != 'FUNCTION_START' or not export.get('scan_complete'):
        return [], ['MISSING_OR_INCOMPLETE_TABLE_EXPORT']
    size = export.get('pointer_size')
    if size not in (4, 8):
        return [], ['BAD_POINTER_SIZE']
    for slot in export.get('table_slots', []):
        if not isinstance(slot, dict) or slot.get('kind') != 'POINTER_ARRAY_CANDIDATE':
            continue
        if not slot.get('run_complete'):
            errors.append('PARTIAL_RUN')
            continue
        center, start, end = (_int(slot.get(k)) for k in ('slot_rva','run_start_rva','run_end_rva'))
        if None in (center, start, end) or start > center or center > end or (end-start)%size:
            errors.append('BAD_RUN_BOUNDS'); continue
        total = (end-start)//size+1
        if total > 2*129+1 or total != slot.get('run_slots'):
            errors.append('INVALID_RUN_LENGTH'); continue
        center_index=(center-start)//size
        members=[None]*total
        for neighbor in slot.get('neighbors',[]):
            if not isinstance(neighbor,dict) or type(neighbor.get('offset')) is not int:
                errors.append('BAD_NEIGHBOR_RECORD');continue
            index=center_index+neighbor['offset']
            rva=_hex(neighbor.get('rva'))
            if not 0<=index<total or not rva or (members[index] and members[index]!=rva):
                errors.append('INVALID_NEIGHBOR_POSITION'); continue
            members[index]=rva
        if (any(v is None for v in members) or members[center_index] != _hex(expected_rva)):
            errors.append('INCOMPLETE_NEIGHBOR_SEQUENCE');continue
        result.append({'start_rva':_hex(slot['run_start_rva']),
                       'end_rva':_hex(slot['run_end_rva']),
                       'slot_rva':_hex(slot['slot_rva']),
                       'pointer_size':size,'center_index':center_index,
                       'length':total,'members':members,
                       'source_section':slot.get('section'),
                       'run_complete':True})
    # Multiple slots may describe the same physical array. Keep only one.
    unique={}
    for run in result:
        key=(run['start_rva'],run['end_rva'],run['slot_rva'])
        unique[key]=run
    return list(unique.values()),sorted(set(errors))


def fingerprint_index(rows):
    """Map unique full-binary hashes to RVAs; omit nonunique/invalid hashes."""
    by_rva={}
    counts={key:Counter() for key in ('byte_sha256','semantic_sha256')}
    for row in rows:
        rva=_hex(row.get('rva'))
        if not rva:continue
        by_rva[rva]=row
        for key in counts:
            h=row.get(key)
            if isinstance(h,str) and len(h)==64 and all(c in '0123456789abcdef' for c in h.lower()):
                if key != 'semantic_sha256' or row.get('semantic_status')=='OK':
                    counts[key][h]+=1
    return by_rva,counts


def compare_run_sequences(src, dst, anchors, source_inv, target_inv, source_rva, excluded_sources=()):
    """Compare each DISTINCT neighboring method. No evidence from repeated pointers."""
    src_rows, src_count=source_inv
    dst_rows, dst_count=target_inv
    result={'source_run_start_rva':src['start_rva'],'target_run_start_rva':dst['start_rva'],
            'source_slot_rva':src['slot_rva'],'target_slot_rva':dst['slot_rva'],
            'source_slots':src['length'],'target_slots':dst['length'],
            'source_center_index':src['center_index'],'target_center_index':dst['center_index'],
            'source_unique_methods':len(set(src['members'])),
            'target_unique_methods':len(set(dst['members'])),
            'vt_matched_functions':0,'vt_same_relative_functions':0,
            'byte_unique_matches':0,'byte_same_relative_matches':0,
            'semantic_unique_matches':0,'semantic_same_relative_matches':0,
            'unique_supporting_source_rvas':[], 'unique_match_details':[],
            'repeated_slots_are_not_independent':True,
            'run_shape_equal':False,'run_shape_shared_positions':0,
            'run_shape_tested_positions':0}
    # Relative repetition arrangement only; NOT a function identity proof.
    src_pattern={r:[] for r in set(src['members'])}
    for i, r in enumerate(src['members']):src_pattern[r].append(i-src['center_index'])
    dst_pattern={r:[] for r in set(dst['members'])}
    for i, r in enumerate(dst['members']):dst_pattern[r].append(i-dst['center_index'])
    shared_offsets = set(range(-src['center_index'],src['length']-src['center_index'])) & \
                     set(range(-dst['center_index'],dst['length']-dst['center_index']))
    for i in shared_offsets:
        if i==0:continue
        a=src['members'][src['center_index']+i]
        b=dst['members'][dst['center_index']+i]
        result['run_shape_tested_positions']+=1
        # Equality pattern means same *repetition count*, not same method.
        a_count=sum(j in shared_offsets for j in src_pattern[a])
        b_count=sum(j in shared_offsets for j in dst_pattern[b])
        if a_count==b_count:result['run_shape_shared_positions']+=1
    result['run_shape_equal']=(src['length']==dst['length'] and
        sorted(map(len,src_pattern.values()))==sorted(map(len,dst_pattern.values())))
    mapped={}
    for s, positions in src_pattern.items():
        if s==_hex(source_rva) or s in excluded_sources:continue # No self / selected functions as proof.
        expected=anchors.get(s)
        expected_rva=_hex(expected.get('target')) if isinstance(expected,dict) else None
        fingerprint_matches={}
        source_row=src_rows.get(s, {})
        for name in ('byte_sha256','semantic_sha256'):
            h=source_row.get(name)
            if not (isinstance(h,str) and len(h)==64 and
                    src_count[name].get(h)==1 and dst_count[name].get(h)==1):continue
            if name=='semantic_sha256' and source_row.get('semantic_status')!='OK':continue
            options=[rva for rva in set(dst['members'])
                     if dst_rows.get(rva,{}).get(name)==h and
                     (name!='semantic_sha256' or dst_rows.get(rva,{}).get('semantic_status')=='OK')]
            if len(options)==1:fingerprint_matches[name]=options[0]
        evidence={}
        if expected_rva in dst_pattern:evidence['vt']=expected_rva
        for name,match in fingerprint_matches.items():evidence[name]=match
        # Code hashes and VT may point to DIFFERENT target methods: explicit conflict.
        for typ, rva in evidence.items():
            if rva not in dst_pattern:continue
            dst_positions=dst_pattern[rva]
            same=bool(set(positions)&set(dst_positions))
            detail=mapped.setdefault(s, {'source_rva':s,'methods':{}, 'conflict':False})
            detail['methods'][typ]={'target_rva':rva,'same_relative':same,
                                     'source_occurrences':len(positions),
                                     'target_occurrences':len(dst_positions)}
        if s in mapped:
            mapped[s]['conflict']=len({v['target_rva'] for v in mapped[s]['methods'].values()})>1
    for s, detail in sorted(mapped.items(),key=lambda p:sort_rva(p[0])):
        if detail['conflict']:continue # Conflict cannot be positive evidence.
        for typ, entry in detail['methods'].items():
            if typ=='vt':
                result['vt_matched_functions']+=1
                result['vt_same_relative_functions']+=int(entry['same_relative'])
            elif typ=='byte_sha256':
                result['byte_unique_matches']+=1
                result['byte_same_relative_matches']+=int(entry['same_relative'])
            elif typ=='semantic_sha256':
                result['semantic_unique_matches']+=1
                result['semantic_same_relative_matches']+=int(entry['same_relative'])
        result['unique_supporting_source_rvas'].append(s)
    result['unique_match_details']=list(mapped.values())[:64]
    result['unique_supporting_source_rvas']=sorted(set(result['unique_supporting_source_rvas']),key=sort_rva)
    result['independent_neighbor_sources']=len(result['unique_supporting_source_rvas'])
    result['conflicting_neighbor_sources']=sum(v['conflict'] for v in mapped.values())
    return result


def outside_run_diagnostics(usage, table):
    """Explain wide scan coverage; outside references are NEVER counted as slot proof."""
    report={'total_usage_rows':0,'accepted_inside_run':0,'outside_run':0,
            'outside_before':0,'outside_after':0,'outside_1_to_4':0,
            'outside_5_to_32':0,'outside_over_32':0,
            'outside_unique_sites':0,'outside_unique_owners':0,
            'filtered_raw_slots':0,'warnings':[]}
    if not isinstance(table,dict) or not isinstance(usage,dict):
        report['warnings'].append('MISSING_EXPORT');return report
    if usage.get('status')!='OK' or table.get('status')!='OK':
        report['warnings'].append('INCOMPLETE_EXPORT');return report
    slots={_hex(s.get('slot_rva')):s for s in table.get('table_slots',[]) if isinstance(s,dict)}
    report['total_usage_rows']=len(usage.get('slot_users',[]))
    report['filtered_raw_slots']=max(0,table.get('table_slots_total',0)-len(slots))
    sites=set();owners=set()
    for ref in usage.get('slot_users',[]):
        slot=slots.get(_hex(ref.get('slot_rva')))
        if not slot:continue
        size=table.get('pointer_size')
        off=ref.get('slot_offset')
        if size not in (4,8) or type(off)!=int or off%size:continue
        center,start,end=(_int(slot.get(k)) for k in ('slot_rva','run_start_rva','run_end_rva'))
        if None in (center,start,end):continue
        addr=center-off
        if start<=addr<=end:
            report['accepted_inside_run']+=1
            continue
        report['outside_run']+=1
        report['outside_before' if addr<start else 'outside_after']+=1
        delta=((start-addr) if addr<start else (addr-end))//size
        report['outside_1_to_4' if delta<=4 else 'outside_5_to_32' if delta<=32
               else 'outside_over_32']+=1
        sites.add((_hex(ref.get('caller_rva')),_hex(ref.get('site_rva')),_hex(ref.get('slot_rva')),off))
        owners.add(_hex(ref.get('caller_rva')))
    report['outside_unique_sites']=len(sites)
    report['outside_unique_owners']=len(owners-{None})
    return report


def evaluate_family(groups, known_table, target_table, known_use, target_use,
                    identity_review, vt_anchors, known_inventory, target_inventory,
                    source_hash=None,target_hash=None,excluded_sources=()):
    inv_s=fingerprint_index(known_inventory)
    inv_t=fingerprint_index(target_inventory)
    strict={g['source_rva']:g for g in identity_review.get('items',[])}
    items=[];counts=Counter();all_slots=[]
    for group in groups:
        src=group['source_rva'];s_runs,s_errors=reconstruct_runs(known_table.get(src),src)
        s_cov=outside_run_diagnostics(known_use.get(src),known_table.get(src))
        strict_candidates={c['target_rva']:c for c in strict.get(src,{}).get('candidates',[])}
        candidates=[]
        for target in group['target_rvas']:
            d_runs,d_errors=reconstruct_runs(target_table.get(target),target)
            d_cov=outside_run_diagnostics(target_use.get(target),target_table.get(target))
            if len(s_runs)*len(d_runs)>4096:
                raise ValueError('Excessive pointer run combinations')
            pairs=[compare_run_sequences(s,t,vt_anchors,inv_s,inv_t,src,excluded_sources)
                   for s in s_runs for t in d_runs]
            strict_c=strict_candidates.get(target, {})
            # Corroboration MUST refer to the same source+target physical run
            # pair. Otherwise a caller observed on table A could falsely boost
            # unrelated neighboring methods on table B.
            provenance={
                (p.get('source_run_start_rva'),p.get('target_run_start_rva')):p
                for p in strict_c.get('run_pairs',[])}
            for p in pairs:
                owner_run=provenance.get((p['source_run_start_rva'],
                                          p['target_run_start_rva']),{})
                p['exact_owner_matches_for_run']=owner_run.get('exact_slot_owners',0)
                site_aligned=set()
                site_unaligned=set()
                owner_hash_matches=set()
                for detail in owner_run.get('owner_details',[]):
                    s_owner=_hex(detail.get('source_owner_rva'))
                    t_owner=_hex(detail.get('target_owner_rva'))
                    s_site=_int(detail.get('source_call_site_rva'))
                    t_site=_int(detail.get('target_call_site_rva'))
                    s_base=_int(s_owner); t_base=_int(t_owner)
                    if None in (s_base,t_base,s_site,t_site) or not s_owner or not t_owner:
                        continue
                    if s_site-s_base==t_site-t_base:
                        site_aligned.add(s_owner)
                    else:
                        site_unaligned.add(s_owner)
                    sh=inv_s[0].get(s_owner,{}).get('byte_sha256')
                    th=inv_t[0].get(t_owner,{}).get('byte_sha256')
                    if sh and len(sh)==64 and sh==th:
                        owner_hash_matches.add(s_owner)
                p['owner_same_instruction_offsets']=len(site_aligned)
                p['owner_different_instruction_offsets']=len(site_unaligned-site_aligned)
                p['owner_same_byte_hash']=len(owner_hash_matches)
            pairs.sort(key=lambda p:(-p['exact_owner_matches_for_run'],
                     -p['independent_neighbor_sources'],
                     -p['vt_same_relative_functions'],-p['byte_same_relative_matches'],
                     sort_rva(p['target_run_start_rva'])))
            exact_owners=strict_c.get('exact_slot_owners',0)

            # Owner and table method evidence are separate; one table ≠ many tables.
            best=pairs[0] if pairs else None
            support=best['independent_neighbor_sources'] if best else 0
            colocated_owners=best['exact_owner_matches_for_run'] if best else 0
            if s_errors or d_errors or not s_runs or not d_runs:
                status='INCOMPLETE_RUN_DATA' if s_errors or d_errors else 'NO_COMPLETE_RUN'
            elif best and best['conflicting_neighbor_sources']:
                status='CONFLICTING_NEIGHBOR_IDENTITIES'
            elif colocated_owners and support>=2:
                status='OWNER_AND_NEIGHBORS_REVIEW'
            elif colocated_owners:
                status='EXACT_OWNER_ONLY_REVIEW'
            elif support>=2:
                status='NEIGHBORS_NO_OWNER_REVIEW'
            else:
                status='NO_DISTINGUISHING_FAMILY_EVIDENCE'
            c={'target_rva':target,'status':status,'exact_owner_matches':exact_owners,
               'best_colocated_exact_owners':colocated_owners,
               'best_owner_site_offsets_equal':best['owner_same_instruction_offsets'] if best else 0,
               'best_owner_byte_hash_equal':best['owner_same_byte_hash'] if best else 0,
               'source_run_count':len(s_runs),'target_run_count':len(d_runs),
               'source_run_errors':s_errors,'target_run_errors':d_errors,
               'source_reference_coverage':s_cov,'target_reference_coverage':d_cov,
               'best_independent_neighbor_sources':support,
               'best_vt_same_relative':best['vt_same_relative_functions'] if best else 0,
               'best_byte_same_relative':best['byte_same_relative_matches'] if best else 0,
               'best_semantic_same_relative':best['semantic_same_relative_matches'] if best else 0,
               'best_run':best,'run_comparisons':pairs[:64],
               'strict_identity_status':strict_c.get('status'),
               'strict_owner_run_pair_missing':bool(exact_owners and not colocated_owners)}
            candidates.append(c)
            for p in pairs:
                all_slots.append({'function':';'.join(group['names']), 'source_rva':src,
                    'target_rva':target,**{k:p[k] for k in ('source_run_start_rva',
                    'target_run_start_rva','source_slots','target_slots',
                    'source_unique_methods','target_unique_methods',
                    'vt_matched_functions','vt_same_relative_functions',
                    'byte_same_relative_matches','semantic_same_relative_matches',
                    'independent_neighbor_sources','conflicting_neighbor_sources',
                    'owner_same_instruction_offsets','owner_same_byte_hash')}})
        candidates.sort(key=lambda c:(-c['exact_owner_matches'],
                      -c['best_independent_neighbor_sources'],
                      -c['best_vt_same_relative'],sort_rva(c['target_rva'])))
        # Never promote run repetition alone or one linked owner to certainty.
        potential=[c for c in candidates if c['status']=='OWNER_AND_NEIGHBORS_REVIEW']
        top=potential[0] if len(potential)==1 else None
        decision='FAMILY_CONTEXT_LEAD_REVIEW' if top else 'NO_UNIQUE_FAMILY_CONFIRMATION'
        if any(c['status']=='INCOMPLETE_RUN_DATA' for c in candidates):
            decision='INCOMPLETE_FAMILY_COVERAGE'
        counts[decision]+=1
        items.append({'source_rva':src,'sections':group['sections'],'names':group['names'],
                      'decision':decision,'leader_for_review':top['target_rva'] if top else None,
                      'candidate_count':len(candidates),'source_run_count':len(s_runs),
                      'source_reference_coverage':s_cov,'candidates':candidates})
    return {'schema':SCHEMA,'pair_identity':{'known_sha256':source_hash,'target_sha256':target_hash},
            'summary':{'groups':len(items),'candidates':sum(x['candidate_count'] for x in items),
                       'decisions':dict(counts),'run_pairs':len(all_slots)},
            'items':items,'run_pairs_flat':all_slots,
            'warning':('DIAGNOSTIC ONLY: observed pointer runs are not proven interface tables; '
                       'VT anchors are provisional and hashes may be correlated with VT. '
                       'Repeated pointers, one owner and same-sized tables do not establish equivalence. '
                       'NO TOML changes or automatic RVA selection.')}


def write_family_report(output_dir, review):
    out=report_root(output_dir);out.mkdir(parents=True,exist_ok=True)
    atomic_json(out/'table_family_review.json',review)
    with (out/'table_family_summary.csv').open('w',newline='',encoding='utf-8-sig') as f:
        w=csv.writer(f);w.writerow(['function','source_rva','decision','leader_for_review',
            'candidate_count','source_run_count','raw_usage_rows','inside_run','outside_run',
            'outside_before','outside_after','outside_unique_owners'])
        for x in review['items']:
            cov=x['source_reference_coverage']
            w.writerow([';'.join(x['names']),x['source_rva'],x['decision'],
                x['leader_for_review'] or '',x['candidate_count'],x['source_run_count'],
                cov['total_usage_rows'],cov['accepted_inside_run'],cov['outside_run'],
                cov['outside_before'],cov['outside_after'],cov['outside_unique_owners']])
    with (out/'table_family_candidates.csv').open('w',newline='',encoding='utf-8-sig') as f:
        w=csv.writer(f);w.writerow(['function','source_rva','target_rva','status','exact_owners',
            'independent_neighbor_sources','VT_same_relative','byte_same_relative',
            'semantic_same_relative','owner_site_offsets_equal','owner_byte_hash_equal',
            'source_run_count','target_run_count',
            'target_inside_run','target_outside_run','run_errors'])
        for x in review['items']:
            for c in x['candidates']:
                w.writerow([';'.join(x['names']),x['source_rva'],c['target_rva'],c['status'],
                    c['exact_owner_matches'],c['best_independent_neighbor_sources'],
                    c['best_vt_same_relative'],c['best_byte_same_relative'],
                    c['best_semantic_same_relative'],c['best_owner_site_offsets_equal'],
                    c['best_owner_byte_hash_equal'],c['source_run_count'],
                    c['target_run_count'],c['target_reference_coverage']['accepted_inside_run'],
                    c['target_reference_coverage']['outside_run'],
                    ';'.join(c['source_run_errors']+c['target_run_errors'])])
    with (out/'table_family_run_pairs.csv').open('w',newline='',encoding='utf-8-sig') as f:
        keys=['function','source_rva','target_rva','source_run_start_rva','target_run_start_rva',
              'source_slots','target_slots','source_unique_methods','target_unique_methods',
              'vt_matched_functions','vt_same_relative_functions','byte_same_relative_matches',
              'semantic_same_relative_matches','independent_neighbor_sources',
              'conflicting_neighbor_sources','owner_same_instruction_offsets',
              'owner_same_byte_hash']
        w=csv.DictWriter(f,fieldnames=keys);w.writeheader()
        for row in review['run_pairs_flat']:
            w.writerow({key:row.get(key) for key in keys})
    return {'status':'ok',**review['summary'],'files':['table_family_review.json',
        'table_family_summary.csv','table_family_candidates.csv','table_family_run_pairs.csv']}


def run_family_review(ghidra_home, known_project,target_project,matching,joint,identity_review,
                      out,known_inventory,target_inventory,vt_csv=None,known_md5=None,
                      target_md5=None,progress=print):
    groups=select_usage_groups(joint,matching)
    sources=sorted({g['source_rva'] for g in groups},key=sort_rva)
    targets=sorted({t for g in groups for t in g['target_rvas']},key=sort_rva)
    progress('v0.10.9 HF2: reconstructing full pointer runs: {} sources, {} target RVAs'.format(len(sources),len(targets)))
    kt,kmeta=prepare_table_export(ghidra_home,known_project,sources,out,'family_known',progress)
    tt,tmeta=prepare_table_export(ghidra_home,target_project,targets,out,'family_target',progress)
    ku,kcache=prepare_usage_export(ghidra_home,known_project,_slot_selection(kt)[0],out,'family_known',progress)
    tu,tcache=prepare_usage_export(ghidra_home,target_project,_slot_selection(tt)[0],out,'family_target',progress)
    excluded={_hex(x.get('reference_rva')) for x in matching.get('items',[])}
    anchors,vtmeta=load_vt_anchors(vt_csv, selected_sources=excluded,
             expected_source_md5=known_md5,expected_target_md5=target_md5)
    review=evaluate_family(groups,kt,tt,ku,tu,identity_review,anchors,
                           known_inventory,target_inventory,known_project['sha256'],target_project['sha256'],excluded)
    review['provenance']={'known_table':kmeta,'target_table':tmeta,
                          'known_usage':kcache,'target_usage':tcache,'vt_anchors':vtmeta,
                          'excluded_selected_source_rvas':len(excluded)}
    return write_family_report(out,review)
