"""v0.10.11: complete-source-run split-before-matching validation and competitor audit.

Observations are derived from cached Ghidra pointer-run exports and complete
function inventories. The source holdout partition is created from EVERY
eligible distinct source method in a complete run, BEFORE reading target runs,
VT mappings or target hashes. Only TRAINING evidence chooses a table/candidate;
heldout evidence is opened after that choice. It is still INTERNAL corroboration
using provisional VT and code hashes, NOT independent functional ground truth.

No TOML mutation or automatic acceptance; Dispatch is intentionally excluded.
"""
import csv
import hashlib
import json
from collections import Counter, defaultdict
from pathlib import Path
from app.reports.report_layout import report_root

from app.core.cache_engine import atomic_json, load_inventory
from app.analysis.call_xref import load_vt_anchors
from app.analysis.deep_cfg import normalized_rva
from app.analysis.table_alignment import prepare_table_export
from app.analysis.table_family_verify import reconstruct_runs, fingerprint_index
from app.analysis.table_wide_rescue import prepare_wide_export, reconstruct_wide_runs
from app.analysis.usage_context import select_usage_groups
from app.ghidra.vt_bridge import md5_file

SCHEMA = 1
MIN_TRAIN_SUPPORT = 10
MIN_HOLDOUT_SUPPORT = 3
MIN_TRAIN_VT = 3
MIN_TRAIN_MARGIN = 5
MIN_RUN_OWNERS = 0  # owner references reported separately, never fabricated


def _num(x):
    return int(x, 16)


def _rva(x):
    return normalized_rva(x)


def _partition_run(run, selected_sources):
    """No target/VT/semantic evidence is consulted for this partition.

    Hash is based only on source-run start RVA and distinct source method RVA.
    Selected TOML source methods and duplicates cannot contribute evidence.
    """
    eligible = sorted(set(run['members'])-set(selected_sources), key=_num)
    return {rva: ('holdout' if hashlib.sha256(
        (run['start_rva']+'|'+rva+'|v1011').encode('ascii')).digest()[0] % 4 == 0
                  else 'train') for rva in eligible}


def _function_map(src, source_index, target_index, anchors):
    """One-to-one, globally unique full-binary hash or provisional VT mapping.

    Conflicting maps are not counted as corroboration. A function occurring
    several times in a run is still ONE observation.
    """
    known_rows, known_counts, _=source_index
    target_rows, target_counts, _=target_index
    original=known_rows.get(src,{})
    mappings={}
    anchor=anchors.get(src)
    if anchor:
        mappings['vt']=_rva(anchor.get('target'))
    for typ in ('byte_sha256','semantic_sha256'):
        h=original.get(typ)
        if not (isinstance(h,str) and len(h)==64 and
                known_counts[typ].get(h)==1 and target_counts[typ].get(h)==1):
            continue
        if typ=='semantic_sha256' and original.get('semantic_status')!='OK':
            continue
        # Hash uniqueness is global in both complete inventories, not just within a run.
        # Use inverse map cached once per call through _prepare_hash_map instead
        # of searching all 50k functions for each member.
        return_mapping=target_index[2].get(typ,{}).get(h)
        if return_mapping:mappings[typ]=return_mapping
    valid={v for v in mappings.values() if v}
    if len(valid)>1:
        return {'status':'MAPPING_CONFLICT','mappings':mappings,'target':None}
    if not valid:
        return {'status':'NO_EQUIVALENCE_ANCHOR','mappings':{},'target':None}
    return {'status':'MAPPED','mappings':mappings,'target':next(iter(valid))}


def _prepare_index(rows):
    idx=fingerprint_index(rows)
    lookup={key:{} for key in ('byte_sha256','semantic_sha256')}
    for rva, data in idx[0].items():
        for kind in lookup:
            h=data.get(kind)
            if (isinstance(h,str) and idx[1][kind].get(h)==1 and
                (kind!='semantic_sha256' or data.get('semantic_status')=='OK')):
                lookup[kind][h]=rva
    return idx[0],idx[1],lookup


def _compare_run_pair(source, target, split, source_index, target_index, anchors):
    """Evidence split precomputed; *never* use holdout when sorting candidates."""
    source_positions=defaultdict(set)
    target_positions=defaultdict(set)
    for i,rv in enumerate(source['members']):
        source_positions[rv].add(i-source['center_index'])
    for i,rv in enumerate(target['members']):
        target_positions[rv].add(i-target['center_index'])
    outcome={'source_run_start_rva':source['start_rva'],'target_run_start_rva':target['start_rva'],
             'source_slot_rva':source['slot_rva'],'target_slot_rva':target['slot_rva'],
             'source_slots':source['length'],'target_slots':target['length'],
             'source_center_index':source['center_index'],'target_center_index':target['center_index'],
             'same_center_index':source['center_index']==target['center_index'],
             'source_unique_methods':len(set(source['members'])),
             'target_unique_methods':len(set(target['members'])),
             'partition_sha256':hashlib.sha256(json.dumps(split,sort_keys=True).encode()).hexdigest(),
             'training':{'pool':0,'mapped':0,'match':0,'conflict':0,'missing_in_run':0,
                         'different_position':0,'unmapped':0,'vt_matches':0,'semantic_matches':0},
             'heldout':{'pool':0,'mapped':0,'match':0,'conflict':0,'missing_in_run':0,
                         'different_position':0,'unmapped':0,'vt_matches':0,'semantic_matches':0},
             'method_checks':[]}
    for rv, partition in split.items():
        # Critical: training is the only part ever used for selecting a run.
        info=_function_map(rv,source_index,target_index,anchors)
        stats=outcome['training' if partition=='train' else 'heldout']
        stats['pool']+=1
        item={'source_rva':rv,'partition':partition,'mapping_status':info['status'],
              'mapping_methods':sorted(info['mappings']),
              'expected_target_rva':info['target'],'observed_target_offsets':[],
              'source_offsets':sorted(source_positions[rv]),'result':None}
        if info['status']=='MAPPING_CONFLICT':
            stats['conflict']+=1;item['result']='MAPPING_CONFLICT'
        elif info['status']!='MAPPED':
            stats['unmapped']+=1;item['result']='NO_EQUIVALENCE_ANCHOR'
        else:
            stats['mapped']+=1
            where=target_positions.get(info['target'],set())
            item['observed_target_offsets']=sorted(where)
            if not where:
                stats['missing_in_run']+=1;item['result']='TARGET_NOT_IN_RUN'
            elif source_positions[rv] & where:
                stats['match']+=1;item['result']='SAME_RELATIVE_SLOT'
                if 'vt' in info['mappings']:stats['vt_matches']+=1
                if 'semantic_sha256' in info['mappings']:stats['semantic_matches']+=1
            else:
                stats['different_position']+=1;item['result']='DIFFERENT_RELATIVE_SLOT'
        outcome['method_checks'].append(item)
    outcome['train_score']=outcome['training']['match'] - 2*sum(
        outcome['training'][f] for f in ('different_position','conflict'))
    return outcome


def _alternative_health(entry, expected_rva=None, known=False):
    """No proof from a missing/partial run; keep informative per-target state."""
    if not isinstance(entry,dict):return {'status':'NO_EXPORT_ROW','reasons':['MISSING_EXPORT_ROW'],
                                          'complete_runs':0,'partial_runs':0,'raw_slots':None,'filtered_slots':0}
    reasons=[]
    if expected_rva is not None and _rva(entry.get('rva'))!=_rva(expected_rva):
        return {'status':'UNRESOLVED_ALTERNATIVE','reasons':['EXPORT_RVA_MISMATCH'],
                'complete_runs':0,'partial_runs':0,
                'raw_slots':entry.get('table_slots_total'),'filtered_slots':len(entry.get('table_slots') or [])}
    status=entry.get('status')
    if status!='OK':reasons.append('EXPORT_STATUS_'+str(status))
    if status=='OK' and entry.get('address_kind')!='FUNCTION_START':
        reasons.append('NON_FUNCTION_START')
    if status=='OK' and entry.get('scan_complete') is not True:
        reasons.append('SCAN_INCOMPLETE')
    slots=entry.get('table_slots') or []
    if not slots: reasons.append('NO_POINTER_SLOTS')
    valid_array=[s for s in slots if s.get('kind')=='POINTER_ARRAY_CANDIDATE']
    if slots and not valid_array:reasons.append('NO_POINTER_ARRAY_CANDIDATES')
    incomplete=sum(1 for s in valid_array if not s.get('run_complete'))
    if incomplete:reasons.append('PARTIAL_RUNS:'+str(incomplete))
    complete,errors=reconstruct_wide_runs(entry,_rva(entry.get('rva'))) if status=='OK' else ([],[])
    reasons.extend(errors)
    if complete and entry.get('scan_complete') is True and entry.get('address_kind')=='FUNCTION_START':
        return {'status':'COMPLETE_RUNS_AVAILABLE','reasons':sorted(set(reasons)),
                'complete_runs':len(complete),'partial_runs':incomplete,
                'raw_slots':entry.get('table_slots_total'), 'filtered_slots':len(slots)}
    return {'status':'UNRESOLVED_ALTERNATIVE','reasons':sorted(set(reasons)) or ['NO_RECONSTRUCTABLE_RUN'],
            'complete_runs':0,'partial_runs':incomplete,
            'raw_slots':entry.get('table_slots_total'),'filtered_slots':len(slots)}


def evaluate_crossvalidation(groups, known_tables, target_tables, identity_report,
                             anchors, known_inventory, target_inventory, pair, excluded_sources=()):
    if not isinstance(pair,dict) or any(not isinstance(pair.get(k),str) or len(pair[k])!=64
                                        for k in ('known_sha256','target_sha256')):
        raise ValueError('Missing SHA-256 pair identity')
    selected_sources={g['source_rva'] for g in groups} | set(excluded_sources)
    strict={g['source_rva']:g for g in identity_report.get('items',[])}
    # Independently defined from SOURCE data only, shared across source groups.
    runs_cache={}
    splits={}
    for group in groups:
        for run in reconstruct_wide_runs(known_tables.get(group['source_rva']),group['source_rva'])[0]:
            # Same physical run can be seen with different centers; holdout is
            # same for every center since partition key is the run start.
            key=run['start_rva']
            if key not in splits:splits[key]=_partition_run(run,selected_sources)
            runs_cache.setdefault(group['source_rva'],[]).append(run)
    # Only after source holdouts have been sealed do we inspect target/VT evidence.
    src_index=_prepare_index(known_inventory)
    dst_index=_prepare_index(target_inventory)
    table_train_scores=defaultdict(lambda:float('-inf'))
    entries=[];pair_rows=[];method_rows=[];audit_rows=[]
    for group in groups:
        src=group['source_rva'];s_runs=runs_cache.get(src,[])
        source_health=_alternative_health(known_tables.get(src),known=True)
        strict_cands={c['target_rva']:c for c in strict.get(src,{}).get('candidates',[])}
        candidates=[]
        for dest in group['target_rvas']:
            export=target_tables.get(dest)
            health=_alternative_health(export,expected_rva=dest)
            d_runs,_=reconstruct_wide_runs(export,dest) if health['status']=='COMPLETE_RUNS_AVAILABLE' else ([],[])
            pair_checks=[]
            if len(s_runs)*len(d_runs)>4096:
                raise ValueError('Excessive pointer-run combinations')
            for s in s_runs:
                for t in d_runs:
                    ev=_compare_run_pair(s,t,splits[s['start_rva']],src_index,dst_index,anchors)
                    pair_checks.append(ev)
            # Candidate ranking uses TRAIN ONLY; tie-breaking is deterministic.
            pair_checks.sort(key=lambda x:(-x['train_score'],-x['training']['vt_matches'],
                _num(x['target_run_start_rva']),_num(x['target_slot_rva'])))
            best=pair_checks[0] if pair_checks else None
            owner_pairs={ (v.get('source_run_start_rva'),v.get('target_run_start_rva')):v
                          for v in strict_cands.get(dest,{}).get('run_pairs',[])}
            for ev in pair_checks:
                provenance=owner_pairs.get((ev['source_run_start_rva'],ev['target_run_start_rva']),{})
                ev['exact_owner_matches']=provenance.get('exact_slot_owners',0)
                ev['run_owner_distinct']=provenance.get('mapped_owners',0)
                # Same table observed from multiple selected functions is ONE table.
                key=(ev['source_run_start_rva'],ev['target_run_start_rva'])
                table_train_scores[key]=max(table_train_scores[key],ev['train_score'])
                pair_rows.append({'function':';'.join(group['names']), 'source_rva':src,
                                  'target_rva':dest,**{k:v for k,v in ev.items() if k!='method_checks'}})
            full_coverage=bool(pair_checks) and not health.get('partial_runs') and not health.get('reasons')
            candidates.append({'target_rva':dest,'health':health,'complete':full_coverage,
                               'pairs':pair_checks,'best_pair':best,'train_score':best['train_score'] if best else None,
                               'strict_owner_status':strict_cands.get(dest,{}).get('status'),
                               'candidate_count_upstream':group.get('upstream_candidate_count')})
            if not full_coverage:
                audit_rows.append({'function':';'.join(group['names']),'source_rva':src,
                                    'target_rva':dest,**health})
        candidates.sort(key=lambda x:(-x['train_score'] if x['train_score'] is not None else float('inf'),
                                      _num(x['target_rva'])))
        entries.append({'source_rva':src,'sections':group['sections'],'names':group['names'],
                        'source_health':source_health,'source_run_count':len(s_runs),
                        'upstream_incomplete':bool(group.get('upstream_incomplete')),
                        'candidates':candidates})
    # Selection is a separate pass, *never* looks at heldout metrics for ranking.
    decisions=Counter()
    for row in entries:
        candidates=row['candidates']
        ranked=[c for c in candidates if c['best_pair']]
        winner=ranked[0] if ranked else None
        runner=ranked[1] if len(ranked)>1 else None
        best=winner['best_pair'] if winner else None
        win_score=best['train_score'] if best else 0
        # Global competing physical tables, not only other candidates of this function.
        competing_tables=sorted([(t,v) for (s,t),v in table_train_scores.items()
            if best and s==best['source_run_start_rva'] and t!=best['target_run_start_rva']],
            key=lambda v:(-v[1],_num(v[0])))
        rival_score=max((runner['train_score'] if runner else 0),
                        competing_tables[0][1] if competing_tables else 0)
        margin=win_score-rival_score
        incomplete=[c for c in candidates if not c['complete']]
        p=best or {'training':{},'heldout':{}}
        train=p['training'];test=p['heldout']
        holdout_result={key:test.get(key,0) for key in ('pool','mapped','match','conflict','unmapped','missing_in_run','different_position','vt_matches','semantic_matches')}
        # A heldout method with no comparison is UNKNOWN, not a successful verification.
        if not best:
            status='NO_COMPLETE_TABLE_COMPARISON'
        elif row['upstream_incomplete']:
            status='UPSTREAM_CANDIDATE_POOL_INCOMPLETE'
        elif not best['same_center_index']:
            status='CENTER_INDEX_MISMATCH'
        elif (train['match'] < MIN_TRAIN_SUPPORT or train['vt_matches']<MIN_TRAIN_VT or
              margin < MIN_TRAIN_MARGIN):
            status='TRAINING_EVIDENCE_WEAK_OR_AMBIGUOUS'
        elif (test['match']<MIN_HOLDOUT_SUPPORT or test['different_position'] or
              test['conflict'] or
              (test['mapped'] and test['match']/test['mapped'] < 0.70)):
            status='HELDOUT_VALIDATION_INSUFFICIENT_OR_CONFLICTING'
        elif incomplete:
            status='STRUCTURAL_LEAD_UNCHECKED_ALTERNATIVES'
        else:
            status='STRUCTURAL_LEAD_REVIEW'
        if status in ('STRUCTURAL_LEAD_UNCHECKED_ALTERNATIVES','STRUCTURAL_LEAD_REVIEW'):
            review_leader=winner['target_rva']
        else:review_leader=None
        row.update(status=status, leader_for_review=review_leader,
                   best_observed_candidate=winner['target_rva'] if winner else None,
                   train_margin_to_next=margin,heldout_result=holdout_result,
                   holdout_uses_only_preselected_source_rvas=True,
                   unresolved_alternative_count=len(incomplete),
                   runner_up_train_score=runner['train_score'] if runner else None,
                   different_target_table_count=len(competing_tables),
                   best_pair={k:v for k,v in best.items() if k!='method_checks'} if best else None)
        decisions[status]+=1
        if best:
            for detail in best['method_checks']:
                method_rows.append({'function':';'.join(row['names']),
                                    'group_source_rva':row['source_rva'],'target_rva':winner['target_rva'],
                                    'source_run_start_rva':best['source_run_start_rva'],
                                    'target_run_start_rva':best['target_run_start_rva'],**detail})
        # Keep JSON compact: only up to 12 run-pairs / candidate but DO NOT clip selection.
        for c in candidates:
            c['pair_count']=len(c['pairs'])
            c['pairs']=[{k:v for k,v in ev.items() if k!='method_checks'} for ev in c['pairs'][:12]]
            if c['best_pair']:
                c['best_pair']={k:v for k,v in c['best_pair'].items() if k!='method_checks'}
    # No collision of different source methods on one target candidate, unless
    # intentionally aliased source RVA (already grouped by select_usage_groups).
    owners=defaultdict(list)
    for row in entries:
        if row['leader_for_review']:owners[row['leader_for_review']].append(row)
    for _, collisions in owners.items():
        if len(collisions)>1:
            for row in collisions:
                decisions[row['status']]-=1
                row['status']='CROSS_GROUP_RVA_COLLISION'
                row['leader_for_review']=None
                decisions[row['status']]+=1
    return {'schema':SCHEMA,'pair_identity':pair,
            'summary':{'groups':len(entries), 'candidates':sum(len(x['candidates']) for x in entries),
                       'review_leads':sum(bool(x['leader_for_review']) for x in entries),
                       'decisions':dict(decisions),
                       'candidate_missing_run':len(audit_rows),
                       'source_run_partitions':len(splits)},
            'items':entries,'pair_rows_flat':pair_rows,'method_checks_flat':method_rows,
            'alternative_audit':audit_rows,
            'warning':('DIAGNOSTIC. Holdout is selected from ALL distinct source-run functions BEFORE mapping '
                       'to target tables. It is still internal code/VT evidence, not external ground truth. '
                       'Missing alternatives never count as a rejection; no TOML/RVA mutation.')}


def write_crossvalidation(output_dir, report):
    out=report_root(output_dir);out.mkdir(parents=True,exist_ok=True)
    atomic_json(out/'table_crossvalidation_review.json',report)
    with (out/'table_crossvalidation_summary.csv').open('w',newline='',encoding='utf-8-sig') as f:
        w=csv.writer(f)
        w.writerow(['function','source_rva','status','leader_for_review','best_observed_candidate',
            'candidate_count','missing_alternatives','training_matches','training_vt','holdout_pool',
            'holdout_mapped','holdout_matches','holdout_unknown','holdout_conflicts',
            'train_margin','source_run_count'])
        for g in report['items']:
            best=g['best_pair'] or {};train=best.get('training',{});t=g['heldout_result']
            w.writerow([';'.join(g['names']),g['source_rva'],g['status'],g['leader_for_review'] or '',
                g['best_observed_candidate'] or '',len(g['candidates']),g['unresolved_alternative_count'],
                train.get('match',0),train.get('vt_matches',0),t['pool'],t['mapped'],t['match'],
                t['unmapped'],t['conflict']+t['different_position'],g['train_margin_to_next'],
                g['source_run_count']])
    with (out/'table_crossvalidation_candidates.csv').open('w',newline='',encoding='utf-8-sig') as f:
        w=csv.writer(f);w.writerow(['function','source_rva','target_rva','status','train_score',
            'train_matches','train_vt','holdout_pool','holdout_matches',
            'source_table','target_table','same_center_index','health_reasons'])
        for g in report['items']:
            for c in g['candidates']:
                p=c['best_pair'] or {}; w.writerow([';'.join(g['names']),g['source_rva'],
                    c['target_rva'],c['health']['status'],c['train_score'],
                    p.get('training',{}).get('match',0),p.get('training',{}).get('vt_matches',0),
                    p.get('heldout',{}).get('pool',0),p.get('heldout',{}).get('match',0),
                    p.get('source_run_start_rva',''),p.get('target_run_start_rva',''),
                    p.get('same_center_index'),';'.join(c['health'].get('reasons',[]))])
    with (out/'table_crossvalidation_missing_alternatives.csv').open('w',newline='',encoding='utf-8-sig') as f:
        w=csv.writer(f);w.writerow(['function','source_rva','target_rva','status','reasons',
                                    'partial_runs','raw_slots','filtered_slots'])
        for item in report['alternative_audit']:
            w.writerow([item['function'],item['source_rva'],item['target_rva'],item['status'],
                        ';'.join(item['reasons']),item.get('partial_runs'),item.get('raw_slots'),
                        item.get('filtered_slots')])
    with (out/'table_crossvalidation_holdout_checks.csv').open('w',newline='',encoding='utf-8-sig') as f:
        w=csv.writer(f); w.writerow(['function','source_rva','target_rva','source_method',
            'partition','mapping_status','mapping_methods','expected_target','result',
            'source_offsets','target_offsets'])
        for r in report['method_checks_flat']:
            w.writerow([r['function'],r['group_source_rva'],r['target_rva'],r['source_rva'],
                r['partition'],r['mapping_status'],';'.join(r['mapping_methods']),
                r['expected_target_rva'],r['result'],str(r['source_offsets']),
                str(r['observed_target_offsets'])])
    return {'status':'ok', **report['summary'],'files':[
        'table_crossvalidation_review.json','table_crossvalidation_summary.csv',
        'table_crossvalidation_candidates.csv','table_crossvalidation_missing_alternatives.csv',
        'table_crossvalidation_holdout_checks.csv']}


def run_crossvalidation(ghidra,known_project,target_project,matching,joint,identity_report,
                        known_inventory,target_inventory,out,vt_csv=None,
                        known_md5=None,target_md5=None,progress=print):
    groups=select_usage_groups(joint,matching)
    source=sorted({g['source_rva'] for g in groups}, key=_num)
    target=sorted({r for g in groups for r in g['target_rvas']},key=_num)
    progress('v0.10.11: проверяю {} исходных функций и {} целевых RVA без повторного VT/BSim'.format(len(source),len(target)))
    kr,kmeta=prepare_table_export(ghidra,known_project,source,out,'crossvalidation_known',progress)
    tr,tmeta=prepare_table_export(ghidra,target_project,target,out,'crossvalidation_target',progress)
    clipped=sorted({r for r,row in tr.items() if row.get('status')=='OK' and
         any(slot.get('kind')=='POINTER_ARRAY_CANDIDATE' and slot.get('run_complete') is False
             for slot in row.get('table_slots',[]))},key=_num)
    wide_meta={'status':'skipped','requested':0}
    if clipped:
        try:
            wide,wide_meta=prepare_wide_export(ghidra,target_project,clipped,out,progress)
            # Wide rows replace only their old partial counterpart; original
            # SHA-256 based ExportTableAlignment cache is never modified.
            for rva,row in wide.items():
                if row.get('status')=='OK':tr[rva]=row
            progress('v0.10.11: wide-run re-export completed for {} candidates'.format(len(wide)))
        except Exception as exc:
            wide_meta={'status':'failed','requested':len(clipped),'message':str(exc)}
            progress('v0.10.11: wide run rescue unavailable; alternatives remain incomplete: '+str(exc))
    excluded={_rva(m.get('reference_rva')) for m in matching.get('items',[])}
    anchors,vtmeta=load_vt_anchors(vt_csv, selected_sources=excluded,
                      expected_source_md5=known_md5, expected_target_md5=target_md5)
    report=evaluate_crossvalidation(groups,kr,tr,identity_report,anchors,
                     known_inventory,target_inventory,
                     {'known_sha256':known_project['sha256'],'target_sha256':target_project['sha256']},excluded)
    report['provenance']={'known_table':kmeta,'target_table':tmeta,'vt':vtmeta,
        'excluded_source_rvas':len(excluded),'wide_rescue':wide_meta, 'holdout_definition':'sha256(source_run_start + distinct_source_rva + v1011) mod 4; excludes all selected TOML RVAs'}
    return write_crossvalidation(out,report)


def rerun_from_previous_results(ghidra, folder, progress=print):
    """Use the actual SHA-256 validated caches of a completed v0.10.10 run.

    Unlike old --positional-offline this needs cached JSONL pointer runs and
    complete function inventories: the compact HF2 report does not contain
    all source method slots, so a genuine source-first holdout cannot be
    reconstructed from the RAR alone. Ghidra only runs if cached slots are
    absent, and the user can see this in the diagnostics.
    """
    from app.core.cache_engine import sha256
    folder=report_root(folder).expanduser().resolve()
    summary_path=folder/'analysis_summary.json'
    summary=json.loads(summary_path.read_text(encoding='utf-8'))
    pair={'known_sha256':summary['known']['sha256'],
          'target_sha256':summary['target']['sha256']}
    input_paths=[folder/'matching_review.json',folder/'joint_graph_review.json',
                 folder/'table_identity_review.json']
    matching,joint,identity=[json.loads(p.read_text(encoding='utf-8')) for p in input_paths]
    for tag,review in (('matching',matching),('joint',joint),('identity',identity)):
        if (tag!='matching' or review.get('pair_identity') is not None) and review.get('pair_identity')!=pair:
            raise ValueError('SHA-256 mismatch in '+tag+' review; refusing to combine DLL pairs')
    projects=[];inventories=[]
    for role,ident in (('known',pair['known_sha256']),('target',pair['target_sha256'])):
        data=summary[role]
        source=Path(data['path'])
        if not source.is_file() or sha256(source)!=ident:
            raise ValueError('DLL from previous run is missing or SHA-256 changed: '+str(source))
        inventory=Path(data['inventory'])
        if not inventory.is_file():raise ValueError('Complete inventory is missing: '+str(inventory))
        project={'sha256':ident,'program_name':source.name,'project_dir':data['project_path']}
        if not Path(project['project_dir']).is_dir():
            raise ValueError('Previous Ghidra project path is missing: '+project['project_dir'])
        projects.append(project); inventories.append(load_inventory(inventory))
    vt_file=summary.get('vt_file')
    if vt_file and not Path(vt_file).is_file():
        copy=summary.get('vt_results_copy')
        candidates=[Path(copy)] if copy else []
        if copy:candidates.append(folder/Path(copy).name)
        candidates.append(folder/Path(vt_file).name)
        vt_file=next((str(p) for p in candidates if p.is_file()), None)
        if not vt_file:
            raise ValueError('VT CSV from previous run is missing; refusing an evidence downgrade')
    result=run_crossvalidation(ghidra,projects[0],projects[1],matching,joint,identity,
        inventories[0],inventories[1],folder,vt_file,
        md5_file(summary['known']['path']) if vt_file else None,
        md5_file(summary['target']['path']) if vt_file else None, progress=progress)
    summary['table_crossvalidation']=result
    summary['outputs']=list(dict.fromkeys(summary.get('outputs',[])+result['files']))
    atomic_json(summary_path,summary)
    return result
