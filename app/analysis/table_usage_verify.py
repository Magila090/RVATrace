"""DLL Analyzer 0.10.13: non-destructive audit of static references to table arrays.

Does not prove vtable identity, classify dynamic table registrations, validate
an ABI, or automatically approve/emit an RVA. Relates independently exported
Ghidra static references with strictly one-to-one provisional VT owner matches.
Evidence belongs to a *table pair*, never counts as five independent votes if
several candidate functions share the same table pair.
"""
import csv
import hashlib
import json
import os
from collections import Counter, defaultdict
from pathlib import Path
from app.reports.report_layout import report_root

from app.core.cache_engine import (ExclusiveLock, PROJECT_NAME, atomic_json, execute,
                          find_headless, ghidra_build_fingerprint, resource_dir, sha256)
from app.analysis.call_xref import load_vt_anchors
from app.analysis.deep_cfg import normalized_rva

SCHEMA = 1
MAX_TABLES = 80
MAX_SLOTS = 512
MAX_REFERENCES = 1024


def rva(value):
    return normalized_rva(value)


def _sort(value):
    return int(value, 16)


def prepare_selection(crossvalidation):
    """Include ALL known complete best-pair alternatives of the five leads.

    A pair includes a physical start RVA, number of slots and a possible method
    slot index. This is not a request to accept any specific function RVA.
    """
    if not isinstance(crossvalidation, dict) or crossvalidation.get('schema') != 1:
        raise ValueError('Expected v0.10.11 cross-validation review, schema 1')
    pair = crossvalidation.get('pair_identity')
    if not isinstance(pair, dict) or not all(
            isinstance(pair.get(k), str) and len(pair[k]) == 64 and
            all(c in '0123456789abcdef' for c in pair[k].lower())
            for k in ('known_sha256', 'target_sha256')):
        raise ValueError('Cross-validation DLL identity missing')
    known, target = {}, {}
    groups = []
    for row in crossvalidation.get('items', []):
        if row.get('status') != 'STRUCTURAL_LEAD_REVIEW' or not row.get('leader_for_review'):
            continue
        if any('Dispatch' in name for name in row.get('names', [])):
            continue
        source = rva(row.get('source_rva'))
        lead = rva(row.get('leader_for_review'))
        best = row.get('best_pair') or {}
        base = rva(best.get('source_run_start_rva'))
        dest = rva(best.get('target_run_start_rva'))
        if not source or not lead or not base or not dest:
            raise ValueError('Missing table pair in structural lead ' + str(source))
        sl = best.get('source_slots')
        if type(sl) is not int or not 1 <= sl <= MAX_SLOTS:
            raise ValueError('Invalid source table length for ' + source)
        if base in known and known[base] != sl:
            raise ValueError('Contradictory source table lengths for ' + base)
        known[base] = sl
        alternatives = []
        all_candidates = row.get('candidates') or []
        for c in all_candidates:
            t = rva(c.get('target_rva'))
            pr = c.get('best_pair') or {}
            tr = rva(pr.get('target_run_start_rva'))
            length = pr.get('target_slots')
            complete = (tr and type(length) is int and 1 <= length <= MAX_SLOTS)
            if complete:
                if tr in target and target[tr] != length:
                    raise ValueError('Contradictory target table lengths for ' + tr)
                target[tr] = length
            alternatives.append({'target_rva': t, 'target_table_rva': tr if complete else None,
                                 'target_slots': length if complete else None,
                                 'target_center_index': pr.get('target_center_index'),
                                 'source_center_index': pr.get('source_center_index'),
                                 'complete_table': bool(complete)})
        matching = [c for c in alternatives if c['target_rva'] == lead]
        if len(matching) != 1 or matching[0]['target_table_rva'] != dest:
            raise ValueError('Structural lead not uniquely represented: ' + source)
        groups.append({'source_rva': source, 'names': list(row.get('names') or []),
                       'leader_rva': lead, 'source_table_rva': base,
                       'target_table_rva': dest,
                       'source_center_index': best.get('source_center_index'),
                       'target_center_index': best.get('target_center_index'),
                       'alternatives': alternatives})
    if len(known) > MAX_TABLES or len(target) > MAX_TABLES:
        raise ValueError('Too many table requests (maximum {})'.format(MAX_TABLES))
    return {'schema': SCHEMA, 'pair_identity': pair,
            'known_requests': dict(sorted(known.items(), key=lambda kv:_sort(kv[0]))),
            'target_requests': dict(sorted(target.items(), key=lambda kv:_sort(kv[0]))),
            'groups': groups}


def _request_text(requests):
    return ''.join('{}|{}\n'.format(r.upper().replace('0X','0x'), count)
                   for r, count in sorted(requests.items(), key=lambda kv:_sort(kv[0])))


def validate_use_export(path, requests):
    rows = {}
    with Path(path).open(encoding='utf-8') as f:
        for lineno, line in enumerate(f, 1):
            if not line.strip():
                continue
            obj = json.loads(line)
            key = rva(obj.get('base_rva'))
            if obj.get('schema') != SCHEMA or not key or key not in requests or key in rows:
                raise ValueError('Unknown/duplicate table in line {}'.format(lineno))
            status = obj.get('status')
            if status not in ('OK','TRUNCATED','BAD_POINTER_SIZE','NO_MEMORY','ERROR'):
                raise ValueError('Invalid table use status for ' + key)
            if status in ('OK','TRUNCATED'):
                if obj.get('slots') != requests[key] or obj.get('pointer_size') not in (4,8):
                    raise ValueError('Bad pointer table geometry ' + key)
                refs=obj.get('references')
                total=obj.get('total_references')
                code=obj.get('code_references')
                data=obj.get('data_references')
                if not isinstance(refs,list) or len(refs)>MAX_REFERENCES or \
                   any(type(x) is not int or x < 0 for x in (total,code,data)) or \
                   total != code + data or len(refs)!=min(total,MAX_REFERENCES) or \
                   (status=='OK' and total>MAX_REFERENCES) or \
                   (status=='TRUNCATED' and total<=MAX_REFERENCES):
                    raise ValueError('Incomplete/invalid xref counts ' + key)
                seen=set()
                for ref in refs:
                    if not isinstance(ref,dict) or type(ref.get('slot_index')) is not int or \
                       not 0 <= ref['slot_index'] < requests[key] or not rva(ref.get('site_rva')) or \
                       ref.get('kind') not in ('CODE','DATA') or \
                       not isinstance(ref.get('reference_type'),str) or \
                       type(ref.get('operand_index')) is not int:
                        raise ValueError('Malformed table reference ' + key)
                    if ref['kind']=='CODE' and (not rva(ref.get('owner_rva')) or \
                       type(ref.get('owner_offset')) is not int or \
                       not 0 <= ref['owner_offset'] < 2**32 or \
                       not isinstance(ref.get('mnemonic'),str)):
                        raise ValueError('Malformed code reference ' + key)
                    uid=(ref['slot_index'],rva(ref['site_rva']),ref['operand_index'],ref['reference_type'])
                    if uid in seen:
                        raise ValueError('Duplicate table reference ' + key)
                    seen.add(uid)
            obj['base_rva']=key
            rows[key]=obj
    if set(rows) != set(requests):
        raise ValueError('Missing table use exports: '+str(sorted(set(requests)-set(rows))))
    return rows


def prepare_use_export(ghidra_home, project, requests, out, role, progress=print):
    if not requests:
        return {}, {'status':'ok','requested':0,'cache_hit':True,'path':None}
    exporter=resource_dir()/'ExportTableUseContext.java'
    if not exporter.is_file():
        raise FileNotFoundError(exporter)
    text=_request_text(requests)
    key={'schema':SCHEMA, 'binary_sha256':project['sha256'],
         'program_name':project['program_name'], 'exporter_sha256':sha256(exporter),
         'ghidra_fingerprint':ghidra_build_fingerprint(ghidra_home),
         'request_sha256':hashlib.sha256(text.encode()).hexdigest()}
    token=hashlib.sha256(json.dumps(key,sort_keys=True).encode()).hexdigest()[:24]
    folder=Path(project['project_dir'])/'table_use_exports'
    folder.mkdir(parents=True,exist_ok=True)
    output=folder/('table_uses_'+token+'.jsonl')
    meta=folder/('table_uses_'+token+'.meta.json')
    if output.exists() or meta.exists():
        if not output.is_file() or not meta.is_file():
            raise RuntimeError('Incomplete table-use cache: '+str(output))
        saved=json.loads(meta.read_text(encoding='utf-8'))
        if saved.get('complete') is not True or any(saved.get(k)!=v for k,v in key.items()) or \
           saved.get('output_sha256')!=sha256(output):
            raise RuntimeError('Table-use cache validation failed: '+str(output))
        rows=validate_use_export(output,requests)
        progress('Table use {}: cached {} tables'.format(role,len(rows)))
        return rows,{'status':'ok','requested':len(rows),'cache_hit':True,'path':str(output)}
    with ExclusiveLock(folder/'table_use_export.lock'):
        req_path=folder/('table_uses_'+token+'.requests.txt')
        partial=folder/('table_uses_'+token+'.partial.jsonl')
        if partial.exists():
            raise RuntimeError('Interrupted table-use export present: '+str(partial))
        if req_path.exists() and req_path.read_text(encoding='ascii')!=text:
            raise RuntimeError('Table-use request cache collision: '+str(req_path))
        req_path.write_text(text,encoding='ascii')
        cmd=[str(find_headless(ghidra_home)),str(project['project_dir']),PROJECT_NAME,
             '-process',project['program_name'],'-scriptPath',str(resource_dir()),
             '-postScript',exporter.name,str(partial),str(req_path),
             '-noanalysis','-readOnly','-max-cpu','4']
        progress('Table use {}: exporting static references for {} arrays'.format(role,len(requests)))
        execute(cmd,report_root(out)/('ghidra_table_uses_{}.log'.format(role)),progress,
                required_marker='TABLE_USE_EXPORT_OK:')
        rows=validate_use_export(partial,requests)
        os.replace(partial,output)
        atomic_json(meta,{**key,'complete':True,'output_sha256':sha256(output),'row_count':len(rows)})
        return rows,{'status':'ok','requested':len(rows),'cache_hit':False,'path':str(output)}


def compare_table_pair(source, dest, owner_anchors):
    """Match same-index direct xrefs made from matched FUNCTION owners.

    Missing static xrefs are not negative evidence; observed conflicts are.
    One owner contributes at most one vote per pair, regardless of sites/slots.
    """
    result={'status':'NO_STATIC_EVIDENCE','source_code_refs':0,'target_code_refs':0,
            'source_data_refs':0,'target_data_refs':0,'source_symbol':None,'target_symbol':None,
            'same_slot_owner_count':0,'same_site_owner_count':0,
            'conflicting_owner_count':0,'mapped_owner_count':0,
            'matching_owners':[], 'conflicting_owners':[],
            'source_unmapped_owners':0,'warnings':[]}
    if not source or not dest or source.get('status')!='OK' or dest.get('status')!='OK':
        result['status']='INCOMPLETE_OR_TRUNCATED_EXPORT'
        result['warnings']=['Non-OK table export cannot prove absence or identity']
        return result
    result.update(source_code_refs=source['code_references'],target_code_refs=dest['code_references'],
                  source_data_refs=source['data_references'],target_data_refs=dest['data_references'],
                  source_symbol=source.get('symbol_name'),target_symbol=dest.get('symbol_name'),
                  source_data_type=source.get('data_type'),target_data_type=dest.get('data_type'))
    src_by_owner=defaultdict(list)
    dest_by_owner=defaultdict(list)
    for x in source['references']:
        if x['kind']=='CODE':src_by_owner[rva(x['owner_rva'])].append(x)
    for x in dest['references']:
        if x['kind']=='CODE':dest_by_owner[rva(x['owner_rva'])].append(x)
    result['source_unmapped_owners']=len([k for k in src_by_owner if k not in owner_anchors])
    mapped=[]; matching=[]; conflict=[]
    for owner in sorted(src_by_owner,key=_sort):
        relation=owner_anchors.get(owner)
        if not relation:continue
        target_owner=rva(relation.get('target'))
        if not target_owner:continue
        # A verified VT mapping, not a behavioral identity guarantee.
        matches=dest_by_owner.get(target_owner, [])
        if not matches:continue
        mapped.append(owner)
        exact=[]
        same_index=[]
        for a in src_by_owner[owner]:
            for b in matches:
                if a['slot_index']==b['slot_index']:
                    same_index.append((a,b))
                    if a['owner_offset']==b['owner_offset'] and a['mnemonic']==b['mnemonic'] and \
                       a['reference_type']==b['reference_type']:
                        exact.append((a,b))
        src_indices={a['slot_index'] for a in src_by_owner[owner]}
        dst_indices={b['slot_index'] for b in matches}
        if src_indices != dst_indices:
            # One accidental shared index does NOT override incompatible
            # patterns of static references from the same mapped owner.
            conflict.append({'source_owner_rva':owner,'target_owner_rva':target_owner,
                             'source_indices':sorted(src_indices),
                             'target_indices':sorted(dst_indices)})
        elif same_index:
            a,b=(exact or same_index)[0]
            matching.append({'source_owner_rva':owner,'target_owner_rva':target_owner,
                             'slot_index':a['slot_index'],
                             'source_site_rva':a['site_rva'],'target_site_rva':b['site_rva'],
                             'same_site_offset_and_mnemonic':bool(exact),
                             'vt_tier':relation.get('tier')})
        else:
            conflict.append({'source_owner_rva':owner,'target_owner_rva':target_owner,
                             'source_indices':sorted(src_indices),
                             'target_indices':sorted(dst_indices)})
    result['mapped_owner_count']=len(mapped)
    result['same_slot_owner_count']=len(matching)
    result['same_site_owner_count']=sum(bool(r['same_site_offset_and_mnemonic']) for r in matching)
    result['conflicting_owner_count']=len(conflict)
    result['matching_owners']=matching[:60]
    result['conflicting_owners']=conflict[:60]
    if conflict:result['status']='CONFLICTING_STATIC_USES'
    elif result['same_site_owner_count']>=2:result['status']='MULTIPLE_ALIGNED_CALLERS_REVIEW'
    elif matching:result['status']='SAME_SLOT_CALLER_REVIEW'
    elif mapped:result['status']='NO_SAME_SLOT_AMONG_MAPPED_CALLERS'
    else:result['status']='NO_MAPPED_STATIC_CALLERS'
    if not source['code_references'] or not dest['code_references']:
        result['warnings'].append('Missing static xrefs is NOT evidence of an invalid table')
    result['warnings'].append('Owner mappings from VT are provisional, not independent behavioral truth')
    return result


def evaluate_usage(selection, known_exports, target_exports, vt_anchors, vt_meta):
    pair_evidence={}
    # Distinct table pairs are compared only ONCE: five functions may share two arrays.
    pair_refs=set()
    for g in selection['groups']:
        for alt in g['alternatives']:
            if alt['target_table_rva']:
                pair_refs.add((g['source_table_rva'],alt['target_table_rva']))
    for src,dst in sorted(pair_refs,key=lambda p:(_sort(p[0]),_sort(p[1]))):
        pair_evidence[(src,dst)]=compare_table_pair(known_exports.get(src),target_exports.get(dst),vt_anchors)
    observations=[]
    for group in selection['groups']:
        src=group['source_table_rva'];winner=group['target_table_rva']
        checks=[]
        for c in group['alternatives']:
            dst=c['target_table_rva']
            evidence=pair_evidence.get((src,dst)) if dst else None
            checks.append({**c,'same_table_as_lead':dst==winner if dst else False,
                           'usage_status':evidence['status'] if evidence else 'NO_COMPLETE_TABLE',
                           'matched_owners':evidence['same_slot_owner_count'] if evidence else 0,
                           'aligned_owners':evidence['same_site_owner_count'] if evidence else 0,
                           'conflicting_owners':evidence['conflicting_owner_count'] if evidence else 0})
        winner_evidence=pair_evidence[(src,winner)]
        competitors=[c for c in checks if c['target_rva']!=group['leader_rva']]
        competing_table_alternatives=sum(c['target_table_rva']==winner for c in competitors)
        distinct_competitor_tables={c['target_table_rva'] for c in competitors if c['target_table_rva'] and c['target_table_rva']!=winner}
        unresolved=sum(c['target_table_rva'] is None for c in competitors)
        best_competing_support=max((pair_evidence[(src,t)]['same_site_owner_count']
                                    for t in distinct_competitor_tables),default=0)
        unverifiable_other_tables=sum(
            pair_evidence[(src,t)]['status']=='INCOMPLETE_OR_TRUNCATED_EXPORT' or
            pair_evidence[(src,t)]['target_code_refs']==0
            for t in distinct_competitor_tables)
        new_lead=(winner_evidence['status']=='MULTIPLE_ALIGNED_CALLERS_REVIEW' and
                  winner_evidence['conflicting_owner_count']==0 and
                  winner_evidence['same_site_owner_count']>best_competing_support)
        # A candidate that shares the same table but a different center slot is
        # not eliminated by *table-level* XREF evidence.
        if winner_evidence['status']=='INCOMPLETE_OR_TRUNCATED_EXPORT':
            decision='INCOMPLETE_USAGE_EXPORT'
        elif new_lead and competing_table_alternatives==0 and unresolved==0 and unverifiable_other_tables==0:
            decision='TABLE_USE_LEAD_REVIEW'
        elif new_lead:
            decision='TABLE_USE_PAIRS_INTERESTING_NOT_UNIQUE_RVA'
        elif winner_evidence['status']=='CONFLICTING_STATIC_USES':
            decision='STATIC_USE_CONFLICT'
        else:
            decision='NO_NEW_DISTINGUISHING_STATIC_USE'
        observations.append({'source_rva':group['source_rva'],'names':group['names'],
                             'leader_rva':group['leader_rva'],
                             'source_table_rva':src,'target_table_rva':winner,
                             'status':decision,
                             'winner_pair_status':winner_evidence['status'],
                             'winner_usage':winner_evidence,
                             'competing_same_table_candidate_count':competing_table_alternatives,
                             'distinct_competing_tables':len(distinct_competitor_tables),
                             'unresolved_candidate_tables':unresolved,
                             'competing_tables_without_usable_static_xrefs':unverifiable_other_tables,
                             'candidate_count':len(checks),
                             'candidate_checks':checks,'automatic_approval':False})
    counts=Counter(g['status'] for g in observations)
    pair_rows=[{'source_table_rva':s,'target_table_rva':t,**e}
               for (s,t),e in sorted(pair_evidence.items(),key=lambda kv:(_sort(kv[0][0]),_sort(kv[0][1])))]
    return {'schema':SCHEMA,'pair_identity':selection['pair_identity'],
            'summary':{'groups':len(observations),'tables_known':len(selection['known_requests']),
                       'tables_target':len(selection['target_requests']),
                       'table_pairs_tested':len(pair_rows), 'decisions':dict(counts),
                       'automatic_approvals':0},
            'items':observations,'table_pairs':pair_rows,
            'provenance':{'vt_anchors':vt_meta},
            'warning':('Static Ghidra XREFs cannot discover dynamic registrations or virtual dispatch. '
                       'No xref is NOT negative evidence. Matching callers rely on provisional VT anchors. '
                       'Table-level support is shared by all candidates in the same table. '
                       'No auto-approval and no TOML modifications.')}


def write_usage_report(out, report, selection):
    folder=report_root(out);folder.mkdir(parents=True,exist_ok=True)
    atomic_json(folder/'table_usage_review.json',report)
    atomic_json(folder/'table_usage_requests.json',selection)
    with (folder/'table_usage_summary.csv').open('w',newline='',encoding='utf-8-sig') as f:
        w=csv.writer(f);w.writerow(['function','source_rva','leader_rva','source_table','target_table','status',
            'table_pair_status','same_slot_owners','same_site_owners','conflicting_owners',
            'same_table_competitors','other_competing_tables','unresolved_alternatives',
            'competing_tables_without_static_xrefs'])
        for g in report['items']:
            u=g['winner_usage'];w.writerow([';'.join(g['names']),g['source_rva'],g['leader_rva'],
                g['source_table_rva'],g['target_table_rva'],g['status'],u['status'],
                u['same_slot_owner_count'],u['same_site_owner_count'],u['conflicting_owner_count'],
                g['competing_same_table_candidate_count'],g['distinct_competing_tables'],
                g['unresolved_candidate_tables'],
                g['competing_tables_without_usable_static_xrefs']])
    with (folder/'table_usage_pair_comparisons.csv').open('w',newline='',encoding='utf-8-sig') as f:
        w=csv.writer(f);w.writerow(['source_table','target_table','status','source_code_xrefs',
            'target_code_xrefs','source_data_xrefs','target_data_xrefs','mapped_owners','same_slot_owners',
            'aligned_owners','conflicting_owners','source_unmapped_owners','source_label','target_label'])
        for row in report['table_pairs']:
            w.writerow([row['source_table_rva'],row['target_table_rva'],row['status'],
                row['source_code_refs'],row['target_code_refs'],row['source_data_refs'],row['target_data_refs'],
                row['mapped_owner_count'],row['same_slot_owner_count'],row['same_site_owner_count'],
                row['conflicting_owner_count'],row['source_unmapped_owners'],
                row.get('source_symbol'),row.get('target_symbol')])
    with (folder/'table_usage_owner_sites.csv').open('w',newline='',encoding='utf-8-sig') as f:
        w=csv.writer(f);w.writerow(['source_table','target_table','source_owner','target_owner',
            'slot_index','source_site','target_site','same_site_offset_mnemonic','vt_tier'])
        for row in report['table_pairs']:
            for owner in row['matching_owners']:
                w.writerow([row['source_table_rva'],row['target_table_rva'],
                            owner['source_owner_rva'],owner['target_owner_rva'],owner['slot_index'],
                            owner['source_site_rva'],owner['target_site_rva'],
                            owner['same_site_offset_and_mnemonic'],owner.get('vt_tier')])
    return {'status':'ok',**report['summary'],'files':[
        'table_usage_review.json','table_usage_requests.json','table_usage_summary.csv',
        'table_usage_pair_comparisons.csv','table_usage_owner_sites.csv']}


def run_table_usage(ghidra_home,known_project,target_project,crossvalidation,
                    out,vt_csv=None,known_md5=None,target_md5=None,progress=print):
    selection=prepare_selection(crossvalidation)
    progress('v0.10.13: {} source / {} target tables'.format(
        len(selection['known_requests']),len(selection['target_requests'])))
    known,km=prepare_use_export(ghidra_home,known_project,selection['known_requests'],out,'known',progress)
    target,tm=prepare_use_export(ghidra_home,target_project,selection['target_requests'],out,'target',progress)
    excluded={g['source_rva'] for g in selection['groups']}
    anchors,vt_meta=load_vt_anchors(vt_csv,selected_sources=excluded,
                        expected_source_md5=known_md5,expected_target_md5=target_md5)
    report=evaluate_usage(selection,known,target,anchors,vt_meta)
    report['provenance'].update({'known_export':km,'target_export':tm})
    return write_usage_report(out,report,selection)


def rerun_table_usage_from_previous_results(ghidra_home, folder, progress=print):
    from app.ghidra.vt_bridge import md5_file
    folder=report_root(folder).expanduser().resolve()
    summary=json.loads((folder/'analysis_summary.json').read_text(encoding='utf-8'))
    crossvalidation=json.loads((folder/'table_crossvalidation_review.json').read_text(encoding='utf-8'))
    identity={'known_sha256':summary['known']['sha256'],
              'target_sha256':summary['target']['sha256']}
    if crossvalidation.get('pair_identity')!=identity:
        raise ValueError('Cross-validation report belongs to another pair of DLLs')
    projects=[]
    binaries=[]
    for side in ('known','target'):
        meta=summary[side]
        binary=Path(meta['path'])
        if not binary.is_file() or sha256(binary)!=meta['sha256']:
            raise ValueError('Original DLL missing or SHA-256 mismatch: '+str(binary))
        project=Path(meta['project_path'])
        if not project.is_dir():
            raise ValueError('Missing cached Ghidra project: '+str(project))
        projects.append({'sha256':meta['sha256'],'program_name':binary.name,
                         'project_dir':str(project)})
        binaries.append(binary)
    vt=summary.get('vt_file') or summary.get('vt_results_copy')
    if vt and not Path(vt).is_file():
        # Saved results sometimes have an exported CSV even if original path moved.
        names=list(folder.glob('vt_*.csv'))
        vt=str(names[0]) if len(names)==1 else None
    result=run_table_usage(ghidra_home,*projects,crossvalidation,folder,
        vt_csv=vt, known_md5=md5_file(binaries[0]) if vt else None,
        target_md5=md5_file(binaries[1]) if vt else None, progress=progress)
    summary['table_usage']=result
    summary['outputs']=list(dict.fromkeys(summary.get('outputs',[])+result['files']))
    atomic_json(folder/'analysis_summary.json',summary)
    return result
