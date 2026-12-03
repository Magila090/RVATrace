"""DLL Analyzer v0.10.14: recover static-table owners without table-derived identity.

This module is strictly diagnostic. It never assumes that two table arrays are
identical, never promotes a source-to-target function match based on the table
containing it, and never changes TOML. It finds owner mappings across the FULL
function inventories before looking at the static table xrefs. All hashes used
here are the pre-existing full-function inventory hashes, never hashes of the
specific table or its neighbors. A lone mnemonic match is NOT an owner mapping.

The existing static-XREF export is reused and verified against the source DLL
SHA256, Ghidra fingerprint, exporter digest and request list; no new Java scan.
"""
import csv
import json
import re
from collections import Counter, defaultdict
from pathlib import Path
from app.reports.report_layout import report_root

from app.core.cache_engine import atomic_json, load_inventory, sha256
from app.analysis.call_xref import load_vt_anchors
from app.analysis.deep_cfg import normalized_rva
from app.analysis.table_usage_verify import (compare_table_pair, prepare_selection, prepare_use_export)

SCHEMA = 1
HASH_FIELDS = ('byte_sha256', 'semantic_sha256', 'normalized_sha256', 'mnemonic_sha256')
HEXHASH = re.compile(r'^[0-9a-fA-F]{64}$')


def norm(value):
    return normalized_rva(value)


def _sort(value):
    return int(value,16)


def _valid_hash(row, field):
    h = row.get(field)
    if not isinstance(h,str) or not HEXHASH.fullmatch(h):
        return None
    if field in ('semantic_sha256','normalized_sha256') and row.get(
            'semantic_status' if field=='semantic_sha256' else 'normalized_status')!='OK':
        return None
    return h.lower()


def _size(row):
    x=row.get('instruction_count',0)
    return x if type(x) is int and x>=0 else 0


def _shape(row):
    return tuple(row.get(k) for k in ('cfg_blocks','cfg_edges','cfg_terminal_blocks',
             'call_instructions','branch_instructions','terminal_instructions'))


def _cfg_same(a,b):
    return a.get('cfg_status')=='OK' and b.get('cfg_status')=='OK' and \
        _shape(a)==_shape(b) and None not in _shape(a)


def _abi_conflict(a,b):
    x=a.get('abi_hypothesis');y=b.get('abi_hypothesis')
    if not isinstance(x,dict) or not isinstance(y,dict):return False
    for key in ('parameter_count','return_type'):
        if x.get(key) is not None and y.get(key) is not None and x[key]!=y[key]:
            return True
    return False


def build_inventory_index(rows):
    by_rva={}; hashes={k:defaultdict(list) for k in HASH_FIELDS}
    for row in rows:
        r=norm(row.get('rva'))
        if not r or r in by_rva:
            raise ValueError('Duplicate or invalid function RVA in full inventory: '+str(r))
        by_rva[r]=row
        for key in HASH_FIELDS:
            h=_valid_hash(row,key)
            if h:hashes[key][h].append(r)
    if not by_rva:raise ValueError('Empty full inventory')
    return by_rva,hashes


def _calls(row):
    values=row.get('direct_call_targets')
    if not isinstance(values,list) or row.get('direct_call_targets_truncated'):
        return None
    return {norm(s) for s in values if norm(s)}


def _external_call_agreement(src,dst,vt_anchors):
    s=_calls(src); t=_calls(dst)
    if s is None or t is None:return {'mapped':0,'matched':0,'status':'MISSING_CALL_EXPORT'}
    mapped={norm(vt_anchors.get(a,{}).get('target')) for a in s if a in vt_anchors}
    mapped.discard(None)
    return {'mapped':len(mapped),'matched':len(mapped&t),
            'status':'AVAILABLE' if mapped else 'NO_MAPPED_CALLEES'}


def recover_owner_mappings(source_owners, source_rows, target_rows, vt_anchors=None,
                           excluded_sources=()):
    """Return one-to-one provisional whole-binary owner mappings.

    ALL target functions are considered for uniqueness. Table membership is
    examined only AFTER the mappings have been constructed. A unique mnemonic
    fingerprint without at least two mapped outgoing calls is deliberately not
    sufficient. Conflicting hash families and VT recommendations are rejected.
    """
    vt_anchors=vt_anchors or {}
    exclusion={norm(x) for x in excluded_sources}
    si=build_inventory_index(source_rows)
    ti=build_inventory_index(target_rows)
    resolved={};audits=[];rejects={}
    for owner in sorted({norm(x) for x in source_owners if norm(x)},key=_sort):
        row=si[0].get(owner)
        report={'source_owner_rva':owner,'status':None,'target_owner_rva':None,
                'mapping_tier':None,'candidates':[], 'warnings':[],
                'inventory_present':bool(row)}
        if owner in exclusion:
            report['status']='EXCLUDED_SELECTED_FUNCTION';audits.append(report);continue
        if not row:
            report['status']='SOURCE_OWNER_NOT_IN_INVENTORY';audits.append(report);continue
        if _size(row)<4:
            report['warnings'].append('OWNER_TOO_SHORT_FOR_RELIABLE_FINGERPRINT')
        proposed=defaultdict(set)
        reasons=defaultdict(list)
        for field in HASH_FIELDS:
            h=_valid_hash(row,field)
            if not h or len(si[1][field][h])!=1 or len(ti[1][field].get(h,()))!=1:
                continue
            target=ti[1][field][h][0];candidate=ti[0][target]
            # Avoid matching tiny ubiquitous stubs or structurally incompatible
            # functions just because a weak or degenerate digest is shared.
            if field=='byte_sha256':
                if _size(row)<4:continue
            elif not _cfg_same(row,candidate) or _size(row)<10 or _size(candidate)<10 or \
                    _abi_conflict(row,candidate):
                continue
            if field=='mnemonic_sha256':
                calls=_external_call_agreement(row,candidate,vt_anchors)
                if calls['mapped']<2 or calls['matched']<2:
                    reasons[target].append('MNEMONIC_ONLY_INSUFFICIENT_CALL_ANCHORS')
                    continue
            proposed[target].add(field)
            reasons[target].append('UNIQUE_'+field.upper())
        existing=vt_anchors.get(owner)
        old=norm(existing.get('target')) if isinstance(existing,dict) else None
        if old and old in ti[0]:
            proposed[old].add('vt')
            reasons[old].append('PROVISIONAL_VT')
        elif old:
            report['warnings'].append('VT_TARGET_NOT_IN_FULL_INVENTORY')
        report['candidates']=[{'target_owner_rva':t,'evidence':sorted(k),
                               'reasons':reasons[t]} for t,k in sorted(proposed.items(),key=lambda q:_sort(q[0]))]
        if not proposed:
            report['status']='NO_UNIQUE_WHOLE_BINARY_FINGERPRINT'
        elif len(proposed)>1:
            report['status']='CONFLICTING_MAPPING_SOURCES';report['warnings'].append(
                'Multiple mapping methods recommend different global targets')
        else:
            t, evidence=next(iter(proposed.items()))
            # A VT-only mapping is still usable as legacy, but clearly marked.
            if evidence=={'vt'}:tier='VT_ONLY'
            elif 'byte_sha256' in evidence:tier='UNIQUE_BYTES'
            elif 'semantic_sha256' in evidence:tier='UNIQUE_SEMANTIC_CFG'
            elif 'normalized_sha256' in evidence:tier='UNIQUE_NORMALIZED_CFG'
            elif 'mnemonic_sha256' in evidence:tier='UNIQUE_MNEMONIC_2CALLS'
            else:tier='VT_ONLY'
            report.update(status='PROVISIONAL_MAPPING',target_owner_rva=t,
                          mapping_tier=tier)
            resolved[owner]={'target':t,'tier':tier,
                             'evidence':sorted(evidence),
                             'source':'FULL_BINARY_INVENTORY_OR_VT'}
        audits.append(report)
    # One-to-one guardrail: multiple source functions cannot attest to one target.
    dest_owner=defaultdict(list)
    for s, relation in resolved.items():dest_owner[relation['target']].append(s)
    for t, sources in dest_owner.items():
        if len(sources)>1:
            for s in sources:
                del resolved[s]
                report=next(x for x in audits if x['source_owner_rva']==s)
                report['status']='MANY_TO_ONE_MAPPING_CONFLICT'
                report['target_owner_rva']=None
                report['mapping_tier']=None
                report['warnings'].append('Target owner claimed by: '+','.join(sorted(sources,key=_sort)))
    return resolved,audits


def _all_owners(exports):
    return {norm(ref.get('owner_rva')) for table in exports.values()
            if isinstance(table,dict) for ref in table.get('references',[])
            if isinstance(ref,dict) and ref.get('kind')=='CODE' and norm(ref.get('owner_rva'))}


def compare_recovered_tables(selection,known_exports,target_exports,
                             source_inventory,target_inventory,vt_anchors=None,vt_meta=None):
    expected=selection.get('pair_identity')
    if selection.get('schema')!=1 or not isinstance(expected,dict):
        raise ValueError('Invalid table usage selection/schema')
    if set(known_exports)!=set(selection['known_requests']) or \
       set(target_exports)!=set(selection['target_requests']):
        raise ValueError('Incomplete table-usage exports; cannot evaluate owner recovery')
    owner_set=_all_owners(known_exports)
    selected={g['source_rva'] for g in selection['groups']}
    relations,audits=recover_owner_mappings(owner_set,source_inventory,target_inventory,
                                           vt_anchors or {},selected)
    pairs={}
    for group in selection['groups']:
        for alt in group['alternatives']:
            if alt.get('target_table_rva'):
                pairs[(group['source_table_rva'],alt['target_table_rva'])]=None
    for src,dst in pairs:
        result=compare_table_pair(known_exports.get(src),target_exports.get(dst),relations)
        details=[]
        for match in result['matching_owners']:
            info=relations.get(match['source_owner_rva'])
            if info:match['mapping_tier']=info['tier']
        for row in known_exports[src].get('references',[]):
            if row.get('kind')!='CODE':continue
            own=norm(row.get('owner_rva'))
            if own not in relations:
                details.append({'source_owner_rva':own,'site_rva':row.get('site_rva'),
                                'slot_index':row.get('slot_index'),
                                'reason':next((r['status'] for r in audits if r['source_owner_rva']==own),
                                              'NO_MATCH')})
        result['unmatched_source_sites']=details[:100]
        result['recovered_owner_tiers']=dict(Counter(
            relations[x['source_owner_rva']]['tier'] for x in result['matching_owners']))
        result['owner_match_status']='RECOVERED_OWNER_SAME_SLOTS' if result['same_slot_owner_count'] else \
            'CONFLICTING_RECOVERED_USES' if result['conflicting_owner_count'] else \
            'NO_RETAINED_OWNER_SITE_MATCH'
        pairs[(src,dst)]=result
    groups=[]
    for g in selection['groups']:
        key=(g['source_table_rva'],g['target_table_rva'])
        winner=pairs[key]
        other={x['target_table_rva'] for x in g['alternatives'] if x.get('target_table_rva') and
               x['target_table_rva'] !=g['target_table_rva']}
        rivals=[pairs.get((key[0],x)) for x in other]
        if winner['status']=='INCOMPLETE_OR_TRUNCATED_EXPORT':status='INCOMPLETE_EXPORT'
        elif winner['conflicting_owner_count']:status='MAPPED_STATIC_USE_CONFLICT'
        elif winner['same_site_owner_count']>=2:
            status='MULTIPLE_SAME_SITE_OWNERS_REVIEW'
        elif winner['same_slot_owner_count']:
            status='SINGLE_SAME_SLOT_OWNER_REVIEW'
        else:status='NO_NEW_OWNER_CORROBORATION'
        # Same table supports multiple functions: NEVER elevate to function identity.
        groups.append({'names':g['names'],'source_rva':g['source_rva'],
                       'leader_rva':g['leader_rva'],
                       'source_table_rva':key[0],'target_table_rva':key[1],
                       'status':status,'winner_pair':winner,
                       'same_table_competitors':sum(x['target_table_rva']==key[1] and
                         x['target_rva']!=g['leader_rva'] for x in g['alternatives']),
                       'other_tables_with_matching_owners':sum(bool(r and r['same_slot_owner_count']) for r in rivals),
                       'unresolved_other_tables':sum(bool(r is None or r['status']=='INCOMPLETE_OR_TRUNCATED_EXPORT'
                                         or r['source_code_refs']==0 or r['target_code_refs']==0) for r in rivals),
                       'automatic_approval':False})
    result={'schema':SCHEMA,'pair_identity':expected,
            'summary':{'groups':len(groups),'unique_pair_comparisons':len(pairs),
                       'unique_source_owners':len(owner_set),'recovered_owners':len(relations),
                       'recovered_without_vt':sum(v['tier']!='VT_ONLY' and
                           (vt_anchors or {}).get(k) is None for k,v in relations.items()),
                       'statuses':dict(Counter(g['status'] for g in groups)),
                       'automatic_approvals':0},
            'items':groups,
            'owner_recovery_audit':audits,
            'table_pairs':[{'source_table_rva':s,'target_table_rva':t,**r}
                           for (s,t),r in sorted(pairs.items(),key=lambda pair:(_sort(pair[0][0]),_sort(pair[0][1])))],
            'provenance':{'vt_anchors':vt_meta or {},'source_inventory_functions':len(source_inventory),
                          'target_inventory_functions':len(target_inventory),
                          'selection_groups':len(selection['groups'])},
            'warning':('Read-only diagnostic. Whole-binary hashes and CFG are correlated code evidence, '
                      'NOT independent proof of equivalent behavior or table identity. '
                      'No inferred or approved RVA; Dispatch is not analyzed.')}
    return result


def write_owner_report(folder,review):
    out=report_root(folder);out.mkdir(parents=True,exist_ok=True)
    atomic_json(out/'owner_recovery_review.json',review)
    def emit(name,headers,rows):
        with (out/name).open('w',newline='',encoding='utf-8-sig') as f:
            writer=csv.writer(f);writer.writerow(headers)
            for row in rows:writer.writerow(row)
    emit('owner_recovery_summary.csv',
         ['function','source_rva','lead_rva','source_table','target_table','status',
          'matched_owners','aligned_owners','conflicts','same_table_competitors',
          'other_matching_tables','unresolved_other_tables'],
         ([ ';'.join(g['names']),g['source_rva'],g['leader_rva'],g['source_table_rva'],
            g['target_table_rva'],g['status'],g['winner_pair']['same_slot_owner_count'],
            g['winner_pair']['same_site_owner_count'],g['winner_pair']['conflicting_owner_count'],
            g['same_table_competitors'],g['other_tables_with_matching_owners'],
            g['unresolved_other_tables']] for g in review['items']))
    emit('owner_recovery_candidates.csv',
         ['source_owner','status','target_owner','tier','candidate_target_rvas',
          'candidate_evidence','warnings'],
         ([a['source_owner_rva'],a['status'],a['target_owner_rva'] or '',
            a['mapping_tier'] or '',';'.join(c['target_owner_rva'] for c in a['candidates']),
            json.dumps(a['candidates'],sort_keys=True,ensure_ascii=False),';'.join(a['warnings'])]
           for a in review['owner_recovery_audit']))
    emit('owner_recovery_table_pairs.csv',
         ['source_table','target_table','status','owner_match_status','mapped_owners',
          'same_slot_owners','aligned_owners','conflicting_owners','unmapped_owners',
          'mapping_tiers'],
         ([p['source_table_rva'],p['target_table_rva'],p['status'],p['owner_match_status'],
           p['mapped_owner_count'],p['same_slot_owner_count'],p['same_site_owner_count'],
           p['conflicting_owner_count'],p['source_unmapped_owners'],
           json.dumps(p['recovered_owner_tiers'],sort_keys=True)]
          for p in review['table_pairs']))
    emit('owner_recovery_sites.csv',
         ['source_table','target_table','source_owner','target_owner','slot_index',
          'source_site','target_site','same_site_offset_and_mnemonic','mapping_tier'],
         ([p['source_table_rva'],p['target_table_rva'],x['source_owner_rva'],x['target_owner_rva'],
           x['slot_index'],x['source_site_rva'],x['target_site_rva'],
           x['same_site_offset_and_mnemonic'],x.get('mapping_tier','')]
          for p in review['table_pairs'] for x in p['matching_owners']))
    files=['owner_recovery_review.json','owner_recovery_summary.csv',
           'owner_recovery_candidates.csv','owner_recovery_table_pairs.csv','owner_recovery_sites.csv']
    return {'status':'ok',**review['summary'],'files':files}


def _validated_inventory(path, expected_sha256):
    """Read only complete inventory cache; reject edited/partial metadata."""
    path=Path(path)
    meta=path.with_suffix('.meta.json')
    if not path.is_file() or not meta.is_file():
        raise RuntimeError('Inventory or manifest missing: '+str(path))
    manifest=json.loads(meta.read_text(encoding='utf-8'))
    if manifest.get('complete') is not True or manifest.get('source_binary_sha256')!=expected_sha256 or \
       manifest.get('inventory_sha256')!=sha256(path):
        raise RuntimeError('Inventory SHA-256, binary identity, or manifest mismatched: '+str(path))
    rows=load_inventory(path)
    if manifest.get('function_count')!=len(rows):
        raise RuntimeError('Inventory function count mismatch: '+str(path))
    return rows


def rerun_owner_recovery(ghidra_home,folder,progress=print):
    """Reuse v0.10.13 table exports and cached inventories; no whole DLL scan."""
    from app.ghidra.vt_bridge import md5_file
    folder=report_root(folder).expanduser().resolve()
    summary=json.loads((folder/'analysis_summary.json').read_text(encoding='utf-8'))
    selection=json.loads((folder/'table_usage_requests.json').read_text(encoding='utf-8'))
    expected={'known_sha256':summary['known']['sha256'],
              'target_sha256':summary['target']['sha256']}
    if selection.get('schema')!=1 or selection.get('pair_identity')!=expected:
        raise ValueError('Table selection from different DLLs or incompatible schema')
    projects=[];paths=[];inventories=[]
    for role in ('known','target'):
        m=summary[role]
        binary=Path(m['path'])
        if not binary.is_file() or sha256(binary)!=m['sha256']:
            raise ValueError('Original DLL missing or SHA-256 mismatch: '+str(binary))
        project=Path(m['project_path'])
        if not project.is_dir():raise ValueError('Ghidra cached project missing: '+str(project))
        inventories.append(_validated_inventory(m['inventory'],m['sha256']))
        projects.append({'sha256':m['sha256'],'project_dir':str(project),
                         'program_name':binary.name})
        paths.append(binary)
    known,km=prepare_use_export(ghidra_home,projects[0],selection['known_requests'],folder,'known',progress)
    target,tm=prepare_use_export(ghidra_home,projects[1],selection['target_requests'],folder,'target',progress)
    vt=summary.get('vt_file') or summary.get('vt_results_copy')
    if not vt or not Path(vt).is_file():
        copies=list(folder.glob('vt_*.csv'))
        vt=str(copies[0]) if len(copies)==1 else None
    excluded={g['source_rva'] for g in selection['groups']}
    vt_anchors,vtmeta=load_vt_anchors(vt,selected_sources=excluded,
                expected_source_md5=md5_file(paths[0]) if vt else None,
                expected_target_md5=md5_file(paths[1]) if vt else None)
    progress('v0.10.14: recovering owners from {} and {} functions'.format(
              len(inventories[0]),len(inventories[1])))
    review=compare_recovered_tables(selection,known,target,inventories[0],inventories[1],vt_anchors,vtmeta)
    review['provenance'].update({'known_export':km,'target_export':tm,
        'known_inventory_sha256':sha256(summary['known']['inventory']),
        'target_inventory_sha256':sha256(summary['target']['inventory'])})
    result=write_owner_report(folder,review)
    summary['owner_recovery']=result
    summary['outputs']=list(dict.fromkeys(summary.get('outputs',[])+result['files']))
    atomic_json(folder/'analysis_summary.json',summary)
    return result


def run_owner_recovery_in_process(ghidra_home,known_project,target_project,
                                  crossvalidation,out,known_inventory,target_inventory,
                                  vt_csv=None,known_md5=None,target_md5=None,progress=print):
    """Full-analysis stage. Reuses 0.10.13's verified table XREF cache."""
    selection=prepare_selection(crossvalidation)
    known,km=prepare_use_export(ghidra_home,known_project,selection['known_requests'],out,'known',progress)
    target,tm=prepare_use_export(ghidra_home,target_project,selection['target_requests'],out,'target',progress)
    excluded={g['source_rva'] for g in selection['groups']}
    vt,vtmeta=load_vt_anchors(vt_csv,selected_sources=excluded,
                              expected_source_md5=known_md5,expected_target_md5=target_md5)
    report=compare_recovered_tables(selection,known,target,known_inventory,
                                    target_inventory,vt,vtmeta)
    report['provenance'].update({'known_export':km,'target_export':tm})
    return write_owner_report(out,report)
