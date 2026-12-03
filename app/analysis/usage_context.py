"""v0.10.8: diagnostic use-site evidence for ordinary RVA candidates.

Unlike code similarity, this gathers Ghidra references *to* a function and
code references to its pointer-table slots / nearby table bases. No automatic
RVA assignment or TOML update is performed. Exact-match VT anchors are
provisional, filtered to exclude all user-selected TOML functions (avoids
self-support / circular proof). Incomplete exports never produce a leader.
"""
import csv
import hashlib
import json
import os
from pathlib import Path
from app.reports.report_layout import report_root

from app.core.cache_engine import (ExclusiveLock, PROJECT_NAME, atomic_json, execute,
                          find_headless, ghidra_build_fingerprint, resource_dir, sha256)
from app.analysis.call_xref import load_vt_anchors
from app.analysis.deep_cfg import normalized_rva
from app.analysis.table_alignment import prepare_table_export

USAGE_SCHEMA = 1
MAX_REQUESTED_RVAS = 1200
MAX_SLOT_COUNT = 256
MAX_USE_SITES = 2048


def _sort(value):
    return int(value, 16)


def select_usage_groups(joint, matching):
    """Select EVERY pending candidate, never silently clip top-100 lists."""
    ref = {normalized_rva(x.get('reference_rva')): x for x in matching.get('items', [])}
    selected = []
    seen = set()
    for item in joint.get('items', []):
        source = normalized_rva(item.get('source_rva'))
        if not source or source in seen or source == '0xF806E4' or item.get('decision') == 'BASELINE_PRESERVED':
            continue
        seen.add(source)
        meta = ref.get(source, {})
        if (meta.get('location_status') not in (None, 'FUNCTION_START') or
                'Dispatch' in ' '.join(item.get('names') or [])):
            continue
        targets = set()
        for candidate in item.get('ranked_candidates') or []:
            rva = normalized_rva(candidate.get('rva'))
            if rva: targets.add(rva)
        # No truncation to 100. If the upstream list is already incomplete,
        # show that limitation instead of claiming exhaustiveness.
        for candidate in meta.get('matching_candidates') or []:
            rva = normalized_rva(candidate.get('target_function_rva'))
            if rva: targets.add(rva)
        if not targets: continue
        reported_count = int(item.get('candidate_count') or 0)
        selected.append({'source_rva': source, 'names': item.get('names') or [meta.get('name','')],
                         'sections': item.get('sections') or [meta.get('section','')],
                         'target_rvas': sorted(targets, key=_sort),
                         'upstream_candidate_count': reported_count,
                         'upstream_incomplete': reported_count > len(targets)})
    return selected


def _request_text(selection):
    lines = []
    for rva in sorted(selection, key=_sort):
        slots = selection[rva]
        if len(slots) > MAX_SLOT_COUNT:
            # A bounded export must report incompleteness; do not silently cut.
            raise ValueError('More than {} pointer slots for {}'.format(MAX_SLOT_COUNT, rva))
        lines.append(rva.upper().replace('0X', '0x') + '|' + ','.join(
            s.upper().replace('0X', '0x') for s in sorted(set(slots), key=_sort)))
    return '\n'.join(lines)+'\n'


def validate_usage_jsonl(path, selection):
    required=set(selection)
    found={}
    with Path(path).open(encoding='utf-8') as stream:
        for line_number, line in enumerate(stream,1):
            if not line.strip(): continue
            obj=json.loads(line)
            if obj.get('schema')!=USAGE_SCHEMA:
                raise ValueError('Usage export schema mismatch at {}'.format(line_number))
            rva=normalized_rva(obj.get('rva'))
            if rva not in required or rva in found:
                raise ValueError('Unknown/duplicate usage RVA: '+str(rva))
            if obj.get('status') not in ('OK','TRUNCATED','NOT_FUNCTION','BAD_ADDRESS','ERROR'):
                raise ValueError('Bad usage status at '+rva)
            if obj['status'] in ('OK','TRUNCATED'):
                if obj.get('address_kind') not in ('FUNCTION_START','INTERIOR_FUNCTION'):
                    raise ValueError('Bad address kind at '+rva)
                for key, total in (('callers','callers_total'),('slot_users','slot_users_total')):
                    group=obj.get(key)
                    n=obj.get(total)
                    if not isinstance(group,list) or len(group)>MAX_USE_SITES or type(n)!=int or n<len(group):
                        raise ValueError('Bad '+key+' at '+rva)
                    for ref in group:
                        if not isinstance(ref,dict) or not normalized_rva(ref.get('caller_rva')) or not normalized_rva(ref.get('site_rva')):
                            raise ValueError('Bad owner/site in '+key+' at '+rva)
                        if key=='slot_users' and (not normalized_rva(ref.get('slot_rva')) or
                                type(ref.get('slot_offset'))!=int or
                                not -16<=ref['slot_offset']<=256):
                            raise ValueError('Bad slot context at '+rva)
                        if ref.get('kind') not in ('CALL','CODE_REF'):
                            raise ValueError('Bad reference type at '+rva)
                if type(obj.get('requested_slots'))!=int or obj['requested_slots']!=len(selection[rva]):
                    raise ValueError('Usage selection changed at '+rva)
            obj['rva']=rva
            found[rva]=obj
    if set(found)!=required:
        raise ValueError('Missing usage exports: '+str(sorted(required-set(found))))
    return found


def prepare_usage_export(ghidra_home, project, selection, out_dir, role, progress=print):
    if len(selection)>MAX_REQUESTED_RVAS:
        raise ValueError('Usage export requires {} RVAs; safe cap {} (no silent truncation)'.format(
            len(selection), MAX_REQUESTED_RVAS))
    if not selection:
        return {}, {'cache_hit':True,'requested':0}
    script=resource_dir()/'ExportUsageSites.java'
    if not script.is_file(): raise FileNotFoundError(str(script))
    payload=_request_text(selection)
    expected={'schema':USAGE_SCHEMA, 'binary_sha256':project['sha256'],
              'program_name':project['program_name'],
              'ghidra_fingerprint':ghidra_build_fingerprint(ghidra_home),
              'exporter_sha256':sha256(script),
              'request_sha256':hashlib.sha256(payload.encode('utf-8')).hexdigest()}
    identifier=hashlib.sha256(json.dumps(expected,sort_keys=True).encode('utf-8')).hexdigest()[:24]
    folder=Path(project['project_dir'])/'usage_exports'
    folder.mkdir(exist_ok=True)
    result=folder/('selected_'+identifier+'.jsonl')
    manifest=folder/('selected_'+identifier+'.meta.json')
    if result.exists() or manifest.exists():
        if not result.is_file() or not manifest.is_file():
            raise RuntimeError('Incomplete usage cache: '+str(result))
        meta=json.loads(manifest.read_text(encoding='utf-8'))
        if any(meta.get(k)!=v for k,v in expected.items()) or meta.get('complete') is not True or meta.get('output_sha256')!=sha256(result):
            raise RuntimeError('Usage cache hash mismatch: '+str(result))
        rows=validate_usage_jsonl(result,selection)
        progress('Usage {}: cached {} functions'.format(role,len(rows)))
        return rows,{'cache_hit':True,'requested':len(rows),'path':str(result)}
    with ExclusiveLock(folder/'usage.lock'):
        request=folder/('selected_'+identifier+'.requests.txt')
        partial=folder/('selected_'+identifier+'.partial.jsonl')
        if partial.exists(): raise RuntimeError('Incomplete usage export: '+str(partial))
        if request.is_file() and request.read_text(encoding='utf-8')!=payload:
            raise RuntimeError('Usage request modified in cache')
        request.write_text(payload,encoding='utf-8')
        command=[str(find_headless(ghidra_home)),str(project['project_dir']),PROJECT_NAME,
                 '-process',project['program_name'],'-scriptPath',str(resource_dir()),
                 '-postScript',script.name,str(partial),str(request),
                 '-noanalysis','-readOnly','-max-cpu','4']
        progress('Usage {}: export code references for {} functions'.format(role,len(selection)))
        execute(command,report_root(out_dir)/('ghidra_usage_{}.log'.format(role)),progress,
                required_marker='USAGE_SITES_EXPORT_OK:')
        rows=validate_usage_jsonl(partial,selection)
        os.replace(partial,result)
        atomic_json(manifest,{**expected,'complete':True,'output_sha256':sha256(result),
                              'row_count':len(rows)})
        return rows,{'cache_hit':False,'requested':len(rows),'path':str(result)}


def _slot_selection(table_rows):
    selection={}
    table_health={}
    for rva,entry in table_rows.items():
        status=entry.get('status')
        slots=[normalized_rva(s.get('slot_rva')) for s in entry.get('table_slots',[]) or []]
        # Only slots actually containing selected function, as returned by Ghidra.
        slots=[s for s in slots if s]
        selection[rva]=slots
        table_health[rva]=status
    return selection,table_health


def assess_use_sites(source, target, anchors):
    """Count each independent VT caller function ONCE, never raw site counts.

    Distinct call-site positions or pointer-table offsets are described but do
    not multiply a source-owner vote. Source→target VT anchors are provisional.
    """
    response={'status':'UNAVAILABLE','unique_owner_matches':0,'matched_owners':[],
              'direct_owner_matches':0,'table_owner_matches':0,
              'source_call_sites':0,'source_slot_uses':0,
              'target_call_sites':0,'target_slot_uses':0}
    if not source or not target:
        return response
    response.update(source_call_sites=len(source.get('callers',[])),
                    source_slot_uses=len(source.get('slot_users',[])),
                    target_call_sites=len(target.get('callers',[])),
                    target_slot_uses=len(target.get('slot_users',[])))
    if source.get('status')!='OK' or target.get('status')!='OK':
        response['status']='INCOMPLETE_EXPORT'
        return response
    if source.get('address_kind')!='FUNCTION_START' or target.get('address_kind')!='FUNCTION_START':
        response['status']='NONSTART_LOCATION'
        return response
    # Exact callers: a source owner needs to be directly referenced into the
    # candidate by a VT-mapped target owner. A repeated call counts once.
    direct_source={r['caller_rva'] for r in source['callers']}
    direct_target={r['caller_rva'] for r in target['callers']}
    valid_direct={s for s in direct_source if s in anchors and anchors[s]['target'] in direct_target}
    # Table references: caller plus offset of the pointer slot relative to the
    # referenced table-base / neighbor slot. The offset helps reject a different
    # registration layout, but does not establish that it is a real vtable.
    table_source={(r['caller_rva'],r['slot_offset']) for r in source['slot_users']}
    table_target={(r['caller_rva'],r['slot_offset']) for r in target['slot_users']}
    valid_table={s for s,off in table_source if s in anchors and (anchors[s]['target'],off) in table_target}
    support=valid_direct|valid_table
    response.update(status='COMPARED',unique_owner_matches=len(support),
                    matched_owners=sorted(support,key=_sort),
                    direct_owner_matches=len(valid_direct),table_owner_matches=len(valid_table))
    return response


def build_usage_review(groups, known_rows, target_rows, anchors, known_table=None, target_table=None,
                       source_hash=None,target_hash=None):
    known_table=known_table or {}
    target_table=target_table or {}
    items=[]
    decisions={}
    for group in groups:
        source=group['source_rva']
        entries=[]
        for target in group['target_rvas']:
            result=assess_use_sites(known_rows.get(source),target_rows.get(target),anchors)
            result.update(rva=target, source_table_status=known_table.get(source),
                          target_table_status=target_table.get(target))
            entries.append(result)
        top=max((x['unique_owner_matches'] for x in entries if x['status']=='COMPARED'), default=0)
        leaders=[x for x in entries if x['status']=='COMPARED' and x['unique_owner_matches']==top]
        second=max((x['unique_owner_matches'] for x in entries if x not in leaders and x['status']=='COMPARED'),default=0)
        complete=(not group['upstream_incomplete'] and all(x['status']=='COMPARED' for x in entries))
        if not complete: decision='INCOMPLETE_CANDIDATE_COVERAGE'
        elif top==0: decision='NO_DISTINGUISHING_USE_SITES'
        elif len(leaders)>1: decision='TIED_USE_SITE_EVIDENCE'
        elif top>=2 and top-second>=1: decision='USE_SITE_LEAD_REVIEW'
        else: decision='WEAK_USE_SITE_EVIDENCE'
        chosen=leaders[0]['rva'] if decision=='USE_SITE_LEAD_REVIEW' else None
        decisions[decision]=decisions.get(decision,0)+1
        items.append({**group,'decision':decision,'unique_leader_for_review':chosen,
                      'lead_score':top,'runner_up_score':second,
                      'candidate_count':len(entries),'complete':complete,
                      'candidates':sorted(entries,key=lambda x:(-x['unique_owner_matches'],_sort(x['rva'])))})
    return {'schema':USAGE_SCHEMA,'pair_identity':{'known_sha256':source_hash,'target_sha256':target_hash},
            'summary':{'groups':len(items),'candidates':sum(len(x['candidates']) for x in items),
                       'decisions':decisions,'leaders_for_review':decisions.get('USE_SITE_LEAD_REVIEW',0),
                       'provisional_vt_anchors':len(anchors)},
            'items':items,
            'warning':('Use-site matches rely on provisional VT anchors; pointer slots can be ordinary arrays, '
                       'not validated interface vtables. No RVA is auto-selected/exported. '
                       'Repeated sites from one caller count once. Missing or truncated evidence cannot elect a leader.')}


def write_usage_review(output_dir, review):
    out=report_root(output_dir);out.mkdir(parents=True,exist_ok=True)
    atomic_json(out/'usage_context_review.json',review)
    with (out/'usage_context_summary.csv').open('w',newline='',encoding='utf-8-sig') as f:
        w=csv.writer(f)
        w.writerow(['section','function','source_rva','decision','leader_rva','candidates','max_unique_owners','runner_up','complete'])
        for x in review['items']:
            w.writerow([';'.join(x['sections']),';'.join(x['names']),x['source_rva'],
                        x['decision'],x['unique_leader_for_review'] or '',x['candidate_count'],
                        x['lead_score'],x['runner_up_score'],x['complete']])
    with (out/'usage_context_candidates.csv').open('w',newline='',encoding='utf-8-sig') as f:
        w=csv.writer(f)
        w.writerow(['section','function','source_rva','target_rva','status','owner_matches',
                    'direct_owner_matches','table_owner_matches','matched_source_owner_rvas',
                    'source_call_sites','target_call_sites','source_slot_uses','target_slot_uses',
                    'source_table_status','target_table_status'])
        for group in review['items']:
            for x in group['candidates']:
                w.writerow([';'.join(group['sections']),';'.join(group['names']),group['source_rva'],
                            x['rva'],x['status'],x['unique_owner_matches'],x['direct_owner_matches'],
                            x['table_owner_matches'],';'.join(x['matched_owners']),
                            x['source_call_sites'],x['target_call_sites'],x['source_slot_uses'],
                            x['target_slot_uses'],x['source_table_status'],x['target_table_status']])
    return {'status':'ok', **review['summary'],
            'files':['usage_context_review.json','usage_context_summary.csv','usage_context_candidates.csv']}


def run_usage_review(ghidra_home, known_project, target_project, matching, joint, out,
                     vt_csv=None,known_md5=None,target_md5=None,progress=print):
    groups=select_usage_groups(joint,matching)
    if not groups:
        return write_usage_review(out,build_usage_review([],{}, {}, {},
                             source_hash=known_project['sha256'],target_hash=target_project['sha256']))
    sources=sorted({x['source_rva'] for x in groups},key=_sort)
    targets=sorted({c for x in groups for c in x['target_rvas']},key=_sort)
    if len(sources)>MAX_REQUESTED_RVAS or len(targets)>MAX_REQUESTED_RVAS:
        raise ValueError('Too many candidates for complete use-site analysis; no silent truncation')
    progress('v0.10.8: retrieving pointer slots for {} source / {} target RVA'.format(len(sources),len(targets)))
    known_table_rows, known_table_meta=prepare_table_export(ghidra_home,known_project,sources,out,'usage_known',progress)
    target_table_rows,target_table_meta=prepare_table_export(ghidra_home,target_project,targets,out,'usage_target',progress)
    ks,kh=_slot_selection(known_table_rows)
    ts,th=_slot_selection(target_table_rows)
    known_rows,known_export=prepare_usage_export(ghidra_home,known_project,ks,out,'known',progress)
    target_rows,target_export=prepare_usage_export(ghidra_home,target_project,ts,out,'target',progress)
    excluded={normalized_rva(x.get('reference_rva')) for x in matching.get('items', [])}
    anchors,anchor_meta=load_vt_anchors(vt_csv,selected_sources=excluded,
                                expected_source_md5=known_md5,expected_target_md5=target_md5)
    review=build_usage_review(groups,known_rows,target_rows,anchors,kh,th,
                              known_project['sha256'],target_project['sha256'])
    review['provenance']={'known_table_export':known_table_meta,'target_table_export':target_table_meta,
                          'known_use_export':known_export,'target_use_export':target_export,
                          'anchors':anchor_meta, 'excluded_reference_functions':len(excluded)}
    result=write_usage_review(out,review)
    return {**result,'known_use_export':known_export,'target_use_export':target_export,
            'anchor_status':anchor_meta['status']}
