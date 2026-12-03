"""v0.10.12: targeted read-only decompiler context for structural RVA leads.

A structural lead can be *corroborated* by non-position-based properties,
including named external API calls, numeric field offsets, and literal tokens.
These are code-derived observations (not independent behavioral ground truth).

The module NEVER writes or approves RVA/TOML. A missing clue, decompilation
failure, non-exhaustive competitor sample, or near tie MUST NOT certify a lead.
"""
import csv
import hashlib
import json
import math
import os
from collections import Counter
from pathlib import Path
from app.reports.report_layout import report_root

from app.core.cache_engine import (ExclusiveLock, PROJECT_NAME, atomic_json, execute,
                          find_headless, ghidra_build_fingerprint, resource_dir, sha256)
from app.analysis.deep_cfg import normalized_rva

SCHEMA = 1
MAX_FUNCTIONS = 96
MAX_TABLES = 12
MAX_COMPETITORS = 7
LEAD_STATUSES = {'STRUCTURAL_LEAD_REVIEW'}


def _n(v):
    return int(v, 16)


def _rva(v):
    return normalized_rva(v)


def prepare_selection(crossvalidation, max_competitors=MAX_COMPETITORS):
    """Pick leads and a bounded *sample* of rivals, never claim full coverage.

    Uses only existing v0.10.11 training scores, no P-code results. Exact
    source/target table-start references are included in Ghidra requests.
    """
    if not isinstance(crossvalidation, dict) or crossvalidation.get('schema') != 1:
        raise ValueError('Expected v0.10.11 cross-validation JSON')
    pair = crossvalidation.get('pair_identity')
    if not isinstance(pair, dict) or any(len(str(pair.get(k, ''))) != 64
             for k in ('known_sha256', 'target_sha256')):
        raise ValueError('Missing pair identity')
    known, target, groups = {}, {}, []
    for row in crossvalidation.get('items', []):
        if row.get('status') not in LEAD_STATUSES or not row.get('leader_for_review'):
            continue
        if any('Dispatch' in name for name in row.get('names', [])):
            continue
        src = _rva(row.get('source_rva'))
        winner = _rva(row.get('leader_for_review'))
        candidates = row.get('candidates', [])
        if not src or not winner or not candidates:
            continue
        ordered = []
        for item in candidates:
            rva = _rva(item.get('target_rva'))
            if rva and rva not in ordered:
                ordered.append(rva)
        if winner not in ordered:
            raise ValueError('Lead missing from candidate list: ' + src)
        competitors = [r for r in ordered if r != winner][:max_competitors]
        best = row.get('best_pair') or {}
        source_table = _rva(best.get('source_run_start_rva'))
        target_table = _rva(best.get('target_run_start_rva'))
        known.setdefault(src, set())
        target.setdefault(winner, set())
        if source_table:
            known[src].add(source_table)
        if target_table:
            target[winner].add(target_table)
        # A competitor's own best table is different from the leader's table.
        cand_by_target = {_rva(x.get('target_rva')): x for x in candidates}
        for t in competitors:
            target.setdefault(t, set())
            alt = (cand_by_target.get(t) or {}).get('best_pair') or {}
            run = _rva(alt.get('target_run_start_rva'))
            if run:
                target[t].add(run)
        groups.append({'source_rva': src, 'names': row.get('names', []),
                       'original_status': row['status'], 'leader_rva': winner,
                       'known_table_rva': source_table, 'target_table_rva': target_table,
                       'competitor_rvas': competitors,
                       'total_competitors': max(0, len(ordered)-1),
                       'sampled_competitors': len(competitors),
                       'competitors_not_tested': max(0, len(ordered)-1-len(competitors)),
                       'structural_margin': row.get('train_margin_to_next')})
    if len(known) > MAX_FUNCTIONS or len(target) > MAX_FUNCTIONS:
        raise ValueError('Requested too many decompilations (limit {})'.format(MAX_FUNCTIONS))
    if any(len(v)>MAX_TABLES for v in list(known.values())+list(target.values())):
        raise ValueError('Too many table bases per function')
    return {'schema': SCHEMA,'pair_identity': pair,
            'known_requests': {k: sorted(v,key=_n) for k,v in sorted(known.items(),key=lambda x:_n(x[0]))},
            'target_requests': {k: sorted(v,key=_n) for k,v in sorted(target.items(),key=lambda x:_n(x[0]))},
            'groups': groups}


def _request_text(requests):
    return ''.join(k.upper().replace('0X','0x') + '|' + ','.join(
        x.upper().replace('0X','0x') for x in sorted(v,key=_n)) + '\n'
        for k,v in sorted(requests.items(),key=lambda kv:_n(kv[0])))


def validate_pcode_export(path, requests):
    rows = {}
    with Path(path).open(encoding='utf-8') as fp:
        for index, line in enumerate(fp,1):
            if not line.strip():
                continue
            obj = json.loads(line)
            if obj.get('schema') != SCHEMA:
                raise ValueError('Incorrect P-code schema, row {}'.format(index))
            rva = _rva(obj.get('rva'))
            if not rva or rva not in requests or rva in rows:
                raise ValueError('Unknown/duplicate RVA at row {}'.format(index))
            if obj.get('status') not in ('OK','NO_FUNCTION_START','INTERIOR_FUNCTION',
                    'DECOMPILATION_FAILED','PCODE_TOO_LARGE','TABLE_REFS_TRUNCATED','ERROR'):
                raise ValueError('Unknown P-code status for '+rva)
            if obj['status']=='OK':
                for field in ('opcodes','small_constants','field_offsets','external_apis'):
                    data = obj.get(field)
                    if not isinstance(data,dict) or len(data)>2500 or any(
                        not isinstance(k,str) or not isinstance(v,int) or isinstance(v,bool)
                        or v < 1 or v>35000 for k,v in data.items()):
                        raise ValueError('Invalid '+field+' for '+rva)
                if type(obj.get('pcode_ops')) is not int or not 0<=obj['pcode_ops']<=35000:
                    raise ValueError('Invalid P-code length '+rva)
                if sum(obj['opcodes'].values())!=obj['pcode_ops']:
                    raise ValueError('Invalid opcode total '+rva)
                for field in ('direct_calls','indirect_calls','table_code_references_total'):
                    if type(obj.get(field)) is not int or not 0<=obj[field]<=35000:
                        raise ValueError('Invalid '+field+' for '+rva)
                refs=obj.get('table_code_references')
                if not isinstance(refs,list) or len(refs)>256 or len(refs)>obj['table_code_references_total']:
                    raise ValueError('Invalid table references for '+rva)
                for ref in refs:
                    if not isinstance(ref,dict) or not _rva(ref.get('table_rva')) or \
                            not _rva(ref.get('owner_rva')) or not _rva(ref.get('site_rva')) or \
                            type(ref.get('owner_offset')) is not int:
                        raise ValueError('Invalid table reference at '+rva)
                    if _rva(ref['table_rva']) not in requests[rva]:
                        raise ValueError('Unexpected table reference '+rva)
            obj['rva']=rva
            rows[rva]=obj
    if set(rows)!=set(requests):
        raise ValueError('Incomplete P-code export, missing: '+repr(sorted(set(requests)-set(rows))))
    return rows


def prepare_pcode_export(ghidra_home, project, requests, out, role, progress=print):
    if not requests:
        return {}, {'status':'skipped','requested':0}
    if len(requests)>MAX_FUNCTIONS:
        raise ValueError('More than {} P-code requests'.format(MAX_FUNCTIONS))
    script=resource_dir()/'ExportPcodeContext.java'
    if not script.is_file():
        raise FileNotFoundError(str(script))
    payload=_request_text(requests)
    key={'schema':SCHEMA,'binary_sha256':project['sha256'],
         'program_name':project['program_name'],
         'exporter_sha256':sha256(script),
         'ghidra_fingerprint':ghidra_build_fingerprint(ghidra_home),
         'request_sha256':hashlib.sha256(payload.encode()).hexdigest()}
    token=hashlib.sha256(json.dumps(key,sort_keys=True).encode()).hexdigest()[:24]
    folder=Path(project['project_dir'])/'pcode_context_exports'
    folder.mkdir(parents=True,exist_ok=True)
    path=folder/('pcode_'+token+'.jsonl')
    manifest=folder/('pcode_'+token+'.meta.json')
    if path.exists() or manifest.exists():
        if not path.is_file() or not manifest.is_file():
            raise RuntimeError('Incomplete P-code export cache: '+str(path))
        meta=json.loads(manifest.read_text(encoding='utf-8'))
        if meta.get('complete') is not True or any(meta.get(k)!=v for k,v in key.items()) or \
                meta.get('sha256')!=sha256(path):
            raise RuntimeError('P-code export cache validation failed: '+str(path))
        rows=validate_pcode_export(path,requests)
        progress('P-code {}: cached {} functions'.format(role,len(rows)))
        return rows,{'status':'ok','requested':len(rows),'cache_hit':True,'path':str(path)}
    with ExclusiveLock(folder/'pcode_export.lock'):
        request_file=folder/('pcode_'+token+'.requests.txt')
        temp_file=folder/('pcode_'+token+'.partial.jsonl')
        if temp_file.exists():
            raise RuntimeError('Interrupted P-code export present: '+str(temp_file))
        if request_file.is_file() and request_file.read_text(encoding='utf-8')!=payload:
            raise RuntimeError('Request cache collision: '+str(request_file))
        request_file.write_text(payload,encoding='utf-8')
        cmd=[str(find_headless(ghidra_home)),str(project['project_dir']),PROJECT_NAME,
             '-process',project['program_name'],'-scriptPath',str(resource_dir()),
             '-postScript',script.name,str(temp_file),str(request_file),
             '-noanalysis','-readOnly','-max-cpu','4']
        progress('P-code {}: Ghidra exports {} selected functions'.format(role,len(requests)))
        execute(cmd,report_root(out)/('ghidra_pcode_{}.log'.format(role)),progress,
                required_marker='PCODE_CONTEXT_EXPORT_OK:')
        rows=validate_pcode_export(temp_file,requests)
        os.replace(temp_file,path)
        atomic_json(manifest,{**key,'sha256':sha256(path),'complete':True,
                              'row_count':len(rows)})
        return rows,{'status':'ok','requested':len(rows),'cache_hit':False,'path':str(path)}


def _overlap(a,b):
    aa=set(a or {}); bb=set(b or {})
    return len(aa & bb), len(aa | bb), sorted(aa & bb)


def _cosine(a,b):
    keys=set(a)|set(b)
    if not keys:
        return 0.0
    dot=sum(a.get(k,0)*b.get(k,0) for k in keys)
    x=math.sqrt(sum(v*v for v in a.values()))
    y=math.sqrt(sum(v*v for v in b.values()))
    return round(dot/x/y,5) if x and y else 0.0


def score_context(source,target):
    if not source or not target or source.get('status')!='OK' or target.get('status')!='OK':
        return {'status':'NO_COMPARABLE_PCODE','matched_apis':[], 'api_match_count':0,
                'distinct_field_overlap':0,'literal_overlap':0,'opcode_cosine':None,
                'matched_field_offsets':[], 'matched_literals':[],
                'source_api_count':len((source or {}).get('external_apis',{})),
                'target_api_count':len((target or {}).get('external_apis',{}))}
    apis,api_union,api_names=_overlap(source['external_apis'],target['external_apis'])
    field,_,field_tokens=_overlap(source['field_offsets'],target['field_offsets'])
    literal,_,literal_tokens=_overlap(source['small_constants'],target['small_constants'])
    return {'status':'COMPARED', 'matched_apis':api_names,
            'api_match_count':apis, 'api_union_count':api_union,
            'distinct_field_overlap':field,'literal_overlap':literal,
            'matched_field_offsets':field_tokens[:25],
            'matched_literals':literal_tokens[:25],
            'opcode_cosine':_cosine(source['opcodes'],target['opcodes']),
            'source_api_count':len(source['external_apis']),
            'target_api_count':len(target['external_apis']),
            'source_table_base_code_refs':len(source['table_code_references']),
            'target_table_base_code_refs':len(target['table_code_references']),
            'source_indirect_calls':source['indirect_calls'],
            'target_indirect_calls':target['indirect_calls']}


def evaluate_context(selection, known_rows, target_rows):
    observations=[]
    counts=Counter()
    for group in selection['groups']:
        source=known_rows.get(group['source_rva'])
        targets=[group['leader_rva']]+group['competitor_rvas']
        reviews=[]
        for dest in targets:
            score=score_context(source,target_rows.get(dest))
            reviews.append({'target_rva':dest, 'is_structural_leader':dest==group['leader_rva'],
                            'status_source':(source or {}).get('status','MISSING'),
                            'status_target':(target_rows.get(dest) or {}).get('status','MISSING'),
                            **score})
        win=reviews[0]
        rivals=[r for r in reviews[1:] if r['status']=='COMPARED']
        complete=all(r['status']=='COMPARED' for r in reviews)
        if win['status']!='COMPARED':
            status='SOURCE_OR_LEADER_DECOMPILATION_UNAVAILABLE'
        elif not complete:
            status='INCOMPLETE_DECOMPILATION_SAMPLE'
        elif not rivals:
            status='NO_COMPARABLE_COMPETITORS'
        else:
            # Do NOT use reused opcode/constant similarity alone as validation.
            # A named imported API is genuinely different evidence from table
            # position, but it is still code-derived and not behavioral ground truth.
            best_rival_apis=max(x['api_match_count'] for x in rivals)
            best_rival_fields=max(x['distinct_field_overlap'] for x in rivals)
            if win['api_match_count']>=2 and win['api_match_count']>best_rival_apis and \
                    win['distinct_field_overlap']>=1:
                status='ADDITIONAL_CONTEXT_LEAD_REVIEW'
            elif win['api_match_count']<best_rival_apis or (win['api_match_count']==best_rival_apis and
                  win['distinct_field_overlap']<best_rival_fields):
                status='COMPETING_CONTEXT_EVIDENCE'
            elif win['api_match_count']==best_rival_apis and win['api_match_count']>0:
                status='CONTEXT_TIED'
            else:
                status='NO_NEW_DISCRIMINATING_EVIDENCE'
        counts[status]+=1
        observations.append({**group,'status':status,'tested_candidates':len(reviews),
                             'competitors_fully_tested':group['competitors_not_tested']==0,
                             'automatic_approval':False, 'candidate_reviews':reviews,
                             'winner_evidence':win,
                             'warning':'Non-exhaustive competitor sample is not proof of uniqueness.'})
    return {'schema':SCHEMA,'pair_identity':selection['pair_identity'],
            'summary':{'groups':len(observations),
                       'selected_source_functions':len(selection['known_requests']),
                       'unique_target_functions':len(selection['target_requests']),
                       'decisions':dict(counts),'automatic_approvals':0},
            'items':observations,
            'warning':('Diagnostic only: P-code features come from the same machine code. '
                       'Shared APIs and offsets are not independent functional proof; '
                       'unexamined alternatives are not eliminated. No RVA/TOML auto-export.')}


def write_context_review(out, report, selection):
    out=report_root(out);out.mkdir(parents=True,exist_ok=True)
    atomic_json(out/'deep_context_review.json', report)
    atomic_json(out/'deep_context_requests.json', selection)
    with (out/'deep_context_summary.csv').open('w',encoding='utf-8-sig',newline='') as fp:
        w=csv.writer(fp)
        w.writerow(['function','source_rva','leader_rva','status','sampled_competitors',
                    'unexamined_competitors','matched_external_apis','matched_fields',
                    'source_table_references','target_table_references'])
        for g in report['items']:
            ev=g['winner_evidence']
            w.writerow([';'.join(g['names']),g['source_rva'],g['leader_rva'],g['status'],
                        g['sampled_competitors'],g['competitors_not_tested'],
                        ev['api_match_count'],ev['distinct_field_overlap'],
                        ev.get('source_table_base_code_refs',0),ev.get('target_table_base_code_refs',0)])
    with (out/'deep_context_candidates.csv').open('w',encoding='utf-8-sig',newline='') as fp:
        w=csv.writer(fp)
        w.writerow(['function','source_rva','target_rva','is_structural_leader','status',
                    'api_overlap','apis','field_overlap','field_offsets','literal_overlap',
                    'opcode_cosine','source_decompilation','target_decompilation'])
        for g in report['items']:
            for c in g['candidate_reviews']:
                w.writerow([';'.join(g['names']),g['source_rva'],c['target_rva'],
                            c['is_structural_leader'],c['status'],c['api_match_count'],
                            ';'.join(c['matched_apis']),c['distinct_field_overlap'],
                            ';'.join(c['matched_field_offsets']),c['literal_overlap'],
                            c['opcode_cosine'],c['status_source'],c['status_target']])
    return {'status':'ok',**report['summary'], 'files':[
        'deep_context_review.json','deep_context_summary.csv','deep_context_candidates.csv',
        'deep_context_requests.json']}


def run_deep_context(ghidra_home, known_project, target_project, crossvalidation, out, progress=print):
    selection=prepare_selection(crossvalidation)
    known,km=prepare_pcode_export(ghidra_home, known_project,selection['known_requests'],out,'known',progress)
    target,tm=prepare_pcode_export(ghidra_home,target_project,selection['target_requests'],out,'target',progress)
    review=evaluate_context(selection,known,target)
    review['provenance']={'known':km,'target':tm}
    stats=write_context_review(out,review,selection)
    progress('v0.10.12: {} groups; decisions {}'.format(stats['groups'],stats['decisions']))
    return stats


def rerun_deep_from_previous_results(ghidra_home,folder,progress=print):
    from app.core.cache_engine import sha256
    folder=report_root(folder).expanduser().resolve()
    summary=json.loads((folder/'analysis_summary.json').read_text(encoding='utf-8'))
    crossvalidation=json.loads((folder/'table_crossvalidation_review.json').read_text(encoding='utf-8'))
    pair={'known_sha256':summary['known']['sha256'],'target_sha256':summary['target']['sha256']}
    if crossvalidation.get('pair_identity')!=pair:
        raise ValueError('Cross-validation report belongs to a different DLL pair')
    projects=[]
    for role in ('known','target'):
        data=summary[role]
        binary=Path(data['path'])
        if not binary.is_file() or sha256(binary)!=data['sha256']:
            raise ValueError('Missing or changed original DLL: '+str(binary))
        root=Path(data['project_path'])
        if not root.is_dir():
            raise ValueError('Missing previous Ghidra project: '+str(root))
        projects.append({'sha256':data['sha256'],'program_name':binary.name,
                         'project_dir':str(root)})
    stat=run_deep_context(ghidra_home,projects[0],projects[1],crossvalidation,folder,progress)
    summary['deep_context']=stat
    summary['outputs']=list(dict.fromkeys(summary.get('outputs',[])+stat['files']))
    atomic_json(folder/'analysis_summary.json',summary)
    return stat
