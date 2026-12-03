"""v0.10.15.1: corrected, bounded owner-flow diagnostics.

This experiment compares all source owners against all target owners observed
across the selected table set BEFORE considering which table each uses.
Target owner candidate discovery is table-conditioned and is NOT globally
exhaustive. Function code signatures explicitly mask each static table-reference
instruction; site-local P-code and same-slot static xrefs are supporting-only.
No automatic RVA/TOML approval is possible in this module.
"""
import csv
import hashlib
import json
import os
from collections import Counter, defaultdict
from pathlib import Path, PureWindowsPath
from app.reports.report_layout import report_root

from app.core.cache_engine import (ExclusiveLock, PROJECT_NAME, atomic_json, execute,
    find_headless, ghidra_build_fingerprint, resource_dir, sha256)
from app.analysis.deep_cfg import normalized_rva
from app.analysis.table_usage_verify import (prepare_use_export, compare_table_pair,
    validate_use_export, _request_text as table_request_text)

SCHEMA=1
MAX_OWNERS=128
MAX_SITES=128
MAX_INS=4096
MAX_OPS=20000
# v0.10.15 rejected 27-token real owner P-code against a 30-token threshold.
# The relaxed threshold affects DIAGNOSTICS only, not RVA auto-approval.
MIN_PCODE_TOKENS=20
MIN_INSTRUCTION_TOKENS=15
MIN_DISTINCT_PCODE_5GRAMS=5
MIN_DISTINCT_INSTRUCTION_5GRAMS=5
SCORE_EPSILON=0.000001


def norm(v):
    return normalized_rva(v)


def _key(v):
    return int(v,16)


def owner_requests(exports):
    """Collect all table-xref code owners/sites, without pre-selecting a pair."""
    requests=defaultdict(set)
    for table in exports.values():
        if not isinstance(table,dict) or table.get('status')!='OK':
            continue
        for row in table.get('references',[]):
            if row.get('kind')=='CODE' and norm(row.get('owner_rva')) and norm(row.get('site_rva')):
                requests[norm(row['owner_rva'])].add(norm(row['site_rva']))
    if len(requests)>MAX_OWNERS or any(len(x)>MAX_SITES for x in requests.values()):
        raise ValueError('Owner-flow scope too large: owners/sites exceed bounded export limits')
    return {key:sorted(sites,key=_key) for key,sites in sorted(requests.items(),key=lambda x:_key(x[0]))}


def request_text(requests):
    return ''.join('{}|{}\n'.format(owner,','.join(sites)) for owner,sites in sorted(requests.items(),key=lambda x:_key(x[0])))


def validate_owner_flow_export(path,requests):
    records={}
    with Path(path).open(encoding='utf-8') as f:
        for lineno,line in enumerate(f,1):
            if not line.strip():continue
            obj=json.loads(line)
            owner=norm(obj.get('owner_rva'))
            if obj.get('schema')!=SCHEMA or owner not in requests or owner in records:
                raise ValueError('Owner flow export duplicate/invalid row: '+str(lineno))
            status=obj.get('status')
            if status not in ('OK','TRUNCATED','DECOMPILATION_FAILED','NO_FUNCTION_START','ERROR'):
                raise ValueError('Owner flow export unsupported status: '+str(status))
            if status in ('OK','TRUNCATED','DECOMPILATION_FAILED'):
                ins=obj.get('instruction_tokens');ops=obj.get('pcode_tokens');sites=obj.get('sites')
                if not isinstance(ins,list) or not isinstance(ops,list) or not isinstance(sites,list) or \
                   len(ins)>MAX_INS or len(ops)>MAX_OPS or len(sites)!=len(requests[owner]) or \
                   any(not isinstance(x,str) or len(x)>128 for x in ins+ops):
                    raise ValueError('Owner flow export invalid function data: '+owner)
                if obj.get('instruction_count_exported')!=len(ins) or \
                   obj.get('pcode_count_exported')!=len(ops):
                    raise ValueError('Owner flow export count mismatch: '+owner)
                if status=='OK' and obj.get('decompiled') is not True:
                    raise ValueError('Owner flow claims complete without decompilation: '+owner)
                seen=set()
                for row in sites:
                    if not isinstance(row,dict):raise ValueError('Bad owner-flow site row')
                    site=norm(row.get('site_rva'))
                    if site not in requests[owner] or site in seen or type(row.get('found')) is not bool:
                        raise ValueError('Unexpected owner-flow site: '+str(site))
                    seen.add(site)
                    pos=row.get('instruction_index')
                    if row['found'] and (type(pos) is not int or not 0<=pos<len(ins) or ins[pos]!='TABLE_SITE_MASKED'):
                        raise ValueError('Site is not a masked instruction: '+str(site))
                    if not row['found'] and pos is not None:
                        raise ValueError('Missing site has a position: '+str(site))
                    for attr in ('before','after','pcode_slice'):
                        if not isinstance(row.get(attr),list) or len(row[attr])>128 or \
                           any(not isinstance(x,str) or len(x)>128 for x in row[attr]):
                            raise ValueError('Bad local site context: '+str(site))
            obj['owner_rva']=owner
            records[owner]=obj
    if set(records)!=set(requests):
        raise ValueError('Owner-flow export lacks owners: '+str(set(requests)-set(records)))
    return records


def prepare_owner_flow_export(ghidra_home,project,requests,out,role,progress=print):
    if not requests:return {},{'status':'ok','requested':0,'cache_hit':True}
    exporter=resource_dir()/'ExportOwnerFlow.java'
    if not exporter.is_file():raise FileNotFoundError(exporter)
    text=request_text(requests)
    identity={'schema':SCHEMA,'binary_sha256':project['sha256'],
              'program_name':project['program_name'],
              'exporter_sha256':sha256(exporter),
              'ghidra_fingerprint':ghidra_build_fingerprint(ghidra_home),
              'request_sha256':hashlib.sha256(text.encode()).hexdigest()}
    token=hashlib.sha256(json.dumps(identity,sort_keys=True).encode()).hexdigest()[:24]
    root=Path(project['project_dir'])/'owner_flow_exports'
    root.mkdir(parents=True,exist_ok=True)
    output=root/('owner_flow_'+token+'.jsonl')
    meta=root/('owner_flow_'+token+'.meta.json')
    if output.exists() or meta.exists():
        if not output.is_file() or not meta.is_file():
            raise RuntimeError('Incomplete owner-flow cache '+str(output))
        saved=json.loads(meta.read_text(encoding='utf-8'))
        if saved.get('complete') is not True or \
           any(saved.get(k)!=v for k,v in identity.items()) or \
           saved.get('output_sha256')!=sha256(output):
            raise RuntimeError('Owner-flow cache metadata/SHA-256 mismatch '+str(output))
        rows=validate_owner_flow_export(output,requests)
        progress('Owner flow {}: {} owners from validated cache'.format(role,len(rows)))
        return rows,{'status':'ok','requested':len(rows),'cache_hit':True,'path':str(output)}
    with ExclusiveLock(root/'owner_flow.lock'):
        req=root/('owner_flow_'+token+'.requests.txt')
        partial=root/('owner_flow_'+token+'.partial.jsonl')
        if partial.exists():raise RuntimeError('Interrupted owner-flow export: '+str(partial))
        if req.exists() and req.read_text(encoding='ascii')!=text:
            raise RuntimeError('Owner-flow request cache mismatch')
        req.write_text(text,encoding='ascii')
        cmd=[str(find_headless(ghidra_home)),str(project['project_dir']),PROJECT_NAME,
             '-process',project['program_name'],'-scriptPath',str(resource_dir()),
             '-postScript',exporter.name,str(partial),str(req),
             '-noanalysis','-readOnly','-max-cpu','4']
        progress('Owner flow {}: targeted Ghidra decompilation of {} owners'.format(role,len(requests)))
        execute(cmd,report_root(out)/('ghidra_owner_flow_'+role+'.log'),progress,
                required_marker='OWNER_FLOW_EXPORT_OK:')
        rows=validate_owner_flow_export(partial,requests)
        os.replace(partial,output)
        atomic_json(meta,{**identity,'complete':True,'output_sha256':sha256(output),
                          'row_count':len(rows)})
        return rows,{'status':'ok','requested':len(rows),'cache_hit':False,'path':str(output)}


def _ngrams(seq,n):
    # Exclude any shingle containing the masked table-reference opcode, so
    # a match on exactly the target table access cannot become proof.
    return {tuple(seq[i:i+n]) for i in range(max(0,len(seq)-n+1))
            if 'TABLE_SITE_MASKED' not in seq[i:i+n]}


def overlap(a,b):
    a=set(a);b=set(b)
    return round(2*len(a&b)/(len(a)+len(b)),6) if a and b else None


def evidence_score(source,target):
    """Measure function-wide similarity independent of the requested table sites.

    Short/missing features may be reported diagnostically but are NEVER
    treated as strong owner evidence. No RVA/TOML auto-approval occurs here.
    """
    metrics={'source_status':source.get('status'), 'target_status':target.get('status'),
             'source_ins':source.get('instruction_count_exported',0),
             'target_ins':target.get('instruction_count_exported',0),
             'source_pcode':source.get('pcode_count_exported',0),
             'target_pcode':target.get('pcode_count_exported',0),
             'pcode_3gram_dice':None,'pcode_5gram_dice':None,
             'instruction_3gram_dice':None,'instruction_5gram_dice':None,
             'independent_score':None,'comparable':False,'diagnostic_scored':False,
             'distinct_pcode_5grams_source':0,'distinct_pcode_5grams_target':0,
             'distinct_instruction_5grams_source':0,'distinct_instruction_5grams_target':0,
             'reason':None}
    if source.get('status')!='OK' or target.get('status')!='OK':
        metrics['reason']='MISSING_OR_INCOMPLETE_DECOMPILATION';return metrics
    if any(not r.get('found') for r in source.get('sites',[])) or \
       any(not r.get('found') for r in target.get('sites',[])):
        metrics['reason']='TABLE_SITE_NOT_MASKED';return metrics
    a=source['pcode_tokens'];b=target['pcode_tokens']
    x=source['instruction_tokens'];y=target['instruction_tokens']
    if min(len(a),len(b))<MIN_PCODE_TOKENS or \
       min(len(x),len(y))<MIN_INSTRUCTION_TOKENS:
        metrics['reason']='INSUFFICIENT_FEATURES';return metrics
    feature_sets={
        'pcode_3gram_dice':(_ngrams(a,3),_ngrams(b,3)),
        'pcode_5gram_dice':(_ngrams(a,5),_ngrams(b,5)),
        'instruction_3gram_dice':(_ngrams(x,3),_ngrams(y,3)),
        'instruction_5gram_dice':(_ngrams(x,5),_ngrams(y,5))}
    for key,(left,right) in feature_sets.items():
        metrics[key]=overlap(left,right)
    pc5a,pc5b=feature_sets['pcode_5gram_dice']
    in5a,in5b=feature_sets['instruction_5gram_dice']
    metrics.update(distinct_pcode_5grams_source=len(pc5a),
                   distinct_pcode_5grams_target=len(pc5b),
                   distinct_instruction_5grams_source=len(in5a),
                   distinct_instruction_5grams_target=len(in5b))
    data=[metrics[k] for k in ('pcode_3gram_dice','pcode_5gram_dice',
                               'instruction_3gram_dice','instruction_5gram_dice')]
    if any(v is None for v in data):
        metrics['reason']='NO_NON_TABLE_SEQUENCES';return metrics
    metrics['independent_score']=round(.25*data[0]+.45*data[1]+.1*data[2]+.2*data[3],6)
    metrics['diagnostic_scored']=True
    if min(len(pc5a),len(pc5b))<MIN_DISTINCT_PCODE_5GRAMS or \
       min(len(in5a),len(in5b))<MIN_DISTINCT_INSTRUCTION_5GRAMS:
        metrics['reason']='INSUFFICIENT_FEATURE_DIVERSITY';return metrics
    metrics['comparable']=True
    metrics['reason']='COMPARABLE'
    return metrics


def compare_site_context(source,target):
    """Table-site-relative P-code, used ONLY AFTER independent owner ranking."""
    ss=[x for x in source.get('sites',[]) if x.get('found')]
    tt=[x for x in target.get('sites',[]) if x.get('found')]
    if not ss or not tt:return {'site_pairs_tested':0,'best_site_score':None,
                                 'equal_site_offsets':0,'best_slice_score':None}
    pairs=[]
    for s in ss:
        for t in tt:
            before=overlap(_ngrams(s.get('before',[]),2),_ngrams(t.get('before',[]),2))
            after=overlap(_ngrams(s.get('after',[]),2),_ngrams(t.get('after',[]),2))
            slice_score=overlap(s.get('pcode_slice',[]),t.get('pcode_slice',[]))
            # Local context cannot be used to SELECT owner matches.
            known=[v for v in (before,after,slice_score) if v is not None]
            score=round(sum(known)/len(known),6) if known else None
            pairs.append((score,slice_score))
    good=sorted((s for s,t in pairs if s is not None),reverse=True)
    slices=sorted((t for s,t in pairs if t is not None),reverse=True)
    return {'site_pairs_tested':len(pairs),'best_site_score':good[0] if good else None,
            'best_slice_score':slices[0] if slices else None,
            'equal_site_offsets':None} # Offset comparison belongs to static-XREF stage.


def evaluate_flows(selection,known_exports,target_exports,known_flows,target_flows):
    """Compare all target owners across all candidate tables before pair evidence.

    A singleton strong lead is DIAGNOSTIC, not an automatic match and never an
    RVA approval. All 36 table owners are eligible regardless of the leading table.
    """
    if selection.get('schema')!=1 or not isinstance(selection.get('pair_identity'),dict):
        raise ValueError('Invalid table-use selection')
    known_requests=owner_requests(known_exports)
    target_requests=owner_requests(target_exports)
    if set(known_flows)!=set(known_requests) or set(target_flows)!=set(target_requests):
        raise ValueError('Owner-flow rows do not correspond to full table-use owner selection')
    audits=[];chosen={}
    for owner,src in sorted(known_flows.items(),key=lambda x:_key(x[0])):
        candidates=[]
        for target,dst in sorted(target_flows.items(),key=lambda x:_key(x[0])):
            score=evidence_score(src,dst)
            sites=compare_site_context(src,dst)
            candidates.append({'target_owner_rva':target,**score,**sites})
        # Order by actual full-code score, then diagnostics without enough
        # diversity; non-scored rows go last. Site-relative scores never sort.
        candidates.sort(key=lambda c:(not c['comparable'],
                                      c['independent_score'] is None,
                                      -(c['independent_score'] or 0),
                                      _key(c['target_owner_rva'])))
        valid=[c for c in candidates if c['comparable']]
        scored=[c for c in candidates if c['diagnostic_scored']]
        top=valid[0] if valid else None
        second=valid[1] if len(valid)>1 else None
        margin=round(top['independent_score']-second['independent_score'],6) if top and second else None
        distinct_scores=len({c['independent_score'] for c in valid})
        tied=sum(abs(c['independent_score']-top['independent_score'])<=SCORE_EPSILON
                 for c in valid) if top else 0
        # Truly unavailable exports are different from successfully exported
        # 27-op owners with poor feature diversity. Do not call both "missing".
        export_gaps=sum(c['reason']=='MISSING_OR_INCOMPLETE_DECOMPILATION'
                        for c in candidates)
        limited=sum(c['reason'] in ('INSUFFICIENT_FEATURES',
                                     'INSUFFICIENT_FEATURE_DIVERSITY',
                                     'NO_NON_TABLE_SEQUENCES','TABLE_SITE_NOT_MASKED')
                    for c in candidates)
        incomplete=len(candidates)-len(valid)
        lead=(top if top and not incomplete and len(valid)>=2 and
              top['independent_score']>=.82 and margin is not None and margin>=.12 and
              tied==1 else None)
        decision=('UNIQUE_OWNER_CODE_LEAD_REVIEW' if lead else
                  'INCOMPLETE_TARGET_OWNER_COVERAGE' if export_gaps else
                  'INSUFFICIENT_FEATURES' if not valid and limited else
                  'TOO_FEW_COMPARABLE_OWNERS' if len(valid)<2 and not incomplete else
                  'INCOMPLETE_OWNER_FEATURE_COVERAGE' if incomplete else
                  'INDISTINGUISHABLE_OWNER_CONTEXT' if distinct_scores==1 else
                  'LOW_NON_TABLE_SIMILARITY' if top['independent_score']<.82 else
                  'AMBIGUOUS_OWNER_CONTEXT')
        row={'source_owner_rva':owner,'decision':decision,
             'target_owner_leader':lead['target_owner_rva'] if lead else None,
             'total_candidates':len(candidates),'comparable_candidates':len(valid),
             'diagnostically_scored_candidates':len(scored),
             'untested_candidates':incomplete,'unavailable_exports':export_gaps,
             'limited_feature_candidates':limited,
             'top_score':top['independent_score'] if top else None,
             'runner_up_score':second['independent_score'] if second else None,
             'margin':margin,'top_tied_candidates':tied,
             'distinct_full_code_scores':distinct_scores,
             'score_spread':round(max(c['independent_score'] for c in valid)-
                                  min(c['independent_score'] for c in valid),6) if valid else None,
             'candidate_reason_counts':dict(Counter(c['reason'] for c in candidates)),
             'candidates':candidates,'automatic_approval':False}
        audits.append(row)
        if lead:
            chosen[owner]={'target':lead['target_owner_rva'],
                           'tier':'NON_TABLE_LOCAL_PCODE_LEAD',
                           'evidence':['non_site_pcode_and_instruction_order']}
    # Do not retain competing source owners claiming one target owner.
    by_target=defaultdict(list)
    for s,v in chosen.items():by_target[v['target']].append(s)
    for t,sources in by_target.items():
        if len(sources)>1:
            for s in sources:
                del chosen[s]
                row=next(x for x in audits if x['source_owner_rva']==s)
                row.update(decision='MANY_TO_ONE_OWNER_CONTEXT_CONFLICT',
                           target_owner_leader=None,automatic_approval=False)
    table_pairs={}
    for group in selection['groups']:
        source_table=norm(group['source_table_rva'])
        all_targets={norm(v.get('target_table_rva')) for v in group['alternatives']
                     if norm(v.get('target_table_rva'))}
        for target_table in all_targets:
            key=(source_table,target_table)
            if key not in table_pairs:
                result=compare_table_pair(known_exports.get(source_table),
                                          target_exports.get(target_table),chosen)
                result['source_table_rva']=source_table
                result['target_table_rva']=target_table
                result['owner_mappings_are_diagnostic']=True
                table_pairs[key]=result
    items=[]
    for group in selection['groups']:
        src=norm(group['source_table_rva']);target=norm(group['target_table_rva'])
        win=table_pairs[(src,target)]
        competitors=[table_pairs[(src,norm(v['target_table_rva']))]
                     for v in group['alternatives'] if norm(v.get('target_table_rva'))
                     and norm(v['target_table_rva'])!=target]
        rival_agreements=sum(v['same_slot_owner_count']>0 for v in competitors)
        # The independent owner lead is never treated as independent of code
        # matches in another stage; table pair is the shared evidence unit.
        status=('CANDIDATE_TABLE_SITE_CONFLICT' if win['conflicting_owner_count'] else
                'PROVISIONAL_OWNER_TABLE_AGREEMENT' if win['same_slot_owner_count'] else
                'NO_NEW_DISTINGUISHING_OWNER_FLOW')
        if rival_agreements and status=='PROVISIONAL_OWNER_TABLE_AGREEMENT':
            status='COMPETING_TABLE_OWNER_AGREEMENT'
        items.append({'source_rva':group['source_rva'],'names':group['names'],
                      'leader_rva':group['leader_rva'],'source_table_rva':src,
                      'target_table_rva':target,'status':status,'winner_pair':win,
                      'other_tables_with_same_slot_owners':rival_agreements,
                      'unresolved_alternatives':sum(not v['source_code_refs'] or not v['target_code_refs']
                                                     or v['status']=='INCOMPLETE_OR_TRUNCATED_EXPORT'
                                                     for v in competitors),
                      'automatic_approval':False})
    return {'schema':SCHEMA,'pair_identity':selection['pair_identity'],
            'summary':{'groups':len(items),'source_owners':len(known_flows),
                       'target_owners':len(target_flows),
                       'owner_leads':len(chosen),'table_pairs':len(table_pairs),
                       'owner_decisions':dict(Counter(x['decision'] for x in audits)),
                       'comparable_owner_pairs':sum(x['comparable_candidates'] for x in audits),
                       'diagnostically_scored_pairs':sum(x['diagnostically_scored_candidates'] for x in audits),
                       'statuses':dict(Counter(x['status'] for x in items)),
                       'automatic_approvals':0},
            'items':items,'owner_comparisons':audits,
            'table_pairs':list(table_pairs.values()),
            'warning':('Owner candidates are selected from owners of the requested 36 target tables, '
                       'NOT the whole binary. Ranking is based only on P-code/instructions excluding '
                       'the table-site instruction; local site flow is SUPPORTING ONLY. Similarity '
                       'is not semantic equivalence, and table identity is unproven. No TOML changes.')}


def write_owner_flow_report(folder,review,prefix="owner_flow"):
    out=report_root(folder);out.mkdir(parents=True,exist_ok=True)
    if prefix not in ('owner_flow','owner_flow_recheck'):
        raise ValueError('Unsupported owner-flow report prefix')
    atomic_json(out/(prefix+'_review.json'),review)
    def write(name,headers,rows):
        with (out/name).open('w',encoding='utf-8-sig',newline='') as f:
            w=csv.writer(f);w.writerow(headers)
            for row in rows:w.writerow(row)
    write(prefix+'_summary.csv',
          ['function','source_rva','leader_rva','status','source_table','target_table',
           'same_slot_owners','conflicting_owners','rival_same_slot_tables'],
          ([';'.join(g['names']),g['source_rva'],g['leader_rva'],g['status'],
            g['source_table_rva'],g['target_table_rva'],
            g['winner_pair']['same_slot_owner_count'],g['winner_pair']['conflicting_owner_count'],
            g['other_tables_with_same_slot_owners']] for g in review['items']))
    write(prefix+'_owner_candidates.csv',
          ['source_owner','decision','target_owner','rank','independent_score',
           'pcode_5gram_dice','instruction_5gram_dice','best_site_score',
           'comparable','reason','runner_up_margin','untested_target_owner_candidates',
           'pcode_3gram_dice','instruction_3gram_dice','diagnostic_scored',
           'distinct_source_pcode_5grams','distinct_target_pcode_5grams',
           'source_owner_top_tied_count','source_owner_distinct_scores'],
          ([o['source_owner_rva'],o['decision'],c['target_owner_rva'],i,
            c['independent_score'],c['pcode_5gram_dice'],c['instruction_5gram_dice'],
            c['best_site_score'],c['comparable'],c['reason'],o['margin'],o['untested_candidates'],
            c['pcode_3gram_dice'],c['instruction_3gram_dice'],c['diagnostic_scored'],
            c['distinct_pcode_5grams_source'],c['distinct_pcode_5grams_target'],
            o['top_tied_candidates'],o['distinct_full_code_scores']]
           for o in review['owner_comparisons'] for i,c in enumerate(o['candidates'],1)))
    write(prefix+'_table_pairs.csv',
          ['source_table','target_table','status','same_slot_owners',
           'aligned_owners','conflicting_owners','mapped_owners'],
          ([p['source_table_rva'],p['target_table_rva'],p['status'],p['same_slot_owner_count'],
            p['same_site_owner_count'],p['conflicting_owner_count'],p['mapped_owner_count']]
           for p in review['table_pairs']))
    names=[prefix+'_review.json',prefix+'_summary.csv',
           prefix+'_owner_candidates.csv',prefix+'_table_pairs.csv']
    return {'status':'ok',**review['summary'],'files':names}


def _prepared_projects(summary):
    projects=[]
    for role in ('known','target'):
        rec=summary[role]
        binary=Path(rec['path'])
        if not binary.is_file() or sha256(binary)!=rec['sha256']:
            raise ValueError('Missing DLL or binary SHA-256 mismatch: '+str(binary))
        project=Path(rec['project_path'])
        if not project.is_dir():raise ValueError('Missing cached Ghidra project: '+str(project))
        projects.append({'sha256':rec['sha256'],'project_dir':str(project),
                         'program_name':binary.name})
    return projects


def run_owner_flow(ghidra_home,selection,known_exports,target_exports,known_project,
                   target_project,folder,progress=print):
    expected={'known_sha256':known_project['sha256'],
              'target_sha256':target_project['sha256']}
    if selection.get('pair_identity')!=expected:
        raise ValueError('Mismatched table selection / project SHA-256')
    kreq=owner_requests(known_exports);treq=owner_requests(target_exports)
    progress('v0.10.15: targeting {} source and {} target owners across all tables'.format(len(kreq),len(treq)))
    kflow,km=prepare_owner_flow_export(ghidra_home,known_project,kreq,folder,'known',progress)
    tflow,tm=prepare_owner_flow_export(ghidra_home,target_project,treq,folder,'target',progress)
    review=evaluate_flows(selection,known_exports,target_exports,kflow,tflow)
    review['provenance']={'known_owner_flow':km,'target_owner_flow':tm,
                          'source_table_export_count':len(known_exports),
                          'target_table_export_count':len(target_exports)}
    return write_owner_flow_report(folder,review)


def rerun_owner_flow(ghidra_home,folder,progress=print):
    """Targeted mode: validated old table cache + new bounded owner export only."""
    folder=report_root(folder).expanduser().resolve()
    summary=json.loads((folder/'analysis_summary.json').read_text(encoding='utf-8'))
    selection=json.loads((folder/'table_usage_requests.json').read_text(encoding='utf-8'))
    expected={'known_sha256':summary['known']['sha256'],'target_sha256':summary['target']['sha256']}
    if selection.get('schema')!=1 or selection.get('pair_identity')!=expected:
        raise ValueError('Incompatible table selection or DLL identity')
    projects=_prepared_projects(summary)
    known,km=prepare_use_export(ghidra_home,projects[0],selection['known_requests'],folder,'known',progress)
    target,tm=prepare_use_export(ghidra_home,projects[1],selection['target_requests'],folder,'target',progress)
    result=run_owner_flow(ghidra_home,selection,known,target,projects[0],projects[1],folder,progress)
    previous=summary.copy()
    previous['owner_flow']=result
    previous['outputs']=list(dict.fromkeys(previous.get('outputs',[])+result['files']))
    atomic_json(folder/'analysis_summary.json',previous)
    return result


def _read_previous_validated_cache(info, requests, role, kind, binary_sha,
                                   program_name, cache_root=None):
    """Read immutable old exports with their SHA256 metadata; NEVER run Ghidra.

    Old report paths are kept as exact references. A relocated cache may be
    given explicitly via --owner-flow-cache-root; no recursive search is used.
    """
    if not isinstance(info,dict) or not info.get('path'):
        raise ValueError('No previous '+kind+' export provenance for '+role)
    original=Path(info['path'])
    if cache_root:
        # Retain the exact filename and role-specific SHA directory; prevent
        # a path inside another binary's cache from being used accidentally.
        subdir='owner_flow_exports' if kind=='owner' else 'table_use_exports'
        source_path=PureWindowsPath(str(info['path']).replace('/','\\'))
        ghidra_project=source_path.parent.parent.name
        # Original layout is analysis_cache/SHA256/ghidra_<id>/<export_dir>/file.
        # Also permit a caller already pointing at the per-program directory.
        choices=[Path(cache_root)/binary_sha/ghidra_project/subdir/source_path.name,
                 Path(cache_root)/binary_sha/subdir/source_path.name,
                 Path(cache_root)/ghidra_project/subdir/source_path.name,
                 Path(cache_root)/subdir/source_path.name]
        matches=[p for p in choices if p.is_file()]
        if len(matches)!=1:
            raise FileNotFoundError('Expected exactly one relocated cache, found {}: {}'.format(
                len(matches),', '.join(map(str,choices))))
        path=matches[0]
    else:
        path=original
    if not path.is_file():
        raise FileNotFoundError('Missing previous '+kind+' JSONL: '+str(path)+
                               ' (keep v0.10.15 analysis_cache, or use --owner-flow-cache-root)')
    if path.suffix.lower()!='.jsonl':
        raise ValueError('Unexpected cache file extension '+str(path))
    meta=path.with_suffix('.meta.json')
    if not meta.is_file():
        raise FileNotFoundError('Missing corresponding SHA-256 metadata '+str(meta))
    saved=json.loads(meta.read_text(encoding='utf-8'))
    req_text=request_text(requests) if kind=='owner' else table_request_text(requests)
    req_sha=hashlib.sha256(req_text.encode('ascii')).hexdigest()
    exporter=resource_dir()/('ExportOwnerFlow.java' if kind=='owner' else 'ExportTableUseContext.java')
    checks={'schema':SCHEMA,'binary_sha256':binary_sha,
            'program_name':program_name,'exporter_sha256':sha256(exporter),
            'request_sha256':req_sha}
    if saved.get('complete') is not True or any(saved.get(k)!=v for k,v in checks.items()):
        raise ValueError('Cache identity mismatch for '+kind+' '+role+': '+str(path))
    if saved.get('output_sha256')!=sha256(path):
        raise ValueError('Cache SHA-256 mismatch for '+kind+' '+role+': '+str(path))
    if kind=='owner':rows=validate_owner_flow_export(path,requests)
    else:rows=validate_use_export(path,requests)
    if saved.get('row_count')!=len(rows):
        raise ValueError('Cache row_count mismatch: '+str(path))
    return rows,{'status':'ok','requested':len(rows),'cache_hit':True,'path':str(path),
                 'validated_sha256':saved['output_sha256']}


def rescore_owner_flow_from_cache(folder,cache_root=None,progress=print):
    """v0.10.15.1: rescore exactly the previously exported owner P-code.

    No binaries, Ghidra installation, headless analyzer, VT or BSim required.
    Does NOT modify original v0.10.15 report or any TOML.
    """
    folder=report_root(folder).expanduser().resolve()
    summary=json.loads((folder/'analysis_summary.json').read_text(encoding='utf-8'))
    selection=json.loads((folder/'table_usage_requests.json').read_text(encoding='utf-8'))
    previous=json.loads((folder/'owner_flow_review.json').read_text(encoding='utf-8'))
    usage=json.loads((folder/'table_usage_review.json').read_text(encoding='utf-8'))
    pair={'known_sha256':summary['known']['sha256'],
          'target_sha256':summary['target']['sha256']}
    if not all(x.get('schema')==1 and x.get('pair_identity')==pair
               for x in (selection,previous,usage)):
        raise ValueError('Saved v0.10.15 selection/export does not match binary SHA-256 pair')
    if previous.get('summary',{}).get('source_owners',-1)<1:
        raise ValueError('No completed prior owner-flow export in this result folder')
    kreq=selection['known_requests'];treq=selection['target_requests']
    provenance=previous.get('provenance',{})
    usage_provenance=usage.get('provenance',{})
    exports=[];flows=[];metadata={}
    for role,req in (('known',kreq),('target',treq)):
        entry=summary[role]
        binary_sha=entry['sha256']
        program_name=Path(entry['path'].replace('\\','/')).name
        table_info=usage_provenance.get(role+'_export')
        rows,meta=_read_previous_validated_cache(table_info,req,role,'table',
                                      binary_sha,program_name,cache_root)
        exports.append(rows);metadata[role+'_table_use']=meta
        old_info=provenance.get(role+'_owner_flow')
        owner_req=owner_requests(rows)
        rows,meta=_read_previous_validated_cache(old_info,owner_req,role,'owner',
                                      binary_sha,program_name,cache_root)
        flows.append(rows);metadata[role+'_owner_flow']=meta
        progress('Owner-flow rescore {}: {} verified tables, {} owners'.format(
            role,len(exports[-1]),len(rows)))
    review=evaluate_flows(selection,exports[0],exports[1],flows[0],flows[1])
    review['provenance']={'rescore_source':'v0.10.15 SHA-256-validated JSONL',
                          'caches':metadata,'source_report':'owner_flow_review.json'}
    review['diagnostic_version']='0.10.15.1'
    report=write_owner_flow_report(folder,review,prefix='owner_flow_recheck')
    updated=dict(summary)
    updated['owner_flow_recheck']=report
    updated['outputs']=list(dict.fromkeys(updated.get('outputs',[])+report['files']))
    atomic_json(folder/'analysis_summary.json',updated)
    return report
