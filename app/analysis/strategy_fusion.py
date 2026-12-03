"""v0.14.0: candidate-level multi-strategy audit over *saved* RVA evidence.

This is a deliberately conservative, read-only adjudicator. It routes all 17
unresolved groups to CALL / TABLE / CONTEXT strategies, audits *all* available
competitors, accounts for shared table-family evidence, and performs difficult
same-family decoy tests. Results are hypotheses, never semantic proof.
No network, Ghidra invocation, TOML writes, or modification of older reports.
"""
from collections import defaultdict, Counter
from pathlib import Path
from app.reports.report_layout import report_root
import csv
import json
import math
from app.core.cache_engine import atomic_json
from app.analysis.structural_recovery import ri, hx

SCHEMA = 'dll_analyzer_strategy_fusion_v140_v1'
MIN_CALLERS = 2
MIN_TABLE_HOLDOUT = 4
MIN_TABLE_TRAIN = 20
MAX_CANDIDATES_PER_GROUP = 5000
MANDATORY = ('automatic_recovery_review.json','caller_first_review.json',
             'table_crossvalidation_review.json','evidence_resolution_review.json')


def _load(folder, name):
    path = report_root(folder)/name
    if not path.is_file():
        raise FileNotFoundError('Требуется отчёт '+name+'. Скопируй результаты v0.13.0, а не запускай анализ DLL заново.')
    value = json.loads(path.read_text(encoding='utf-8-sig'))
    if not isinstance(value,dict) or not isinstance(value.get('items'),list):
        raise ValueError('Incorrect report structure: '+name)
    return value


def load_inputs(folder):
    reports = {filename: _load(folder,filename) for filename in MANDATORY}
    pair = reports[MANDATORY[0]].get('pair_identity')
    if not isinstance(pair,dict) or not all(isinstance(pair.get(k),str) and len(pair[k])==64
                                           for k in ('known_sha256','target_sha256')):
        raise ValueError('Missing SHA256 pair identity')
    for name,doc in reports.items():
        if doc.get('pair_identity')!=pair:
            raise ValueError('SHA256 pair mismatch in '+name)
    # Complete rival coverage is mandatory for automatic hypothesis promotion.
    rival_path=report_root(folder)/'evidence_resolution_all_rivals.csv'
    if not rival_path.is_file():
        raise FileNotFoundError('Missing complete rival ledger: '+rival_path.name)
    with rival_path.open(encoding='utf-8-sig',newline='') as f:
        reader=csv.DictReader(f)
        fields=reader.fieldnames or []
        rivals=list(reader)
    if not {'source_rva','rva','complete','rare_count','shape_similarity'}.issubset(fields) or any(None in row or any(v is None for v in row.values()) for row in rivals):
        raise ValueError('Incomplete rival ledger CSV schema')
    reports['rival_rows']=rivals
    # Earlier Xref snapshots are supplementary diagnostics only. They often
    # support several distinct RVAs equally and must never auto-promote one.
    xr=report_root(folder)/'xref_candidates.csv'
    review=report_root(folder)/'xref_review.json'
    reports['xref_rows']=[]
    reports['xref_status']='UNAVAILABLE'
    if xr.is_file() and review.is_file():
        raw=json.loads(review.read_text(encoding='utf-8-sig'))
        if raw.get('pair_identity') is None:
            # Older xref reports have no explicit binary-pair binding.
            # Never use those unbound rows to support an automatic decision.
            reports['xref_status']='UNBOUND_LEGACY_REPORT_IGNORED'
        elif raw.get('pair_identity')!=pair:
            raise ValueError('SHA256 pair mismatch in xref_review.json')
        else:
            with xr.open(encoding='utf-8-sig',newline='') as f:
                reports['xref_rows']=list(csv.DictReader(f))
            reports['xref_status']='PAIR_VERIFIED_DIAGNOSTIC_ONLY'
    return pair,reports


def _index(doc):
    result={}
    for row in doc.get('items',[]):
        src=ri(row.get('source_rva'))
        if src is None or src in result:
            raise ValueError('Duplicate/invalid source RVA in report')
        result[src]=row
    return result


def _integer(x,default=0):
    try:return max(0,int(x))
    except (ValueError,TypeError):return default


def _float(x,default=0.0):
    try:
        value=float(x)
        return value if math.isfinite(value) else default
    except (ValueError,TypeError):return default


def _boolean(x):
    return str(x).lower()=='true'


def _row_index(rows):
    result=defaultdict(dict)
    for row in rows:
        s,t=ri(row.get('source_rva')),ri(row.get('rva'))
        if s is None or t is None or t in result[s]:
            raise ValueError('Invalid/duplicate target in full rival ledger')
        result[s][t]=row
    return result


def _table_index(doc):
    return _index(doc)


def _get_table_candidate(item,rva):
    if not item:return None
    for row in item.get('candidates',[]):
        if ri(row.get('target_rva'))==rva:return row
    return None


def _table_quality(row):
    """Mapped held-out methods are correlated with chosen table; NOT independent truth."""
    if not row:return {'qualified':False,'family':None,'train':0,'holdout':0,'holdout_pool':0,
                       'unmapped':0,'same_center':False,'conflicts':0,'complete':False}
    bp=row.get('best_pair') or {};train=bp.get('training') or {};hold=bp.get('heldout') or {}
    complete=bool(row.get('complete') and (row.get('health') or {}).get('status')=='COMPLETE_RUNS_AVAILABLE')
    same=bp.get('same_center_index') is True
    family=(ri(bp.get('source_run_start_rva')),ri(bp.get('target_run_start_rva')))
    counts={'qualified':False,'family':family if None not in family else None,
        'train':_integer(train.get('match')),'holdout':_integer(hold.get('match')),
        'holdout_pool':_integer(hold.get('pool')),'unmapped':_integer(hold.get('unmapped')),
        'same_center':same,'conflicts':_integer(train.get('conflict'))+_integer(hold.get('conflict')),
        'complete':complete,'source_center':bp.get('source_center_index'),'target_center':bp.get('target_center_index')}
    counts['qualified']=(complete and same and counts['conflicts']==0
                         and counts['train']>=MIN_TABLE_TRAIN and counts['holdout']>=MIN_TABLE_HOLDOUT
                         and counts['train']==_integer(train.get('mapped'))
                         and counts['holdout']==_integer(hold.get('mapped')))
    return counts


def candidate_evidence(rva, full_row=None, table_row=None, caller_row=None, auto_row=None):
    """One record per RVA, no additive double counting of correlated channels."""
    row=full_row or {}
    table=_table_quality(table_row)
    calls=caller_row or {}
    ar=auto_row or {}
    score=ar.get('scores') or {}
    hashes=score.get('hashes') or {}
    unique_code=any(hashes.get(k,{}).get('match') and hashes[k].get('globally_unique')
                    for k in ('byte_sha256','semantic_sha256','normalized_sha256'))
    return {'rva':hx(rva),
        'complete':_boolean(row.get('complete')),
        'shape':_float(row.get('shape_similarity'),-1),
        'rare':_integer(row.get('rare_count')),
        'graph':_integer(row.get('graph_matched_count')),
        'graph_conflicts':_integer(row.get('graph_conflict_count')),
        'warnings':[x for x in str(row.get('warnings') or '').split(';') if x],
        'target_is_thunk':_boolean(row.get('target_is_thunk')),
        'score':_float(row.get('score')),
        'unique_code':unique_code,
        'caller_count':_integer(calls.get('caller_count')),
        'caller_sites':_integer(calls.get('site_count')),
        'caller_ids':calls.get('supporting_callers',[]),
        'table':table}


def _call_gate(ev,context):
    """Two callers + non-call corroboration, no unresolved mapped-site conflict.

    Graph and rare strings may be correlated. Thresholds are a conservative
    engineering rule, NOT an estimated statistical confidence.
    """
    if ev['caller_count']<MIN_CALLERS or not ev['complete'] or ev['warnings'] or ev['graph_conflicts'] or ev['target_is_thunk']:
        return False
    if context['coverage']!='COMPLETE_SOURCE_CALLS' or context['unknown_callee'] or context['missing_offset']:
        return False
    if ev['shape']<.90 or ev['rare']<2:
        return False
    if ev['graph']<1 and ev['rare']<5:
        return False
    return True


def _table_gate(ev,table_ctx):
    t=ev['table']
    if not t['qualified'] or not ev['complete'] or ev['warnings'] or ev['graph_conflicts'] or ev['target_is_thunk']:
        return False
    if ev['shape']<.97 or ev['rare']<1:
        return False
    if not table_ctx or table_ctx.get('upstream_incomplete') or table_ctx.get('unresolved_alternative_count',1):
        return False
    return True


def _strategy(caller,tab,previous):
    matches=(caller.get('callers') or {}).get('matches') or []
    if matches:return 'DIRECT_CALL_FUSION'
    if tab and tab.get('status')=='STRUCTURAL_LEAD_REVIEW':return 'TABLE_FAMILY_COHORT'
    if previous.get('decision')=='GENUINELY_AMBIGUOUS':return 'AMBIGUOUS_INDIRECT_CONTEXT'
    return 'INDIRECT_OR_STATIC_CONTEXT'


def analyze(pair,reports,verified=None):
    auto=_index(reports['automatic_recovery_review.json'])
    caller=_index(reports['caller_first_review.json'])
    table=_table_index(reports['table_crossvalidation_review.json'])
    evidence=_index(reports['evidence_resolution_review.json'])
    rivals=_row_index(reports['rival_rows'])
    xrefs=defaultdict(dict)
    for row in reports.get('xref_rows',[]):
        s,t=ri(row.get('source_rva')),ri(row.get('target_rva'))
        if s is not None and t is not None:
            xrefs[s][t]={'tested':_integer(row.get('tested')),
                        'hits':_integer(row.get('hits')),
                        'misses':_integer(row.get('misses'))}
    if set(auto)!=set(caller):raise ValueError('Caller-first groups do not match automatic recovery groups')
    if set(table)!=set(evidence) or not set(table).issubset(auto):raise ValueError('Pending group identities are inconsistent')
    baseline={source:ri(item.get('best_rva')) for source,item in auto.items()
              if item.get('decision')=='BASELINE_PRESERVED_PROVISIONAL'}
    # All pending groups must have a complete rival ledger for safe promotion.
    groups=[];decoys=[]
    for source,prev in auto.items():
        if source in baseline:continue
        ci=caller[source];ti=table.get(source);ei=evidence[source]
        best=ri(prev.get('best_rva'))
        mapping=dict(rivals.get(source,{})); cm={ri(x['rva']):x for x in (ci.get('callers') or {}).get('matches',[]) if ri(x.get('rva')) is not None}
        tm={ri(x['target_rva']):x for x in (ti or {}).get('candidates',[]) if ri(x.get('target_rva')) is not None}
        am={ri(x['rva']):x for x in prev.get('candidates',[]) if ri(x.get('rva')) is not None}
        pool=set(mapping)|set(cm)|set(tm)|set(am)
        if not pool or len(pool)>MAX_CANDIDATES_PER_GROUP:raise ValueError('Missing/excessive candidate set for '+hx(source))
        # A stale/truncated CSV must not make competitors disappear and thus
        # manufacture a 'unique' best RVA. Refuse promotion until coverage fixed.
        expected=ei.get('candidate_count')
        candidate_coverage_complete=(set(pool)==set(mapping) and
               (expected is None or _integer(expected)==len(mapping)))
        call_context=ci.get('callers') or {}
        context={'coverage':call_context.get('coverage'),
                 'unknown_callee':_integer(call_context.get('unknown_callee')),
                 'missing_offset':_integer(call_context.get('missing_offset'))}
        candidates=[]
        for target in sorted(pool):
            ev=candidate_evidence(target,mapping.get(target),tm.get(target),cm.get(target),am.get(target))
            ev['xref_diagnostic']=xrefs.get(source,{}).get(target)
            ev['call_pass']=_call_gate(ev,context)
            ev['table_pass']=_table_gate(ev,ti)
            ev['source_rva']=hx(source)
            candidates.append(ev)
        by_rva={ri(x['rva']):x for x in candidates}
        leader=by_rva.get(best)
        other_call=[x for x in candidates if x['call_pass'] and ri(x['rva'])!=best]
        other_table=[x for x in candidates if x['table_pass'] and ri(x['rva'])!=best]
        status='UNRESOLVED_REVIEW';reason='Not enough discriminating complete evidence'
        routing=_strategy(ci,ti,ei)
        if not candidate_coverage_complete:
            status='INCOMPLETE_RIVAL_LEDGER';reason='Rival CSV missing candidates; auto-promotion disabled'
        elif ei.get('decision')=='GENUINELY_AMBIGUOUS':
            status='GENUINELY_AMBIGUOUS';reason='Multiple structurally indistinguishable candidates'
        elif leader is None or not leader['complete']:
            status='MISSING_COMPLETE_LEADER';reason='Full rival ledger does not establish complete candidate features'
        elif ci.get('status')=='CALLER_GUARDED_HYPOTHESIS' and ri(ci.get('best_caller_rva'))==best:
            if (leader['complete'] and leader['caller_count']>=3 and
                context['coverage']=='COMPLETE_SOURCE_CALLS' and
                not context['unknown_callee'] and not context['missing_offset'] and
                not other_call):
                status='CALLER_GUARDED_RETAINED';reason='Previous 3+ caller evidence survives competing candidate challenge; shape mismatch is not negative proof'
            else:
                status='CALLER_CONFLICT_REVIEW';reason='Previous direct-call hypothesis failed complete candidate challenge'
        elif leader['call_pass'] and not other_call and ri(ci.get('best_caller_rva'))==best:
            status='MULTICHANNEL_CALL_HYPOTHESIS';reason='Two+ paired callers plus distinct code/rare data context, no qualified rival'
        elif leader['table_pass'] and not other_table and ri(ti.get('leader_for_review'))==best:
            status='TABLE_COHORT_HYPOTHESIS';reason='Unique matching slot in complete correlated table family, held-out slots and code context agree'
        elif other_call or other_table:
            status='COMPETING_STRONG_EVIDENCE';reason='Another RVA satisfies a candidate challenge; do not arbitrarily choose'
        elif routing=='TABLE_FAMILY_COHORT':
            status='TABLE_SUPPORT_ONLY';reason='Positional table evidence does not satisfy full conservative gate'
        elif routing=='DIRECT_CALL_FUSION':
            status='DIRECT_CALL_REVIEW';reason='Mapped direct CALL without enough independently discriminating context'
        else:
            status='INDIRECT_CONTEXT_REVIEW';reason='No strongly mapped direct CALL or unique table family evidence'
        # Candidate-wide challenge, including candidates omitted by earlier top-N user interfaces.
        for ev in candidates:
            if best!=ri(ev['rva']) and (ev['call_pass'] or ev['table_pass']):
                decoys.append({'source_rva':hx(source),'challenger_rva':ev['rva'],
                    'call_pass':ev['call_pass'],'table_pass':ev['table_pass'],
                    'selected_rva':hx(best) if best is not None else None})
        groups.append({'source_rva':hx(source),'names':prev.get('names',[]),'best_rva':hx(best) if best is not None else None,
                       'routing':routing,'status':status,'reason':reason,'candidates_count':len(candidates),
                       'rival_ledger_count':len(mapping),'original_candidate_count':_integer(prev.get('candidate_count')),
                       'missing_rival_ledger':len(pool-set(mapping)),'candidate_coverage_complete':candidate_coverage_complete,
                       'leader':leader,'other_qualified_call':len(other_call),'other_qualified_table':len(other_table),
                       'xref_diagnostic':leader.get('xref_diagnostic') if leader else None,
                       'xref_tied_rivals':sum(1 for v in xrefs.get(source,{}).values()
                           if leader and v['hits']==(leader.get('xref_diagnostic') or {}).get('hits') and v['hits']>0),
                       'caller_coverage':context,'observed_direct_calls':_integer(call_context.get('total')),
                       'mapped_caller_count':_integer((ci.get('callers') or {}).get('unique_matched_callers')),
                       'table_family':list(leader['table']['family']) if leader and leader['table']['family'] else None,
                       'table_source_shared_pool':(ti or {}).get('heldout_result',{}).get('pool',0),
                       'table_holdout_nonmatches':(ti or {}).get('heldout_result',{}).get('unmapped',0),
                       'previous_caller_status':ci.get('status'),'previous_evidence_status':ei.get('decision'),
                       'candidates':candidates})
    # Global target uniqueness across source groups; baseline may legitimately contain aliases
    # from the SAME source RVA, but different source groups are never silently merged.
    owned=defaultdict(list)
    for source,target in baseline.items():
        if target is not None:owned[target].append(('BASELINE',source))
    promoted={'CALLER_GUARDED_RETAINED','MULTICHANNEL_CALL_HYPOTHESIS','TABLE_COHORT_HYPOTHESIS'}
    for group in groups:
        if group['status'] in promoted and group['best_rva'] is not None:
            owned[ri(group['best_rva'])].append(('NEW',ri(group['source_rva'])))
    collisions=[]
    for target,owners in owned.items():
        sources={source for _,source in owners}
        if len(sources)>1 and any(role=='NEW' for role,_ in owners):
            collisions.append({'target_rva':hx(target),'sources':[hx(x) for x in sorted(sources)]})
            for item in groups:
                if ri(item['best_rva'])==target and item['status'] in promoted:
                    item['status']='GLOBAL_TARGET_COLLISION';item['reason']='Target proposed by unrelated source groups'
    # Correlation check: multiple DLC/Cloud methods from the same table family = ONE family-level
    # observation, never N independent votes. Different slots are still distinct target RVAs.
    families=defaultdict(list)
    for item in groups:
        if item['leader'] and item['leader']['table']['family'] and item['leader']['table']['qualified']:
            families[tuple(item['leader']['table']['family'])].append(item)
    family_rows=[];family_swaps=[]
    for family,items in sorted(families.items()):
        cohort={ri(x['source_rva']):x for x in items}
        for x in items:
            # The same family's OTHER slots form realistic hard negatives.
            for y in items:
                if x is y:continue
                target=ri(y['best_rva']);ev=next((c for c in x['candidates'] if ri(c['rva'])==target),None)
                passes=bool(ev and ev['table_pass'])
                family_swaps.append({'source_rva':x['source_rva'],'wrong_same_family_rva':y['best_rva'],
                         'table_gate_passed':passes,'family':':'.join(map(hx,family))})
                if passes and x['status'] in promoted:
                    x['status']='TABLE_SWAP_COLLISION';x['reason']='Other slot in same table family also passed full table gate'
        family_rows.append({'source_table':hx(family[0]),'target_table':hx(family[1]),
            'source_groups':len(items),'source_rvas':[x['source_rva'] for x in items],
            'target_rvas':[x['best_rva'] for x in items],
            'note':'Same table family is ONE correlated evidence family, not independent votes'})
    counts=dict(sorted(Counter(x['status'] for x in groups).items()))
    result={'schema':SCHEMA,'pair_identity':pair,
        'summary':{'total_source_groups':len(auto),'baseline_provisional_groups':len(baseline),
            'pending_groups':len(groups),'candidate_rows':sum(x['candidates_count'] for x in groups),
            'strategies':dict(sorted(Counter(x['routing'] for x in groups).items())),
            'statuses':counts,'guarded_hypotheses':sum(x['status'] in promoted for x in groups),
            'new_multichannel_call':sum(x['status']=='MULTICHANNEL_CALL_HYPOTHESIS' for x in groups),
            'new_table_cohorts':sum(x['status']=='TABLE_COHORT_HYPOTHESIS' for x in groups),
            'retained_caller':sum(x['status']=='CALLER_GUARDED_RETAINED' for x in groups),
            'global_collisions':len(collisions),'same_family_decoys':len(family_swaps),
            'same_family_decoys_passing':sum(x['table_gate_passed'] for x in family_swaps),
            'other_qualified_decoys':len(decoys),'xref_status':reports.get('xref_status','UNAVAILABLE'),
            'independent_external_truth_used_for_selection':False},
        'groups':groups,'baseline_proposals':[{
            'source_rva':hx(source),'best_rva':hx(target) if target is not None else None,
            'names':auto[source].get('names',[])} for source,target in sorted(baseline.items())],
        'table_families':family_rows,'same_family_swaps':family_swaps,
        'qualified_rival_decoys':decoys,'global_collisions':collisions,
        'warning':'GUARDED and COHORT mean provisional static hypotheses ONLY. Table holdout has correlated/preselected evidence, not external validation. Rare strings, graph and VT can be dependent. No TOML edits; Dispatch excluded.'}
    if verified is not None:
        if verified.get('pair_identity')!=pair or not isinstance(verified.get('verified_rvas'),dict):
            raise ValueError('External truth needs exact SHA256 pair and verified_rvas')
        ref={ri(k):ri(v) for k,v in verified['verified_rvas'].items()}
        if None in ref or None in ref.values():raise ValueError('Invalid independently verified RVA')
        result['external_validation']=[{'source_rva':x['source_rva'],
            'verified_rva':hx(ref[ri(x['source_rva'])]),
            'proposed_rva':x['best_rva'],
            'correct':ri(x['best_rva'])==ref[ri(x['source_rva'])],
            'status':x['status']}
            for x in groups if ri(x['source_rva']) in ref]
        result['summary']['external_verified_groups']=len(result['external_validation'])
        result['summary']['external_agreements']=sum(x['correct'] for x in result['external_validation'])
    return result


def write_reports(folder,result):
    folder=report_root(folder);folder.mkdir(parents=True,exist_ok=True)
    atomic_json(folder/'strategy_fusion_review.json',result)
    def write(filename,fields,rows):
        with (folder/filename).open('w',encoding='utf-8-sig',newline='') as f:
            writer=csv.DictWriter(f,fieldnames=fields,extrasaction='ignore');writer.writeheader()
            for row in rows:writer.writerow(row)
    groups=[];candidates=[]
    for g in result['groups']:
        l=g['leader'] or {};t=l.get('table') or {}
        groups.append({'source_rva':g['source_rva'],'names':'; '.join(g['names']),'best_rva':g['best_rva'],
            'strategy':g['routing'],'status':g['status'],'reason':g['reason'],
            'candidates':g['candidates_count'],'leader_complete':l.get('complete'),
            'callers':l.get('caller_count',0),'rare':l.get('rare',0),'shape':l.get('shape',0),
            'table_train':t.get('train',0),'table_holdout':t.get('holdout',0),
            'table_family':':'.join(map(hx,t['family'])) if t.get('family') else '',
            'other_call_rivals':g['other_qualified_call'],'other_table_rivals':g['other_qualified_table'],
            'missing_rival_ledger':g['missing_rival_ledger'],
            'xref_hits':(g['xref_diagnostic'] or {}).get('hits',0),
            'xref_tied_rivals':g['xref_tied_rivals']})
        for c in g['candidates']:
            candidates.append({'source_rva':g['source_rva'],'target_rva':c['rva'],'best':c['rva']==g['best_rva'],
                'complete':c['complete'],'shape':c['shape'],'rare':c['rare'],
                'graph':c['graph'],'graph_conflicts':c['graph_conflicts'],
                'caller_count':c['caller_count'],'call_pass':c['call_pass'],
                'table_pass':c['table_pass'],'table_train':c['table']['train'],
                'table_holdout':c['table']['holdout'],'table_family':':'.join(map(hx,c['table']['family'])) if c['table']['family'] else ''})
    write('strategy_fusion_summary.csv',['source_rva','names','best_rva','strategy','status','reason','candidates','leader_complete','callers','rare','shape','table_train','table_holdout','table_family','other_call_rivals','other_table_rivals','missing_rival_ledger','xref_hits','xref_tied_rivals'],groups)
    write('strategy_fusion_candidates.csv',['source_rva','target_rva','best','complete','shape','rare','graph','graph_conflicts','caller_count','call_pass','table_pass','table_train','table_holdout','table_family'],candidates)
    write('strategy_fusion_family_swaps.csv',['source_rva','wrong_same_family_rva','table_gate_passed','family'],result['same_family_swaps'])
    write('strategy_fusion_qualified_rivals.csv',['source_rva','challenger_rva','call_pass','table_pass','selected_rva'],result['qualified_rival_decoys'])
    write('strategy_fusion_table_families.csv',['source_table','target_table','source_groups','source_rvas','target_rvas','note'],[
        {**x,'source_rvas':';'.join(x['source_rvas']),'target_rvas':';'.join(str(v) for v in x['target_rvas'])} for x in result['table_families']])
    preview=[{'source_rva':x['source_rva'],'names':'; '.join(x['names']),
              'candidate_rva':x['best_rva'],'status':'BASELINE_PRESERVED_PROVISIONAL',
              'automatic_toml_write':False,'notes':'Not independently validated'}
             for x in result['baseline_proposals']]
    preview.extend({'source_rva':x['source_rva'],'names':'; '.join(x['names']),
              'candidate_rva':x['best_rva'],'status':x['status'],
              'automatic_toml_write':False,'notes':x['reason']}
             for x in result['groups'])
    preview.sort(key=lambda x:ri(x['source_rva']))
    write('strategy_fusion_all_46_preview.csv',
          ['source_rva','names','candidate_rva','status','automatic_toml_write','notes'],preview)
    if 'external_validation' in result:
        write('strategy_fusion_external_validation.csv',['source_rva','verified_rva','proposed_rva','correct','status'],result['external_validation'])
    return ['strategy_fusion_review.json','strategy_fusion_summary.csv','strategy_fusion_candidates.csv',
      'strategy_fusion_family_swaps.csv','strategy_fusion_qualified_rivals.csv','strategy_fusion_table_families.csv',
      'strategy_fusion_all_46_preview.csv']


def run_strategy_fusion(out,verified_file=None):
    pair,reports=load_inputs(out)
    verified=json.loads(Path(verified_file).read_text(encoding='utf-8-sig')) if verified_file else None
    doc=analyze(pair,reports,verified)
    files=write_reports(out,doc)
    return {'mode':'SAVED_EVIDENCE_ONLY_NO_GHIDRA','pair_identity':pair,**doc['summary'],
            'reports':files,'result_folder':str(report_root(out).resolve())}
