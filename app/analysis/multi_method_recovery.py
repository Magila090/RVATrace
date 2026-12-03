"""DLL Analyzer v0.15.0 integrated, read-only five-way experimental RVA recovery.

All five independent methods consume the SAME immutable input snapshot, not
one another's ranked choices. Their observations remain unapproved suggestions.
No TOML or existing report mutation. Missing evidence != disproved candidate.
"""
from __future__ import annotations
import bisect
import collections
import csv
import hashlib
import json
import math
from pathlib import Path
from app.reports.report_layout import report_root

SCHEMA='dll_analyzer_exp_v150_v1'
FEATURE_SCHEMA='dll_analyzer_experimental_features_v150_v1'
METHODS=('behavioral_flow','pcode_dataflow','local_anchors','interface_recovery','joint_dependency')
PENDING={'INDIRECT_CONTEXT_REVIEW','GENUINELY_AMBIGUOUS','DIRECT_CALL_REVIEW','TABLE_SUPPORT_ONLY'}
MAX_COMPETITORS=5000


def rva(v):
    try:
        if v is None or isinstance(v,bool): return None
        n=int(v,16) if isinstance(v,str) and v.lower().startswith('0x') else int(v)
        return n if 0<=n<2**64 else None
    except (ValueError,TypeError,OverflowError):return None


def hx(v):
    i=rva(v)
    return '0x%X'%i if i is not None else None


def read_json(path):
    return json.loads(Path(path).read_text(encoding='utf-8-sig'))


def csv_rows(path):
    if not Path(path).is_file():return []
    with open(path,encoding='utf-8-sig',newline='') as f:return list(csv.DictReader(f))


def finite(x,default=0.0):
    try:
        f=float(x)
        return f if math.isfinite(f) else default
    except (ValueError,TypeError):return default


def integer(x):
    try:return max(0,int(x))
    except (ValueError,TypeError):return 0


def pair_identity(folder):
    p=read_json(report_root(folder)/'strategy_fusion_review.json')['pair_identity']
    if not isinstance(p,dict) or any(not isinstance(p.get(k),str) or len(p[k])!=64 or
           any(c not in '0123456789abcdefABCDEF' for c in p[k])
           for k in ('known_sha256','target_sha256')):
        raise ValueError('No valid SHA256 DLL pair in strategy fusion report')
    return p


def load_snapshot(folder):
    folder=report_root(folder)
    required=['strategy_fusion_review.json','caller_first_review.json',
              'table_crossvalidation_review.json','evidence_resolution_review.json',
              'evidence_resolution_all_rivals.csv']
    for fn in required:
        if not (folder/fn).is_file():raise FileNotFoundError('Required v0.14.0 results missing: '+fn)
    pair=pair_identity(folder)
    docs={fn:read_json(folder/fn) for fn in required if fn.endswith('.json')}
    for fn,d in docs.items():
        if d.get('pair_identity')!=pair:raise ValueError('Different DLL pair in '+fn)
    all_groups=docs['strategy_fusion_review.json'].get('groups')
    if not isinstance(all_groups,list):raise ValueError('Missing v0.14.0 RVA groups')
    pending=[x for x in all_groups if x.get('status') in PENDING]
    if not pending:raise ValueError('No unresolved groups in this snapshot')
    if len({rva(x['source_rva']) for x in pending})!=len(pending):raise ValueError('Duplicate source RVA')
    rivals=collections.defaultdict(dict)
    for row in csv_rows(folder/'evidence_resolution_all_rivals.csv'):
        s,t=rva(row.get('source_rva')),rva(row.get('rva'))
        if s is None or t is None or t in rivals[s]:raise ValueError('Duplicate/corrupt rival RVA ledger')
        rivals[s][t]=row
    for group in pending:
        source=rva(group['source_rva'])
        choices={rva(c.get('rva')) for c in group.get('candidates',[])}
        if None in choices or not choices or len(choices)>MAX_COMPETITORS or choices!=set(rivals[source]):
            raise ValueError('Candidate ledger mismatch: '+str(group['source_rva']))
        if len(choices)!=group.get('candidates_count'):raise ValueError('Incomplete candidate count')
    vt=list(folder.glob('vt_*.csv'))
    if len(vt)!=1:raise ValueError('Expected one VT CSV in results folder')
    return {'pair':pair,'groups':pending,'rivals':rivals,'vt_path':vt[0],
            'table':{rva(x['source_rva']):x for x in docs['table_crossvalidation_review.json']['items']},
            'table_identity':{(rva(x.get('source_rva')),rva(x.get('target_rva'))):x for x in
                              csv_rows(folder/'table_identity_candidates.csv')},
            'table_candidates':{(rva(x.get('source_rva')),rva(x.get('target_rva'))):x for x in
                                csv_rows(folder/'table_crossvalidation_candidates.csv')},
            'folder':folder}


def verified_vt(path):
    src=collections.defaultdict(set);dst=collections.defaultdict(set)
    for line in csv_rows(path):
        a,b=rva(line.get('source_rva')),rva(line.get('target_rva'))
        if a is None or b is None:continue
        if line.get('correlator') not in ('Exact Function Instructions Match','Exact Function Bytes Match'):
            continue
        if finite(line.get('similarity'))<.999999:continue
        src[a].add(b);dst[b].add(a)
    return {s:next(iter(ts)) for s,ts in src.items() if len(ts)==1 and len(dst[next(iter(ts))])==1}


def load_features(folder,pair):
    folder=report_root(folder)
    result={'known':{},'target':{}}
    for side,sha in (('known',pair['known_sha256']),('target',pair['target_sha256'])):
        path=folder/('experimental_features_'+side+'.jsonl')
        meta=folder/('experimental_features_'+side+'.meta.json')
        if not path.exists() and not meta.exists():continue
        if not path.is_file() or not meta.is_file():raise ValueError('Partial experimental Ghidra cache for '+side)
        info=read_json(meta)
        if info.get('schema')!=FEATURE_SCHEMA or info.get('binary_sha256')!=sha or info.get('complete') is not True or info.get('sha256')!=hashlib.sha256(path.read_bytes()).hexdigest():
            raise ValueError('Experimental features SHA256 mismatch: '+side)
        for raw in path.read_text(encoding='utf-8').splitlines():
            if not raw.strip():continue
            record=json.loads(raw);v=rva(record.get('rva'))
            if record.get('schema')!=FEATURE_SCHEMA or v is None or v in result[side]:
                raise ValueError('Duplicate/incompatible experimental feature export')
            if type(record.get('truncated')) is not bool or not isinstance(record.get('calls'),list) or not isinstance(record.get('pcode_hist'),dict):
                raise ValueError('Malformed experimental feature record')
            result[side][v]=record
        if len(result[side])!=info.get('count'):raise ValueError('Feature export count mismatch: '+side)
    return result


def _ratio_intersection(a,b):
    a=set(a);b=set(b)
    if not a or not b:return 0.0
    return len(a & b)/len(a|b)


def _cosine(a,b):
    if not a or not b:return 0.0
    n=sum(float(v)*float(b.get(k,0)) for k,v in a.items())
    d=sum(float(v)**2 for v in a.values())*sum(float(v)**2 for v in b.values())
    return n/math.sqrt(d) if d>0 else 0.0


def behavioral_flow(source,target,vt):
    if not source or not target or source.get('truncated') or target.get('truncated'):
        return None,'NO_COMPLETE_FULL_BODY_EXPORT'
    old=[rva(x.get('callee_rva')) for x in source['calls']]
    new=[rva(x.get('callee_rva')) for x in target['calls']]
    mapped=[vt[a] for a in old if a in vt]
    if len(mapped)<2:return None,'TOO_FEW_MAPPED_OUTGOING_CALLS'
    a=collections.Counter(mapped);b=collections.Counter(x for x in new if x is not None)
    matches=sum(min(v,b.get(k,0)) for k,v in a.items())
    # Order preservation: bounded LCS is separate from the multiset match.
    left=mapped[:256];right=[x for x in new if x in a][:256]
    dp=[0]*(len(right)+1)
    for x in left:
        prev=0
        for j,y in enumerate(right,1):
            old=dp[j]
            dp[j]=prev+1 if x==y else max(dp[j],dp[j-1])
            prev=old
    sequence=dp[-1] if right else 0
    bag_score=matches/max(1,sum(a.values()))
    order_score=sequence/max(1,len(left))
    return {'score':round(.6*bag_score+.4*order_score,6),'matched':matches,
            'matched_order':sequence,'order_ratio':round(order_score,6),
            'mapped_source_calls':sum(a.values()),
            'distinct_mapped_callees':len(a),'candidate_call_count':len(new)},'OBSERVED'


def pcode_dataflow(source,target):
    if not source or not target or source.get('truncated') or target.get('truncated'):
        return None,'NO_COMPLETE_PCODE_EXPORT'
    a=source['pcode_hist'];b=target['pcode_hist']
    if not a or not b:return None,'NO_REPRESENTATIVE_PCODE'
    cos=_cosine(a,b)
    constants=_ratio_intersection(source.get('pcode_constants',[]),target.get('pcode_constants',[]))
    fields=_ratio_intersection(source.get('field_offsets',[]),target.get('field_offsets',[]))
    old_taint=source.get('prefix_taint_sinks') or {}
    new_taint=target.get('prefix_taint_sinks') or {}
    tags_old={(reg,sink) for reg,v in old_taint.items() for sink in v}
    tags_new={(reg,sink) for reg,v in new_taint.items() for sink in v}
    taint=_ratio_intersection(tags_old,tags_new)
    # All channels are derived from P-code and potentially correlated. The
    # taint comparison observes only the straight-line entry prefix.
    return {'score':round(.55*cos+.17*constants+.12*fields+.16*taint,6),
            'opcode_cosine':round(cos,6),'constants_jaccard':round(constants,6),
            'fields_jaccard':round(fields,6),'entry_taint_jaccard':round(taint,6),
            'source_ops':sum(a.values()),'target_ops':sum(b.values()),
            'taint_scope':'ENTRY_STRAIGHT_LINE_PREFIX_ONLY'},'OBSERVED'


def local_anchors(source,target,old_sorted,vt):
    idx=bisect.bisect_left(old_sorted,source)
    left=old_sorted[idx-1] if idx>0 else None
    right=old_sorted[idx] if idx<len(old_sorted) else None
    if right==source:right=old_sorted[idx+1] if idx+1<len(old_sorted) else None
    if left is None or right is None or right<=left:
        return None,'NO_TWO_SIDED_UNIQUE_VT_ANCHORS'
    old_width=right-left; target_width=vt[right]-vt[left]
    if (old_width>0x100000 or target_width<=0 or target_width>0x200000 or
        not (.30<=target_width/old_width<=3.0)):
        return None,'NONLOCAL_REORDERED_OR_COMPRESSED_ANCHORS'
    if not vt[left]<=target<=vt[right]:
        return None,'OUTSIDE_TWO_SIDED_TARGET_ANCHORS'
    prediction=vt[left]+(source-left)*target_width/old_width
    residual=abs(target-prediction)
    # 1 = candidate sits exactly at interpolated location, 0 = >=32 KiB off.
    score=max(0.0,1-residual/32768.)
    return {'score':round(score,6),'old_left':hx(left),'old_right':hx(right),
            'new_left':hx(vt[left]),'new_right':hx(vt[right]),
            'predicted_rva':hx(round(prediction)),'error_bytes':round(residual),
            'interval_bytes':old_width,'source_in_segment':True},'OBSERVED_POSITION_ONLY'


def interface_recovery(source,target,snapshot,reference_audit,old=None,new=None):
    row=snapshot['table_candidates'].get((source,target))
    identity=snapshot['table_identity'].get((source,target))
    if not row and not identity:return None,'NO_STATIC_INTERFACE_CANDIDATE'
    ix=integer((identity or {}).get('exact_slot_owners'))
    same=str((row or {}).get('same_center_index')).lower()=='true'
    hold=integer((row or {}).get('holdout_matches'))
    train=integer((row or {}).get('train_matches'))
    exact=reference_audit.get((source,target))
    candidate=next((c for c in (snapshot.get('table',{}).get(source) or {}).get('candidates',[])
                    if rva(c.get('target_rva'))==target),None)
    pair=(candidate or {}).get('best_pair') or {}
    old_slot=rva(pair.get('source_slot_rva'))
    new_slot=rva(pair.get('target_slot_rva'))
    if old and new and not old.get('truncated') and not new.get('truncated') and old_slot is not None and new_slot is not None:
        src_ref=old_slot in {rva(v) for v in old.get('incoming_nonfunction_data_refs',[])}
        dst_ref=new_slot in {rva(v) for v in new.get('incoming_nonfunction_data_refs',[])}
        # Never interpret absent Ghidra refs as disproof. Limit-truncated ref
        # sets are not considered complete for exact reference validation.
        src_complete=integer(old.get('incoming_nonfunction_data_ref_total'))<=8192
        dst_complete=integer(new.get('incoming_nonfunction_data_ref_total'))<=8192
        if src_complete and dst_complete and src_ref and dst_ref:
            exact={'status':'EXACT_DATA_REFERENCE_BOTH'}
        else:
            exact={'status':'NOT_BOTH_OBSERVED_OR_INCOMPLETE'}
    # Exact references are privileged only when observed in BOTH binaries.
    both=bool(exact and exact.get('status')=='EXACT_DATA_REFERENCE_BOTH')
    if not both and not (same and train>=20 and hold>=4):
        return None,'WEAK_OR_UNVERIFIED_INTERFACE_POSITION'
    score=(.40 if both else 0)+(.25 if same else 0)+.20*min(1,hold/4)+.15*min(1,train/20)
    return {'score':round(score,6),'exact_both_data_refs':both,'exact_slot_owners':ix,
            'same_slot_index':same,'holdout_matches':hold,'train_matches':train,
            'reference_status':exact.get('status') if exact else 'NOT_EXPORTED'},'OBSERVED_STATIC_INTERFACE'


def joint_dependency(source,target,old,new,candidates_by_source):
    if not old or not new or old.get('truncated') or new.get('truncated'):
        return None,'NO_COMPLETE_CALL_GRAPH'
    src_edges={rva(x.get('callee_rva')) for x in old.get('calls',[])}
    dst_edges={rva(x.get('callee_rva')) for x in new.get('calls',[])}
    known={k for k in candidates_by_source if k!=source and k in src_edges}
    if not known:return None,'NO_DEPENDENCY_BETWEEN_UNRESOLVED_GROUPS'
    valid=sum(bool(dst_edges & candidates_by_source[k]) for k in known)
    return {'score':round(valid/len(known),6),'source_interdependencies':len(known),
            'target_linked_to_other_candidates':valid,
            'note':'Uses unselected candidate sets only, never other algorithms rankings'},'OBSERVED_RELATIONAL_HYPOTHESIS'


def compare_method(source,candidates,feature_old,feature_targets,snapshot,vt,old_sorted,method,refs,csets):
    rows=[]
    for target in sorted(candidates):
        if method=='behavioral_flow':value,status=behavioral_flow(feature_old,feature_targets.get(target),vt)
        elif method=='pcode_dataflow':value,status=pcode_dataflow(feature_old,feature_targets.get(target))
        elif method=='local_anchors':value,status=local_anchors(source,target,old_sorted,vt)
        elif method=='interface_recovery':value,status=interface_recovery(source,target,snapshot,refs,feature_old,feature_targets.get(target))
        elif method=='joint_dependency':value,status=joint_dependency(source,target,feature_old,feature_targets.get(target),csets)
        else:raise ValueError('Unknown method: '+str(method))
        rows.append({'source_rva':hx(source),'target_rva':hx(target),'method':method,
                     'status':status,'score':value.get('score') if value else None,
                     'observation':value,'auto_approved':False})
    observed=sorted((x for x in rows if x['score'] is not None),key=lambda r:(-r['score'],rva(r['target_rva'])))
    winner=observed[0] if observed else None
    runner=observed[1] if len(observed)>1 else None
    # Absolute win is not proof, and equal/near-equal competitors remain ambiguous.
    # One observed rival out of 98 does NOT prove this candidate is unique.
    distinguish=bool(winner and runner and winner['score']>0 and
                     winner['score']-runner['score']>=.12)
    if method=='local_anchors' and winner:
        distinguish=distinguish and winner['observation']['error_bytes']<=0x2000
    if method=='behavioral_flow' and winner:
        distinguish=distinguish and winner['observation']['matched']>=2
    if method=='joint_dependency' and winner:
        distinguish=distinguish and winner['observation']['source_interdependencies']>=2
    status=('DISTINGUISHED_STATIC_HYPOTHESIS' if distinguish else
            'PARTIAL_CANDIDATE_COVERAGE' if winner and len(observed)<2 and len(rows)>1 else
            'AMBIGUOUS_OBSERVATIONS' if winner else 'INSUFFICIENT_EVIDENCE')
    return {'method':method,'source_rva':hx(source),'status':status,
            'leader_rva':winner['target_rva'] if winner else None,
            'leader_score':winner['score'] if winner else None,
            'runner_up_rva':runner['target_rva'] if runner else None,
            'runner_up_score':runner['score'] if runner else None,
            'coverage_candidates':len(observed),'total_candidates':len(rows),'rows':rows,
            'auto_approved':False}


def build_report(folder,features_dir=None):
    d=load_snapshot(folder);pair=d['pair'];vt=verified_vt(d['vt_path'])
    feats=load_features(features_dir or folder,pair)
    refpath=report_root(features_dir or folder)/'targeted_ghidra_refs_review.json'
    refs={}
    if refpath.is_file():
        ref=read_json(refpath)
        if ref.get('pair_identity')!=pair:raise ValueError('Targeted refs wrong binary pair')
        refs={(rva(x.get('source_rva')),rva(x.get('target_rva'))):x for x in ref.get('table_slot_checks',[])}
    old_sorted=sorted(vt)
    csets={rva(g['source_rva']):{rva(c['rva']) for c in g['candidates']} for g in d['groups']}
    results={m:[] for m in METHODS}
    for g in d['groups']:
        source=rva(g['source_rva']);choices=csets[source]
        for m in METHODS:
            results[m].append(compare_method(source,choices,feats['known'].get(source),feats['target'],d,
                                             vt,old_sorted,m,refs,csets))
    combined=[]
    for g in d['groups']:
        source=rva(g['source_rva']);items=[next(x for x in results[m] if rva(x['source_rva'])==source) for m in METHODS]
        proposed=[x['leader_rva'] for x in items if x['status']=='DISTINGUISHED_STATIC_HYPOTHESIS']
        combined.append({'source_rva':hx(source),'names':g['names'],'previous_best_rva':g['best_rva'],
             'method_results':[{k:v for k,v in x.items() if k!='rows'} for x in items],
             'methods_agree':len(set(proposed))==1 and len(proposed)>=2,
             'conflict':len(set(proposed))>1,'candidate_count':len(csets[source]),
             'new_auto_approved':False})
    return {'schema':SCHEMA,'pair_identity':pair,
        'summary':{'pending_groups':len(combined),'candidate_pairs':sum(len(x) for x in csets.values()),
                   'unique_vt_anchors':len(vt),'source_feature_exports':len(feats['known']),
                   'target_feature_exports':len(feats['target']),
                   'per_method':{m:{'distinguished':sum(x['status']=='DISTINGUISHED_STATIC_HYPOTHESIS' for x in results[m]),
                       'coverage':sum(x['coverage_candidates']>0 for x in results[m])} for m in METHODS},
                   'agreeing_groups':sum(x['methods_agree'] for x in combined),
                   'conflicting_groups':sum(x['conflict'] for x in combined),
                   'new_auto_approved_rvas':0},
        'method_reports':results,'comparison':combined,
        'limitations':'Static observations from different methods may share Ghidra/VT data and are not necessarily statistically independent. Missing observed refs/calls never proves absence. No TOML mutation.'}


def write_reports(folder,report):
    folder=report_root(folder);folder.mkdir(parents=True,exist_ok=True)
    (folder/'experimental_v150_review.json').write_text(json.dumps(report,ensure_ascii=False,indent=2)+'\n',encoding='utf-8')
    for name,rows in report['method_reports'].items():
        with (folder/('experimental_v150_'+name+'.csv')).open('w',encoding='utf-8-sig',newline='') as f:
            w=csv.writer(f);w.writerow(['source_rva','target_rva','status','score','observations_json','auto_approved'])
            for item in rows:
                for r in item['rows']:
                    w.writerow([r['source_rva'],r['target_rva'],r['status'],r['score'],
                                json.dumps(r['observation'],ensure_ascii=False,sort_keys=True),False])
    with (folder/'experimental_v150_summary.csv').open('w',encoding='utf-8-sig',newline='') as f:
        w=csv.writer(f);w.writerow(['source_rva','names','previous_best','method','status','leader','runner_up','margin','coverage','total_candidates','auto_approved'])
        for item in report['comparison']:
            for r in item['method_results']:
                w.writerow([item['source_rva'],';'.join(item['names']),item['previous_best_rva'],r['method'],
                   r['status'],r['leader_rva'],r['runner_up_rva'],
                   round(r['leader_score']-r['runner_up_score'],6) if r['leader_score'] is not None and r['runner_up_score'] is not None else '',
                   r['coverage_candidates'],r['total_candidates'],False])


def run(folder,features_dir=None):
    review=build_report(folder,features_dir)
    out=report_root(folder)/'experimental_v150'
    write_reports(out,review)
    return {'folder':str(out),'summary':review['summary']}
