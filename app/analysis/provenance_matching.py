"""v0.15.1: three independent *new* discriminators over read-only Ghidra data.

Never changes the existing v0.15.0 experimental outputs or the original TOML.
Scores are observational only. A missing Ghidra pointer/xref/dataflow value does
NOT rule a candidate out. VT anchors are context, not independent truth.
"""
import collections
import bisect
import csv
import json
from pathlib import Path
from app.reports.report_layout import report_root
from app.analysis.multi_method_recovery import (rva,hx,load_snapshot,verified_vt,load_features,
                              read_json)
from app.ghidra.provenance_export import load_saved

SCHEMA='dll_analyzer_experimental_v151_v1'
METHODS=('call_argument_provenance','whole_cfg_pcode','interface_pointer_neighborhood')


def _safe_tags(values):
    return {s for s in values if isinstance(s,str) and
            (s.startswith('ARG_') or s.startswith('IMM:'))}


def _jaccard(a,b):
    a=set(a);b=set(b)
    return len(a&b)/len(a|b) if a or b else None


def _call_index(feature):
    out=collections.defaultdict(list)
    for c in feature.get('call_argument_sources',[]):
        t=rva(c.get('callee_rva'))
        if t is not None:out[t].append(c)
    return out


def call_argument_provenance(source,target,vt):
    if not source or not target or not source.get('dataflow_complete') or not target.get('dataflow_complete'):
        return None,'NO_COMPLETE_WHOLE_BODY_DATAFLOW'
    if source.get('truncated') or target.get('truncated'):return None,'TRUNCATED_EXPORT'
    old=_call_index(source);new=_call_index(target)
    anchors=[(src,expected) for src,expected in vt.items() if src in old]
    matched=[];informative=0;exact=0;conflicts=0;unknown=0
    for src,expected in anchors:
        left=old[src];right=new.get(expected,[])
        # Match occurrence order for the same unambiguously mapped callee.
        for i,a in enumerate(left):
            if i>=len(right):unknown+=1;continue
            b=right[i]
            pair=[];has_argument_origin=False
            for reg in ('RCX','RDX','R8','R9'):
                old_tags=_safe_tags(a.get('args',{}).get(reg,[]))
                new_tags=_safe_tags(b.get('args',{}).get(reg,[]))
                old_arg={x for x in old_tags if x.startswith('ARG_')}
                new_arg={x for x in new_tags if x.startswith('ARG_')}
                if old_arg or new_arg:
                    has_argument_origin=True
                    arg_similarity=_jaccard(old_arg,new_arg)
                    immediate_similarity=_jaccard(old_tags-old_arg,new_tags-new_arg)
                    pair.append(.85*arg_similarity +.15*(immediate_similarity if immediate_similarity is not None else 1))
            # Shared constants ALONE are not evidence about call arguments.
            if not pair or not has_argument_origin:unknown+=1;continue
            informative+=1
            similarity=sum(pair)/len(pair)
            if similarity>=.999999:exact+=1
            if similarity<.5:conflicts+=1
            matched.append({'old_offset':a.get('offset'),'target_offset':b.get('offset'),
                            'old_callee':hx(src),'new_callee':hx(expected),
                            'argument_similarity':round(similarity,6),
                            'source_callsite':a.get('site_rva'),'target_callsite':b.get('site_rva')})
    available=sum(len(old[src]) for src,_ in anchors)
    if available<3:return None,'TOO_FEW_VT_MAPPED_CALLS'
    if informative<3:return None,'TOO_FEW_INFORMATIVE_ARGUMENT_PROFILES'
    # Compare order across the whole matched CALL sequence, not just within each
    # callee group. Repeated identical callees may still be ambiguous.
    offsets=sorted(matched,key=lambda x:x['old_offset'])
    lis=[]
    for x in offsets:
        j=bisect.bisect_left(lis,x['target_offset'])
        if j==len(lis):lis.append(x['target_offset'])
        else:lis[j]=x['target_offset']
    order_ratio=len(lis)/len(offsets)
    avg=sum(x['argument_similarity'] for x in matched)/len(matched)
    coverage=informative/available
    score=(.9*avg+.1*order_ratio)*coverage
    return {'score':round(score,6),'mean_similarity':round(avg,6),
            'matched_profiles':informative,'source_vt_calls':available,
            'exact_profile_matches':exact,'argument_profile_conflicts':conflicts,
            'missing_or_uninformative_profiles':unknown,
            'coverage':round(coverage,6),'order_ratio':round(order_ratio,6), 'pair_samples':matched[:50],
            'scope':'CFG_REACHABLE_REGISTER_PROVENANCE_UNION'},'OBSERVED'


def whole_cfg_pcode(source,target):
    if not source or not target or not source.get('dataflow_complete') or not target.get('dataflow_complete'):
        return None,'NO_COMPLETE_WHOLE_CFG_DATAFLOW'
    if source.get('truncated') or target.get('truncated'):return None,'TRUNCATED_EXPORT'
    def normalized(doc):
        return {(arg,label) for arg,sinks in doc.get('body_taint_sinks',{}).items()
                         for label in sinks if arg in ('ARG_RCX','ARG_RDX','ARG_R8','ARG_R9')}
    a=normalized(source);b=normalized(target)
    if len(a)<3:return None,'TOO_FEW_SOURCE_DATAFLOW_SINKS'
    if len(b)<2:return None,'TOO_FEW_TARGET_DATAFLOW_SINKS'
    similarity=_jaccard(a,b)
    if similarity is None:return None,'NO_DATAFLOW_SINKS'
    return {'score':round(similarity,6),'matched_sinks':len(a&b),
            'source_sinks':len(a),'target_sinks':len(b),
            'only_source':[f'{k}:{v}' for k,v in sorted(a-b)][:30],
            'only_target':[f'{k}:{v}' for k,v in sorted(b-a)][:30],
            'source_instruction_coverage':round(source['reachable_instruction_count']/max(1,source['instruction_count']),4),
            'target_instruction_coverage':round(target['reachable_instruction_count']/max(1,target['instruction_count']),4),
            'scope':'WHOLE_REACHABLE_CFG_REGISTER_TAINT_CONSERVATIVE'},'OBSERVED'


def interface_pointer_neighborhood(source,target,vt):
    if not source or not target:return None,'NO_ADDRESS_EXPORT'
    # The exporter intentionally caps retained incoming refs per function. A
    # partial subset must never be mistaken for exhaustive pointer evidence.
    if source.get('nonfunction_ref_count',0)>48 or target.get('nonfunction_ref_count',0)>48:
        return None,'TRUNCATED_POINTER_REFERENCE_SET'
    sw=source.get('pointer_windows') or [];tw=target.get('pointer_windows') or []
    if not sw or not tw:return None,'NO_BOTH_POINTER_WINDOWS'
    best=None
    for a in sw:
        old={cell['delta']:rva(cell['target_rva']) for cell in a['neighbors']}
        known={delta:vt.get(addr) for delta,addr in old.items() if delta!=0 and addr in vt}
        if len(known)<2:continue
        for b in tw:
            new={cell['delta']:rva(cell['target_rva']) for cell in b['neighbors']}
            matches=[i for i,expected in known.items() if new.get(i)==expected]
            conflicts=[i for i,expected in known.items() if i in new and new[i]!=expected]
            unknown=len(known)-len(matches)-len(conflicts)
            # Mismatches may come from table reordering, so they remain evidence,
            # never hard proof of a wrong RVA.
            score=max(0.0,(len(matches)-.75*len(conflicts))/max(2,len(known)))
            row={'score':round(score,6),'source_slot_rva':a['slot_rva'],
                 'target_slot_rva':b['slot_rva'],'vt_neighbor_anchors':len(known),
                 'matched_neighbors':len(matches),'conflicted_neighbors':len(conflicts),
                 'unknown_neighbors':unknown,'matching_deltas':matches,
                 'conflicting_deltas':conflicts,'scope':'VT_ALIGNED_IMMEDIATE_POINTER_NEIGHBORS'}
            key=(len(matches),-len(conflicts),score)
            if best is None or key>best[0]:best=(key,row)
    if best is None:return None,'TOO_FEW_VT_ANCHORED_NEIGHBOR_SLOTS'
    if best[1]['matched_neighbors']<2:return None,'TOO_FEW_MATCHING_NEIGHBOR_SLOTS'
    return best[1],'OBSERVED'


def compare_one(source,candidates,old,targets,vt,method):
    rows=[]
    for t in sorted(candidates):
        new=targets.get(t)
        if method=='call_argument_provenance':obs,status=call_argument_provenance(old,new,vt)
        elif method=='whole_cfg_pcode':obs,status=whole_cfg_pcode(old,new)
        elif method=='interface_pointer_neighborhood':obs,status=interface_pointer_neighborhood(old,new,vt)
        else:raise ValueError('Unknown v0.15.1 discriminator '+str(method))
        rows.append({'source_rva':hx(source),'target_rva':hx(t),'method':method,
                     'status':status,'score':obs['score'] if obs else None,
                     'observation':obs,'auto_approved':False})
    scored=sorted((r for r in rows if r['score'] is not None),key=lambda r:(-r['score'],rva(r['target_rva'])))
    best=scored[0] if scored else None;runner=scored[1] if len(scored)>1 else None
    all_covered=len(scored)==len(rows)
    difference=best['score']-runner['score'] if best and runner else 0
    qualified=bool(best and runner and best['score']>=.65 and difference>=.12 and all_covered)
    if qualified and method=='call_argument_provenance':
        qualified=best['observation']['matched_profiles']>=3 and best['observation']['coverage']>=.5
    if qualified and method=='whole_cfg_pcode':
        qualified=best['observation']['source_sinks']>=3 and best['observation']['matched_sinks']>=3
    if qualified and method=='interface_pointer_neighborhood':
        qualified=best['observation']['matched_neighbors']>=2 and best['observation']['conflicted_neighbors']==0
    status=('DISTINGUISHED_NEW_STATIC_EVIDENCE' if qualified else
            'PARTIAL_EVIDENCE_UNRESOLVED' if best and not all_covered else
            'AMBIGUOUS_NEW_OBSERVATIONS' if best else 'NO_NEW_DISCRIMINATING_EVIDENCE')
    return {'method':method,'source_rva':hx(source),'status':status,
            'leader_rva':best['target_rva'] if best else None,
            'leader_score':best['score'] if best else None,
            'runner_up_rva':runner['target_rva'] if runner else None,
            'runner_up_score':runner['score'] if runner else None,
            'covered_candidates':len(scored),'candidate_count':len(rows),
            'reason':('Read-only static discrimination, not external ground truth' if qualified else
                      'Some rivals cannot be compared' if best and not all_covered else
                      'The method cannot uniquely select a target based on new data'),
            'rows':rows,'auto_approved':False}


def build_report(folder,features_dir=None):
    snapshot=load_snapshot(folder);pair=snapshot['pair']
    vt=verified_vt(snapshot['vt_path'])
    root=Path(features_dir or report_root(folder)/'experimental_v151_data')
    observed=load_saved(root,pair)
    old=observed['known'];targets=observed['target']
    method_reports={m:[] for m in METHODS};comparison=[]
    for group in snapshot['groups']:
        src=rva(group['source_rva']);cs={rva(x['rva']) for x in group['candidates']}
        outputs=[]
        for method in METHODS:
            report=compare_one(src,cs,old.get(src),targets,vt,method)
            method_reports[method].append(report)
            outputs.append({k:v for k,v in report.items() if k!='rows'})
        strong=[x['leader_rva'] for x in outputs if x['status']=='DISTINGUISHED_NEW_STATIC_EVIDENCE']
        comparison.append({'source_rva':hx(src),'names':group['names'],
                           'previous_best_rva':group['best_rva'],
                           'previous_status':group['status'],
                           'method_results':outputs,
                           'methods_agree':len(strong)>=2 and len(set(strong))==1,
                           'contradict':len(set(strong))>1,
                           'new_auto_approved':False})
    old_report=report_root(folder)/'experimental_v150'/'experimental_v150_review.json'
    baseline=None
    if old_report.is_file():
        prior=read_json(old_report)
        if prior.get('pair_identity')!=pair:raise ValueError('v0.15.0 historical report binary pair mismatch')
        baseline=prior.get('summary')
    summary={'pending_groups':len(comparison),'candidate_pairs':sum(len(x['candidates']) for x in [g for g in snapshot['groups']]),
             'source_provenance_exports':len(old),'target_provenance_exports':len(targets),
             'strategies':{m:{'distinguished':sum(x['status']=='DISTINGUISHED_NEW_STATIC_EVIDENCE' for x in xs),
                           'coverage_groups':sum(x['covered_candidates']>0 for x in xs),
                           'partial_groups':sum(x['covered_candidates']<x['candidate_count'] for x in xs)}
                           for m,xs in method_reports.items()},
             'agreeing_groups':sum(x['methods_agree'] for x in comparison),
             'conflicting_groups':sum(x['contradict'] for x in comparison),
             'auto_approved_rvas':0}
    return {'schema':SCHEMA,'pair_identity':pair,'summary':summary,
            'v150_summary_for_comparison_only':baseline,
            'method_reports':method_reports,'comparison':comparison,
            'limitations':'New whole-CFG register provenance and table-slot pointer neighborhoods are conservative static heuristics; may share VT/Ghidra evidence and do not establish ABI/behavior. Missing refs never prove absence. No TOML changes.'}


def write_reports(folder,report):
    folder=report_root(folder);folder.mkdir(parents=True,exist_ok=True)
    (folder/'experimental_v151_review.json').write_text(json.dumps(report,indent=2,ensure_ascii=False)+'\n',encoding='utf-8')
    for method,groups in report['method_reports'].items():
        with (folder/('experimental_v151_'+method+'.csv')).open('w',encoding='utf-8-sig',newline='') as file:
            w=csv.writer(file);w.writerow(['source_rva','target_rva','status','score','evidence_json','auto_approved'])
            for group in groups:
                for row in group['rows']:
                    w.writerow([row['source_rva'],row['target_rva'],row['status'],row['score'],
                                json.dumps(row['observation'],ensure_ascii=False,sort_keys=True),False])
    with (folder/'experimental_v151_summary.csv').open('w',encoding='utf-8-sig',newline='') as file:
        w=csv.writer(file);w.writerow(['source_rva','name','method','status','leader','runner','leader_score','runner_score','coverage','total','reason'])
        for entry in report['comparison']:
            for method in entry['method_results']:
                w.writerow([entry['source_rva'],';'.join(entry['names']),method['method'],method['status'],
                  method['leader_rva'],method['runner_up_rva'],method['leader_score'],method['runner_up_score'],
                  method['covered_candidates'],method['candidate_count'],method['reason']])


def run(folder,features_dir=None):
    report=build_report(folder,features_dir)
    out=report_root(folder)/'experimental_v151';write_reports(out,report)
    return {'folder':str(out),'summary':report['summary']}
