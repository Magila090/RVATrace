"""v0.15.2 — three separately scored diagnostics, preserving ALL older reports.

1. VT-anchored ordered callsite argument + small-immediate profiles;
2. Whole-reachable-body, operation-specific P-code input-taint signatures;
3. Wide (±48 slots) VT-anchored pointer-table context.

These are static observations, not proof of equivalent behavior. No approval,
TOML write, or elimination of unavailable alternatives. Old V151 features
are deliberately reusable offline; new channels require V152 Ghidra export.
"""
from __future__ import annotations
import collections
import csv
from difflib import SequenceMatcher
import json
from pathlib import Path
from app.reports.report_layout import report_root
from app.analysis.multi_method_recovery import hx, rva, load_snapshot, verified_vt, read_json
from app.ghidra.provenance_export import load_saved as load_old
from app.ghidra.deep_dataflow_export import load_saved as load_deep

SCHEMA = 'dll_analyzer_experimental_v152_v1'
METHODS = ('vt_ordered_callsite_profiles', 'operation_specific_pcode', 'wide_interface_table')
REGS = ('RCX', 'RDX', 'R8', 'R9')


def canonical_args(call):
    result=[]
    for reg in REGS:
        tags=set()
        for value in (call.get('args') or {}).get(reg,[]):
            if not isinstance(value,str):continue
            if value in ('ARG_RCX','ARG_RDX','ARG_R8','ARG_R9'):
                tags.add(value)
            elif value.startswith('IMM:'):
                try:
                    n=int(value[4:],16)
                    # Exclude displacements, sign-extended stack offsets,
                    # relocations and addresses. Small immediate data only.
                    if 0<=n<=0x7f:tags.add('IMM:'+hex(n)[2:])
                except ValueError:pass
        result.append(tuple(sorted(tags)))
    return tuple(result)


def _reg_similarity(left,right):
    scores=[]
    for a,b in zip(left,right):
        aa,bb=set(a),set(b)
        if aa or bb:scores.append(len(aa&bb)/len(aa|bb))
    return sum(scores)/len(scores) if scores else None


def ordered_callsite_profile(source,target,vt):
    if not source or not target:return None,'MISSING_SOURCE_OR_TARGET_EXPORT'
    if source.get('truncated') or target.get('truncated') or not source.get('dataflow_complete') or not target.get('dataflow_complete'):
        return None,'INCOMPLETE_CALLSITE_EXPORT'
    left=[]
    for call in source.get('call_argument_sources',[]):
        c=rva(call.get('callee_rva'))
        if c is not None and c in vt:left.append((vt[c],call))
    right=[(rva(call.get('callee_rva')),call) for call in target.get('call_argument_sources',[])
           if rva(call.get('callee_rva')) is not None]
    if len(left)<3:return None,'INSUFFICIENT_MAPPED_CALLS'
    match=SequenceMatcher(None,[i[0] for i in left],[i[0] for i in right],autojunk=False)
    matched=exact=similar=informative=conflicts=0
    matched_examples=[]
    for block in match.get_matching_blocks():
        for j in range(block.size):
            a=left[block.a+j][1];b=right[block.b+j][1]
            old_args,new_args=canonical_args(a),canonical_args(b)
            matched+=1
            score=_reg_similarity(old_args,new_args)
            if score is not None:
                similar+=score;informative+=1
                if old_args==new_args:exact+=1
                elif score<.5:conflicts+=1
            if len(matched_examples)<40:
                matched_examples.append({'old_offset':a.get('offset'),'target_offset':b.get('offset'),
                    'old_callee':a.get('callee_rva'),'mapped_target_callee':hx(left[block.a+j][0]),
                    'old_args':old_args,'target_args':new_args,'similarity':round(score,5) if score is not None else None})
    coverage=matched/len(left)
    avg=similar/informative if informative else 0
    # Penalize incomplete mapped-callee sequences; exact matches on only
    # one call are insufficient even when their profile similarity is 1.0.
    score=round(coverage*avg,6)
    observation={'score':score,'source_mapped_calls':len(left),'matched_vt_calls':matched,
         'informative_matched_calls':informative,'exact_callsite_profiles':exact,
         'argument_conflicts':conflicts,'coverage':round(coverage,6),
         'profile_similarity':round(avg,6),'examples':matched_examples,
         'note':'Exact callee VT pairs and per-call source registers/<=0x7f immediates, in order. Not ABI proof.'}
    return observation,'OBSERVED' if informative>=3 else 'LOW_INFORMATIVE_COVERAGE'


def _weighted(a,b):
    if not a and not b:return None
    keys=set(a)|set(b)
    lower=sum(min(a.get(k,0),b.get(k,0)) for k in keys)
    upper=sum(max(a.get(k,0),b.get(k,0)) for k in keys)
    return lower/upper if upper else None


def operation_specific_pcode(source,target):
    if not source or not target:return None,'REQUIRES_V152_GHIDRA_EXPORT'
    if not source.get('dataflow_complete') or not target.get('dataflow_complete') or source.get('truncated') or target.get('truncated'):
        return None,'INCOMPLETE_CFG_EXPORT'
    a,b=source.get('deep_flow') or {},target.get('deep_flow') or {}
    if not a or not b:return None,'REQUIRES_V152_GHIDRA_EXPORT'
    if a.get('capped') or b.get('capped'):return None,'CAPPED_OPCODE_EVENTS'
    if a.get('total',0)<12 or b.get('total',0)<8:return None,'INSUFFICIENT_OPCODE_EVENTS'
    ts=_weighted(a.get('tokens') or {},b.get('tokens') or {})
    bs=_weighted(a.get('bigrams') or {},b.get('bigrams') or {})
    if ts is None:return None,'NO_SHARED_PCODE_EVENTS'
    final=ts if bs is None else .7*ts+.3*bs
    at,bt=a.get('tokens') or {},b.get('tokens') or {}
    exclusive=sorted((k for k in at if bt.get(k,0)==0))[:20]
    conflicting=sorted((k for k in bt if at.get(k,0)==0))[:20]
    return {'score':round(final,6),'op_signature_similarity':round(ts,6),
        'ordered_bigram_similarity':round(bs,6) if bs is not None else None,
        'source_events':a['total'],'target_events':b['total'],
        'source_unique_operations':len(at),'target_unique_operations':len(bt),
        'source_only_examples':exclusive,'target_only_examples':conflicting,
        'note':'ARG-tagged P-code opcode/constant histogram and local event bigrams; not complete symbolic equivalence.'},'OBSERVED'


def wide_interface_table(source,target,vt):
    if not source or not target:return None,'REQUIRES_V152_GHIDRA_EXPORT'
    if source.get('pointer_span')!=48 or target.get('pointer_span')!=48:
        return None,'REQUIRES_V152_GHIDRA_EXPORT'
    if source.get('nonfunction_ref_count',0)>48 or target.get('nonfunction_ref_count',0)>48:
        return None,'TRUNCATED_REFERENCES'
    sw=source.get('pointer_windows') or [];tw=target.get('pointer_windows') or []
    if not sw or not tw:return None,'NO_MAPPED_POINTER_SLOTS'
    best=None
    for a in sw:
        sa={x['delta']:rva(x.get('target_rva')) for x in a.get('neighbors',[]) if x.get('delta')!=0}
        # Count only uniquely distinct VT-mapped functions, preventing a run
        # of repeated filler/thunk pointers from inflating table evidence.
        mapped={delta:vt[value] for delta,value in sa.items() if value in vt}
        frequencies=collections.Counter(mapped.values())
        anchors={delta:value for delta,value in mapped.items() if frequencies[value]==1}
        if len(anchors)<3:continue
        for b in tw:
            ta={x['delta']:rva(x.get('target_rva')) for x in b.get('neighbors',[])}
            matches=[d for d,expect in anchors.items() if ta.get(d)==expect]
            conflicts=[d for d,expect in anchors.items() if d in ta and ta[d]!=expect]
            unknown=len(anchors)-len(matches)-len(conflicts)
            score=max(0,(len(matches)-.4*len(conflicts))/len(anchors))
            item={'score':round(score,6),'source_slot_rva':a['slot_rva'],'target_slot_rva':b['slot_rva'],
                 'distinct_vt_anchors':len(anchors),'matched_unique_neighbors':len(matches),
                 'conflicting_neighbors':len(conflicts),'unknown_neighbors':unknown,
                 'matched_deltas':matches[:40],'conflicting_deltas':conflicts[:40],
                 'note':'Wide ±48 table slots. Repeated filler pointers excluded. The table identity is still provisional.'}
            rank=(len(matches),-len(conflicts),score)
            if best is None or rank>best[0]:best=rank,item
    if not best:return None,'TOO_FEW_DISTINCT_VT_TABLE_ANCHORS'
    if best[1]['matched_unique_neighbors']<3:return None,'TOO_FEW_MATCHED_TABLE_ANCHORS'
    return best[1],'OBSERVED'


def _methods_for_group(group,source,targets,vt,method):
    rows=[]
    targets_count=len(group['candidates'])
    for candidate in group['candidates']:
        target_rva=rva(candidate['rva']);target=targets.get(target_rva)
        if method==METHODS[0]:obs,status=ordered_callsite_profile(source,target,vt)
        elif method==METHODS[1]:obs,status=operation_specific_pcode(source,target)
        elif method==METHODS[2]:obs,status=wide_interface_table(source,target,vt)
        else:raise ValueError('Unknown method: '+method)
        rows.append({'target_rva':hx(target_rva),'status':status,'score':obs['score'] if obs else None,
                     'observation':obs})
    ranked=sorted((i for i in rows if i['score'] is not None),key=lambda x:(-x['score'],rva(x['target_rva'])))
    top,second=(ranked[0] if ranked else None),(ranked[1] if len(ranked)>1 else None)
    diff=(top['score']-second['score']) if top and second else 0
    completely_covered=targets_count==len(ranked)
    distinguished=False
    if top and second and completely_covered and diff>=.10 and top['score']>=.65:
        ev=top['observation'];
        if method==METHODS[0]:
            distinguished=ev['source_mapped_calls']>=6 and ev['matched_vt_calls']>=6 and ev['coverage']>=.65
        elif method==METHODS[1]:
            distinguished=ev['source_events']>=12 and ev['target_events']>=8
        else:
            distinguished=ev['matched_unique_neighbors']>=4 and ev['conflicting_neighbors']==0
    # A rare but helpful situation: many exactly identical VT-mapped CALLs,
    # with ONLY one candidate exhibiting all the per-site immediate profiles.
    # Record as review-grade discriminating lead, not independent truth.
    unique_exact=False
    if method==METHODS[0] and top and completely_covered:
        e=top['observation'];n=e['source_mapped_calls']
        perfect=[x for x in ranked if (x['observation']['source_mapped_calls']==n and
            x['observation']['matched_vt_calls']==n and x['observation']['exact_callsite_profiles']==n and
            x['observation']['informative_matched_calls']==n)]
        unique_exact=n>=10 and len(perfect)==1 and top in perfect
    status=('DISTINGUISHED_STATIC_EVIDENCE' if distinguished else
            'UNIQUE_EXACT_CALLSITE_LEAD_REVIEW' if unique_exact else
            'PARTIAL_EVIDENCE_UNRESOLVED' if top and not completely_covered else
            'AMBIGUOUS_OR_LOW_MARGIN' if top else 'NO_NEW_EVIDENCE')
    return {'method':method,'status':status,'source_rva':group['source_rva'],
        'leader_rva':top['target_rva'] if top else None,'leader_score':top['score'] if top else None,
        'runner_up_rva':second['target_rva'] if second else None,
        'runner_up_score':second['score'] if second else None,
        'candidate_count':targets_count,'covered_candidates':len(ranked),
        'score_gap':round(diff,6),'reason':('Static discriminator only; does not prove correctness' if distinguished else
         'Only one complete exact VT-call profile across candidates' if unique_exact else
         'Some candidates lack comparable features' if top and not completely_covered else
         'No single sufficiently distinct candidate or insufficient evidence'),
        'rows':rows,'auto_approved':False}


def build_report(folder,features_dir=None):
    snapshot=load_snapshot(folder);pair=snapshot['pair']
    vt=verified_vt(snapshot['vt_path'])
    saved_old=load_old(report_root(folder)/'experimental_v151_data',pair)
    newer=load_deep(Path(features_dir or report_root(folder)/'experimental_v152_data'),pair)
    if bool(newer['known']) != bool(newer['target']):
        raise ValueError('Partial v0.15.2 Ghidra export: one binary side missing; rerun targeted export')
    has_deep=bool(newer['known'] and newer['target'])
    if has_deep:
        # Never treat an incomplete new export as comparable to all candidates.
        expected_old={rva(g['source_rva']) for g in snapshot['groups']}
        expected_new={rva(x['rva']) for g in snapshot['groups'] for x in g['candidates']}
        if set(newer['known'])!=expected_old or set(newer['target'])!=expected_new:
            raise ValueError('Incomplete v0.15.2 Ghidra export: missing target candidates')
    sources=newer['known'] if has_deep else saved_old['known']
    targets=newer['target'] if has_deep else saved_old['target']
    method_reports={m:[] for m in METHODS};comparison=[]
    for group in snapshot['groups']:
        src=rva(group['source_rva']);s=sources.get(src)
        results=[]
        for method in METHODS:
            output=_methods_for_group(group,s,targets,vt,method)
            method_reports[method].append(output)
            results.append({k:v for k,v in output.items() if k!='rows'})
        sure=[x['leader_rva'] for x in results if x['status']=='DISTINGUISHED_STATIC_EVIDENCE']
        comparison.append({'source_rva':group['source_rva'],'names':group['names'],
          'previous_best_rva':group['best_rva'],'method_results':results,
          'methods_agree':len(sure)>=2 and len(set(sure))==1,
          'methods_conflict':len(set(sure))>1,'new_auto_approved':False})
    summary={'pending_groups':len(comparison),'candidate_pairs':sum(len(g['candidates']) for g in snapshot['groups']),
        'source_exports':len(sources),'target_exports':len(targets),
        'new_ghidra_export_available':has_deep,
        'strategies':{m:{'distinguished':sum(x['status']=='DISTINGUISHED_STATIC_EVIDENCE' for x in rows),
                        'exact_callsite_review':sum(x['status']=='UNIQUE_EXACT_CALLSITE_LEAD_REVIEW' for x in rows),
                        'coverage_groups':sum(x['covered_candidates']>0 for x in rows),
                        'partial_groups':sum(x['covered_candidates']<x['candidate_count'] for x in rows)}
                      for m,rows in method_reports.items()},
        'methods_agree':sum(x['methods_agree'] for x in comparison),
        'methods_conflict':sum(x['methods_conflict'] for x in comparison),
        'auto_approved_rvas':0}
    return {'schema':SCHEMA,'pair_identity':pair,'summary':summary,
            'comparison':comparison,'method_reports':method_reports,
            'warning':'All results are unverified static hypotheses. VT, P-code and table context may correlate. A non-exported reference is NOT negative evidence. FileExists may have indistinguishable wrappers. No TOML edits.'}


def write_reports(folder,report):
    folder=report_root(folder);folder.mkdir(parents=True,exist_ok=True)
    (folder/'experimental_v152_review.json').write_text(json.dumps(report,ensure_ascii=False,indent=2)+'\n',encoding='utf-8')
    with (folder/'experimental_v152_summary.csv').open('w',encoding='utf-8-sig',newline='') as f:
        w=csv.writer(f);w.writerow(['source_rva','name','old_best','method','leader','runner','leader_score','runner_score','status','covered','total','gap'])
        for x in report['comparison']:
            for y in x['method_results']:
                w.writerow([x['source_rva'],';'.join(x['names']),x['previous_best_rva'],y['method'],
                    y['leader_rva'],y['runner_up_rva'],y['leader_score'],y['runner_up_score'],
                    y['status'],y['covered_candidates'],y['candidate_count'],y['score_gap']])
    for method,groups in report['method_reports'].items():
        with (folder/f'experimental_v152_{method}.csv').open('w',encoding='utf-8-sig',newline='') as f:
            w=csv.writer(f);w.writerow(['source_rva','target_rva','status','score','evidence_json','auto_approved'])
            for g in groups:
                for row in g['rows']:
                    w.writerow([g['source_rva'],row['target_rva'],row['status'],row['score'],
                        json.dumps(row['observation'],ensure_ascii=False,sort_keys=True),False])


def run(folder,features_dir=None):
    doc=build_report(folder,features_dir)
    dest=report_root(folder)/'experimental_v152'
    write_reports(dest,doc)
    return {'result_folder':str(dest),'summary':doc['summary']}
