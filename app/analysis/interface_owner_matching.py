"""v0.15.3: ownership-oriented interface slot disambiguation + exact argument discrepancy audit.

Independent of original matching decisions. This is static evidence, not ABI proof.
Works offline on verified v0.15.2 data, with optional fresh v0.15.3 Ghidra
owner-reference windows. Never changes TOML or older reports.
"""
from __future__ import annotations
import collections
import csv
from difflib import SequenceMatcher
import json
from pathlib import Path
from app.reports.report_layout import report_root
from app.analysis.multi_method_recovery import load_snapshot, verified_vt, hx, rva
from app.ghidra.deep_dataflow_export import load_saved as load_v152
from app.analysis.deep_dataflow_matching import canonical_args, operation_specific_pcode

SCHEMA='dll_analyzer_experimental_v153_v1'
PROBES={0x61F6F0:'FileExists',0x72C7A0:'BUpdateAppOwnershipTicket',
        0x82C680:'IsUserSubscribedAppInTicket'}


def windows_by_entry(item):
    return item.get('pointer_slots',[]) if 'pointer_slots' in item else item.get('pointer_windows',[])


def distinct_anchor_pairs(old_window,new_window,vt):
    """Use truly unique old mapped neighbors as anchors; exclude repeated fillers.

    A differently centered window in the SAME table can match after shifting,
    but cannot be a same-index match. These are reported as separate facts.
    """
    src={int(c['delta']):rva(c['target_rva']) for c in old_window.get('neighbors',[])}
    dst={int(c['delta']):rva(c['target_rva']) for c in new_window.get('neighbors',[])}
    source_count=collections.Counter(src.values())
    mapped=collections.defaultdict(list)
    for delta,addr in src.items():
        if addr is not None and addr in vt and source_count[addr]==1:
            mapped[vt[addr]].append(delta)
    # If two distinct source functions map to a shared target, it is not a unique anchor.
    unique={d:target for target,ds in mapped.items() if len(ds)==1 for d in ds}
    exact=[d for d,target in unique.items() if dst.get(d)==target]
    offsets=collections.Counter()
    for d,target in unique.items():
        for target_delta,target_rva in dst.items():
            if target_rva==target:offsets[target_delta-d]+=1
    nonzero=[(n,off) for off,n in offsets.items() if off!=0]
    best_shift=max(nonzero,default=(0,None),key=lambda x:(x[0],-abs(x[1])))
    contradictions=[d for d,t in unique.items() if d in dst and dst[d]!=t]
    return {'usable_unique_anchors':len(unique),'exact_slot_anchors':len(exact),
        'exact_deltas':exact[:64],'same_delta_conflicts':len(contradictions),
        'wrong_slot_best_shift':best_shift[1],
        'wrong_slot_shifted_anchors':best_shift[0],
        'repeated_source_mapped_entries':sum(n for addr,n in source_count.items() if addr in vt and n>1),
        'competing_shift_counts':len(offsets)}


def _owner_anchor(old_win,new_win,vt):
    """Owner refs are observed code references to nearby table *addresses*.

    Map owner functions via exact reciprocal VT. Address-to-table may refer to
    a subobject or middle of a larger array; agreement is suggestive only.
    """
    a=old_win.get('owner_code_refs',[]);b=new_win.get('owner_code_refs',[])
    mapped=collections.defaultdict(set)
    for ref in a:
        o=rva(ref.get('owner_rva'))
        if o in vt:mapped[vt[o]].add(int(ref['delta']))
    observed=collections.defaultdict(set)
    for ref in b:
        o=rva(ref.get('owner_rva'))
        if o is not None:observed[o].add(int(ref['delta']))
    owners=set(mapped)&set(observed)
    # Exact reference position is meaningful; same caller in different table
    # is not sufficient. Count each distinct owner function only once.
    exact=[hx(i) for i in sorted(owners) if mapped[i]&observed[i]]
    near=[hx(i) for i in sorted(owners) if not (mapped[i]&observed[i])]
    return {'mapped_source_owner_count':len(mapped),'matching_owner_count':len(owners),
        'same_slot_owner_count':len(exact),'same_slot_owner_rvas':exact[:20],
        'different_offset_owner_rvas':near[:20],
        'source_owner_ref_truncated':bool(old_win.get('owner_refs_truncated')),
        'target_owner_ref_truncated':bool(new_win.get('owner_refs_truncated'))}


def examine_interface(source,candidate,vt):
    if source is None or candidate is None:return None,'NO_SOURCE_OR_TARGET_FEATURES'
    sw=windows_by_entry(source);tw=windows_by_entry(candidate)
    if not sw or not tw:return None,'NO_POINTER_WINDOW'
    combos=[]
    for old in sw:
        for new in tw:
            p=distinct_anchor_pairs(old,new,vt)
            p['source_slot_rva']=old['slot_rva'];p['target_slot_rva']=new['slot_rva']
            if 'owner_code_refs' in old and 'owner_code_refs' in new:
                p['owner_evidence']=_owner_anchor(old,new,vt)
            combos.append(p)
    # Higher exact-slot distinct anchors always beats shifted/wrong-slot matching.
    best=max(combos,key=lambda x:(x['exact_slot_anchors'],
        (x.get('owner_evidence') or {}).get('same_slot_owner_count',0),
        -x['same_delta_conflicts'],x['wrong_slot_shifted_anchors']))
    status=('DISTINCT_EXACT_SLOT_CONTEXT' if best['exact_slot_anchors']>=5 else
            'SOME_EXACT_SLOT_CONTEXT' if best['exact_slot_anchors']>=2 else
            'REPEATED_OR_INSUFFICIENT_ANCHORS')
    return best,status


def _call_alignment(source,target,vt):
    if not source or not target:return {'status':'MISSING_EXPORT','matched':0,'conflicts':[]}
    if source.get('truncated') or target.get('truncated') or not source.get('dataflow_complete') or not target.get('dataflow_complete'):
        return {'status':'INCOMPLETE_DATAFLOW','matched':0,'conflicts':[]}
    old=[(vt[rva(c['callee_rva'])],c) for c in source.get('call_argument_sources',[])
         if rva(c.get('callee_rva')) in vt]
    new=[(rva(c.get('callee_rva')),c) for c in target.get('call_argument_sources',[])
         if rva(c.get('callee_rva')) is not None]
    sm=SequenceMatcher(None,[x[0] for x in old],[x[0] for x in new],autojunk=False)
    examples=[];matched=informative=exact=disagree=0
    for block in sm.get_matching_blocks():
        for offset in range(block.size):
            callee,a=old[block.a+offset];_,b=new[block.b+offset]
            matched+=1;left,right=canonical_args(a),canonical_args(b)
            interesting=any(left[i] or right[i] for i in range(4))
            if interesting:
                informative+=1
                if left==right:exact+=1
                else:
                    disagree+=1
                    examples.append({'old_site':a['site_rva'],'target_site':b['site_rva'],
                        'callee_rva':hx(callee), 'old_offset':a['offset'],'target_offset':b['offset'],
                        'old_args':left,'target_args':right,
                        'different_registers':[reg for j,reg in enumerate(('RCX','RDX','R8','R9')) if left[j]!=right[j]]})
    return {'status':'OBSERVED' if matched else 'NO_MAPPED_CALLER_PAIRS',
        'source_vt_mapped_calls':len(old),'matched':matched,
        'unmapped_or_unaligned':len(old)-matched,
        'informative':informative,'exact_profiles':exact,'different_profiles':disagree,
        'conflicts':examples}


def _fill_incomplete_count(group,source,target):
    if not source or not target:return 'NO_FEATURES'
    obs,reason=operation_specific_pcode(source,target)
    return reason if obs is None else 'OBSERVED'


def build_report(folder,features_dir=None):
    root=report_root(folder);snap=load_snapshot(root);pair=snap['pair']
    vt=verified_vt(snap['vt_path'])
    old_features=load_v152(root/'experimental_v152_data',pair)
    if not old_features['known'] or not old_features['target']:
        raise ValueError('Need complete v0.15.2 SHA-verified experimental_v152_data on both DLLs')
    expected_src={rva(g['source_rva']) for g in snap['groups']}
    expected_dst={rva(c['rva']) for g in snap['groups'] for c in g['candidates']}
    if set(old_features['known'])!=expected_src or set(old_features['target'])!=expected_dst:
        raise ValueError('v0.15.2 candidate coverage mismatch')
    from app.ghidra.interface_owner_export import load_saved
    owners=load_saved(Path(features_dir or root/'experimental_v153_data'),pair)
    has_owner=bool(owners['known'] and owners['target'])
    if bool(owners['known'])!=bool(owners['target']):
        raise ValueError('Only one binary has v0.15.3 ownership export')
    if has_owner:
        needed_old=set(PROBES)&expected_src
        needed_new={rva(c['rva']) for g in snap['groups'] if rva(g['source_rva']) in needed_old for c in g['candidates']}
        if set(owners['known'])!=needed_old or set(owners['target'])!=needed_new:
            raise ValueError('Missing selected v0.15.3 owner export candidate; cannot compare incomplete alternatives')
    group_rows=[];table_rows=[];call_rows=[];pcode_rows=[];shifted_rivals=[]
    for group in snap['groups']:
        src=rva(group['source_rva']);name=','.join(group['names']);s=old_features['known'][src]
        checks=[]
        for candidate in group['candidates']:
            target=rva(candidate['rva']);t=old_features['target'][target]
            calls=_call_alignment(s,t,vt)
            for mismatch in calls['conflicts']:
                call_rows.append({'source_rva':hx(src),'name':name,'target_rva':hx(target),**mismatch})
            pcode_rows.append({'source_rva':hx(src),'name':name,'target_rva':hx(target),
                'pcode_status':_fill_incomplete_count(group,s,t),
                'source_flow_events':s.get('deep_flow',{}).get('total'),
                'target_flow_events':t.get('deep_flow',{}).get('total')})
            if src in PROBES:
                a=(owners['known'][src] if has_owner else s)
                b=(owners['target'][target] if has_owner else t)
                table,status=examine_interface(a,b,vt)
                table_rows.append({'source_rva':hx(src),'name':name,'target_rva':hx(target),
                    'table_status':status,'owner_export_present':has_owner,
                    **(table or {})})
                if (table and table['exact_slot_anchors']==0 and
                    table['wrong_slot_shifted_anchors']>=4 and
                    table['wrong_slot_best_shift'] not in (0,None)):
                    shifted_rivals.append({'source_rva':hx(src),'name':name,
                        'target_rva':hx(target),'shifted_anchor_count':table['wrong_slot_shifted_anchors'],
                        'slot_shift':table['wrong_slot_best_shift'],
                        'source_slot_rva':table['source_slot_rva'],'target_slot_rva':table['target_slot_rva']})
            checks.append({'target_rva':hx(target),'calls':{k:v for k,v in calls.items() if k!='conflicts'},
                           'pcode_status':pcode_rows[-1]['pcode_status']})
        candidates=[x for x in table_rows if rva(x['source_rva'])==src]
        best=sorted([x for x in candidates if x.get('exact_slot_anchors') is not None],
            key=lambda x:(-x['exact_slot_anchors'],rva(x['target_rva'])))
        leading=best[0] if best else None
        other=best[1] if len(best)>1 else None
        # An exact slot with 17 anchors is useful even if other candidates
        # have no windows: the absence of windows is NEVER a negative test.
        group_rows.append({'source_rva':hx(src),'name':name,'old_best_rva':group.get('best_rva'),
            'candidates':len(checks),'interface_covered':len(best),
            'best_interface_rva':leading['target_rva'] if leading else None,
            'exact_slot_anchors':leading['exact_slot_anchors'] if leading else 0,
            'runner_interface_rva':other['target_rva'] if other else None,
            'runner_exact_anchors':other['exact_slot_anchors'] if other else 0,
            'shifted_wrong_slot_candidates':sum(x['source_rva']==hx(src) for x in shifted_rivals),
            'interface_status':('POSITIONAL_LEAD_NEEDS_OWNER_VERIFICATION' if leading and
                leading['exact_slot_anchors']>=5 and len(best)<len(checks) else
                'POSITIONAL_LEAD_WITH_FULL_WINDOW_COVERAGE' if leading and
                leading['exact_slot_anchors']>=5 and len(best)==len(checks) else
                'NO_DISTINCT_INTERFACES'),
            'method_details':checks})
    summary={'groups':len(group_rows),'candidate_pairs':sum(g['candidates'] for g in group_rows),
        'owner_ghidra_export_present':has_owner,'owner_covered_pairs':sum(x['owner_export_present'] and x.get('exact_slot_anchors') is not None for x in table_rows),
        'table_probed_pairs':len(table_rows),
        'distinct_slot_leads':sum(g['exact_slot_anchors']>=5 for g in group_rows),
        'shifted_wrong_slot_alternatives':len(shifted_rivals),
        'call_argument_conflict_pairs':len({(r['source_rva'],r['target_rva']) for r in call_rows}),
        'pcode_unobserved_pairs':sum(r['pcode_status']!='OBSERVED' for r in pcode_rows),
        'auto_approved_rvas':0}
    return {'schema':SCHEMA,'pair_identity':pair,'summary':summary,'groups':group_rows,
        'table_candidates':table_rows,'shifted_wrong_slot_alternatives':shifted_rivals,
        'call_arg_discrepancies':call_rows,'pcode_coverage':pcode_rows,
        'warning':'Data-derived structural observations only. VT anchors and table slot ownership may correlate; no external ground truth. Missing Ghidra references are not negative evidence. No TOML edits.'}


def write_report(folder,doc):
    p=report_root(folder)/'experimental_v153';p.mkdir(parents=True,exist_ok=True)
    (p/'experimental_v153_review.json').write_text(json.dumps(doc,ensure_ascii=False,indent=2)+'\n',encoding='utf-8')
    def csv_report(name,rows,fields):
        with (p/name).open('w',encoding='utf-8-sig',newline='') as f:
            writer=csv.DictWriter(f,fieldnames=fields,extrasaction='ignore');writer.writeheader()
            for row in rows:
                output=dict(row)
                for key,value in output.items():
                    if isinstance(value,(dict,list,tuple)):output[key]=json.dumps(value,ensure_ascii=False)
                writer.writerow(output)
    csv_report('experimental_v153_summary.csv',doc['groups'],
        ['source_rva','name','old_best_rva','candidates','interface_covered','best_interface_rva','exact_slot_anchors','runner_interface_rva','runner_exact_anchors','shifted_wrong_slot_candidates','interface_status'])
    csv_report('experimental_v153_interface_candidates.csv',doc['table_candidates'],
        ['source_rva','name','target_rva','table_status','owner_export_present','exact_slot_anchors','usable_unique_anchors','same_delta_conflicts','wrong_slot_best_shift','wrong_slot_shifted_anchors','repeated_source_mapped_entries','source_slot_rva','target_slot_rva','owner_evidence'])
    csv_report('experimental_v153_shifted_slot_rivals.csv',doc['shifted_wrong_slot_alternatives'],
        ['source_rva','name','target_rva','shifted_anchor_count','slot_shift','source_slot_rva','target_slot_rva'])
    csv_report('experimental_v153_call_arg_discrepancies.csv',doc['call_arg_discrepancies'],
        ['source_rva','name','target_rva','callee_rva','old_site','target_site','old_offset','target_offset','different_registers','old_args','target_args'])
    csv_report('experimental_v153_pcode_coverage.csv',doc['pcode_coverage'],
        ['source_rva','name','target_rva','pcode_status','source_flow_events','target_flow_events'])
    return str(p)


def run(folder,features_dir=None):
    doc=build_report(folder,features_dir)
    out=write_report(folder,doc)
    return {**doc['summary'],'report_dir':out,'report_path':str(report_root(out)/'experimental_v153_review.json')}
