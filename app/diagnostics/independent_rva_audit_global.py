"""Module 5: all-46 global RVA consistency audit. No inferred correctness."""
from __future__ import annotations
from collections import Counter, defaultdict
from app.analysis.multi_method_recovery import hx,rva,csv_rows
from app.diagnostics.independent_rva_audit_common import response


def check_consistency(preview, references, group_candidates):
    """Pure helper: detect malformed mappings and collisions without guessing."""
    issues=[]
    refs=defaultdict(set)
    for x in references:
        old=rva(x.get('reference_rva'))
        if old is not None:refs[old].add(x.get('name','?'))
    fusion=defaultdict(list)
    target_map=defaultdict(set)
    for item in preview:
        old,new=rva(item.get('source_rva')),rva(item.get('candidate_rva'))
        if old is None or new is None:
            issues.append({'type':'INVALID_MAPPING','entry':item})
            continue
        fusion[old].append(item)
        target_map[new].add(old)
        if old in group_candidates and new not in group_candidates[old]:
            issues.append({'type':'PENDING_SELECTED_OUTSIDE_CANDIDATE_SET',
                           'source_rva':hx(old),'target_rva':hx(new)})
    for src,items in fusion.items():
        if len(items)>1:
            issues.append({'type':'SOURCE_DUPLICATED_IN_FUSION','source_rva':hx(src),'count':len(items)})
    # An alias within source reference is legitimate and must not be flagged.
    collisions=[{'target_rva':hx(target),'source_rvas':[hx(x) for x in sorted(sources)]}
                for target,sources in target_map.items() if len(sources)>1]
    for item in collisions:
        issues.append({'type':'TARGET_RVA_COLLISION','target_rva':item['target_rva'],
                       'source_rvas':item['source_rvas']})
    old_sources=set(refs)
    not_mapped=sorted(old_sources-set(fusion))
    for src in not_mapped:
        issues.append({'type':'NOT_IN_46_MAPPING_PREVIEW','source_rva':hx(src),
                       'names':sorted(refs[src]),'cause':'UNKNOWN_NOT_AUTOMATICALLY_BAD'})
    for src in sorted(set(fusion)-old_sources):
        issues.append({'type':'UNKNOWN_SOURCE_IN_PREVIEW','source_rva':hx(src)})
    return {'reference_entries':len(references),'reference_unique_rvas':len(refs),
       'legitimate_source_aliases':{hx(k):sorted(v) for k,v in refs.items() if len(v)>1},
       'mapping_entries':len(preview),'mapping_unique_sources':len(fusion),
       'target_collisions':collisions,
       'missing_source_rvas':[hx(x) for x in not_mapped],
       'all_pending_present':set(group_candidates)<=set(fusion),
       'issues':issues,
       'preview_status_counts':dict(Counter(item.get('status','?') for item in preview))}


def run(ctx):
    preview=csv_rows(ctx['root']/'strategy_fusion_all_46_preview.csv')
    refs=csv_rows(ctx['root']/'review_summary.csv')
    if not preview or not refs:
        return response('global','INSUFFICIENT_DATA',warnings=['Need strategy_fusion_all_46_preview.csv and review_summary.csv'])
    result=check_consistency(preview,refs,ctx['candidates'])
    results=[]
    for item in preview:
        src=rva(item['source_rva']);target=rva(item['candidate_rva'])
        results.append({'source_rva':hx(src),'names':item['names'],'target_rva':hx(target),
            'preview_status':item.get('status'),'is_pending_group':src in ctx['candidates'],
            'in_current_candidate_set':target in ctx['candidates'][src] if src in ctx['candidates'] else None,
            'review_only':True})
    # Preview can be incomplete by design (Dispatch); that is informational,
    # not a reason to report 46 incorrect mapped functions.
    critical=[x for x in result['issues'] if x['type'] in ('TARGET_RVA_COLLISION','INVALID_MAPPING',
                'SOURCE_DUPLICATED_IN_FUSION','UNKNOWN_SOURCE_IN_PREVIEW',
                'PENDING_SELECTED_OUTSIDE_CANDIDATE_SET')]
    status=('AMBIGUOUS' if critical else 'STRONG_CANDIDATE' if
            len(preview)==46 and result['all_pending_present'] else 'INSUFFICIENT_DATA')
    return response('global',status,[{'status':status,**result}],results,
       warnings=['Global uniqueness and candidate membership do not prove that any RVA is correct.',
                 'Alias RVAs can be valid; do not flag a source alias as a target collision.',
                 'Missing Dispatch source RVA stays out of scope until its separate analysis.'])
