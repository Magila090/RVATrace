"""v0.10.10: held-out, position-preserving pointer-run analysis (read-only).

Input: completed v0.10.9 HF2 report, including actual observed run pairs and
per-method VT / globally-unique semantic-hash relationships. No new Ghidra job.

Important: a held-out *internal* method set can reveal overfitting, but it is
NOT independent function ground truth. All conclusions are proposals for review.
"""
import csv
import hashlib
import json
from collections import Counter, defaultdict
from pathlib import Path
from app.reports.report_layout import report_root

from app.core.cache_engine import atomic_json
from app.analysis.deep_cfg import normalized_rva

SCHEMA = 1
MIN_TRAIN = 10
MIN_TEST = 4
MIN_TRAIN_VT = 3
MIN_TEST_VT = 1
MIN_TOTAL_SEMANTIC = 12
MIN_TRAIN_MARGIN = 6


def _sort_rva(rva):
    try:
        return int(str(rva), 16)
    except (TypeError, ValueError):
        return 0


def _pair_id(pair):
    return (pair['source_run_start_rva'], pair['target_run_start_rva'],
            pair['source_center_index'], pair['target_center_index'])


def _methods(pair):
    """Return only non-conflicting unique source functions actually aligned.

    A method which has VT and semantic-hash support is counted as ONE method.
    An explicit source->multiple-target conflict is excluded and reported.
    """
    ok = {}
    conflicts = set()
    for detail in pair.get('unique_match_details', []):
        source = normalized_rva(detail.get('source_rva'))
        if not source:
            continue
        methods = detail.get('methods', {})
        if not isinstance(methods, dict):
            continue
        mapped = [m for m in methods.values() if isinstance(m, dict)
                  and normalized_rva(m.get('target_rva'))]
        targets = {normalized_rva(m['target_rva']) for m in mapped}
        if detail.get('conflict') or len(targets) > 1:
            conflicts.add(source)
            continue
        aligned = {kind for kind, m in methods.items()
                   if isinstance(m, dict) and m.get('same_relative') is True}
        if aligned:
            ok[source] = {'target':next(iter(targets)), 'types':sorted(aligned)}
    # Many-to-one mapping is not evidence of a distinct method identity.
    reverse = defaultdict(set)
    for src, value in ok.items():
        reverse[value['target']].add(src)
    collision = {src for sources in reverse.values() if len(sources) > 1 for src in sources}
    conflicts.update(collision)
    for src in conflicts:
        ok.pop(src, None)
    return ok, sorted(conflicts, key=_sort_rva)


def _source_pool(group):
    """A stable split per observed SOURCE run across *all* candidates.

    Splitting is done before candidates are ranked and is independent of target
    candidate order. The pool is deliberately limited to exported matched rows;
    the report never represents absent anchors as failed control observations.
    """
    pools = defaultdict(set)
    for cand in group.get('candidates', []):
        for pair in cand.get('run_comparisons', []):
            run = pair.get('source_run_start_rva')
            for item in pair.get('unique_match_details', []):
                rva = normalized_rva(item.get('source_rva'))
                if run and rva:
                    pools[run].add(rva)
    result = {}
    for run, methods in pools.items():
        ordered = sorted(methods, key=lambda x: (hashlib.sha256((run+'|'+x).encode('ascii')).digest(),x))
        # Stable quarter of all methods. For small tables, do not fabricate a test.
        holdout = set(ordered[::4]) if len(ordered) >= 8 else set()
        result[run] = holdout
    return result


def _classify(methods, holdout):
    train = {s:v for s,v in methods.items() if s not in holdout}
    test = {s:v for s,v in methods.items() if s in holdout}
    def count_type(rows, kind):
        return sum(kind in item['types'] for item in rows.values())
    return {'train_methods':len(train), 'heldout_methods':len(test),
            'train_vt':count_type(train,'vt'), 'heldout_vt':count_type(test,'vt'),
            'train_semantic':count_type(train,'semantic_sha256'),
            'heldout_semantic':count_type(test,'semantic_sha256'),
            'train_byte':count_type(train,'byte_sha256'),
            'heldout_byte':count_type(test,'byte_sha256'),
            'train_source_rvas':sorted(train,key=_sort_rva),
            'heldout_source_rvas':sorted(test,key=_sort_rva)}


def _evaluate_pair(pair, pool):
    aligned, conflicts = _methods(pair)
    truncated_provenance=(pair.get('independent_neighbor_sources',0) > len(pair.get('unique_match_details',[])))
    holdout = pool.get(pair.get('source_run_start_rva'), set())
    stats = _classify(aligned, holdout)
    same_index = pair.get('source_center_index') == pair.get('target_center_index')
    return {'source_run_start_rva':pair['source_run_start_rva'],
            'target_run_start_rva':pair['target_run_start_rva'],
            'source_slots':pair.get('source_slots'), 'target_slots':pair.get('target_slots'),
            'source_center_index':pair.get('source_center_index'),
            'target_center_index':pair.get('target_center_index'),
            'same_center_index':same_index,
            'conflicting_source_methods':conflicts,
            'conflicts':len(conflicts),
            'provenance_truncated':truncated_provenance,
            'exact_owner_support':pair.get('exact_owner_matches_for_run',0),
            'source_method_count_with_matching_report':len(aligned),
            'heldout_is_internal_not_ground_truth':True,
            **stats}


def evaluate_positional(family):
    if family.get('schema') != 1 or not isinstance(family.get('items'), list):
        raise ValueError('Требуется table_family_review.json со схемой 1 (v0.10.9 HF2).')
    pair_ident = family.get('pair_identity')
    if not isinstance(pair_ident,dict) or not all(isinstance(pair_ident.get(k),str) and
            len(pair_ident[k])==64 for k in ('known_sha256','target_sha256')):
        raise ValueError('Нет SHA-256 для проверки пары DLL.')
    entries = []
    status_counts=Counter()
    all_pairs=[]
    global_pools=_source_pool({'candidates':[c for g in family['items'] for c in g.get('candidates',[])]})
    for group in family['items']:
        # Explicitly keep the deferred interior RVA out, even for hand-edited input.
        if any(str(name).lower()=='iclientremotestorage::dispatch'
               for name in group.get('names',[])):
            continue
        source_rva=normalized_rva(group.get('source_rva'))
        if not source_rva:
            raise ValueError('Отсутствует исходный RVA в семейном отчёте.')
        pools=global_pools
        candidates=[]
        n_incomplete=0
        for candidate in group.get('candidates',[]):
            target_rva=normalized_rva(candidate.get('target_rva'))
            if not target_rva:
                continue
            pairs=[_evaluate_pair(p,pools) for p in candidate.get('run_comparisons',[])]
            pairs.sort(key=lambda p:(-p['train_methods'],-p['train_vt'],
                                     -p['heldout_methods'],-p['heldout_vt'],
                                     _sort_rva(p['target_run_start_rva'])))
            if not pairs:
                n_incomplete+=1
            else:
                for p in pairs:
                    all_pairs.append({'source_rva':source_rva,'target_rva':target_rva,
                                      'function':';'.join(group.get('names',[])),**p})
            best=pairs[0] if pairs else None
            candidates.append({'target_rva':target_rva, 'has_complete_run':bool(pairs),
                               'best_pair':best, 'run_pairs':pairs,
                               'alternatives_truncated_for_display':False})
        # Winner selection uses ONLY the pre-partitioned training methods.
        candidates.sort(key=lambda c:(-(c['best_pair'] or {}).get('train_methods',0),
                                      -(c['best_pair'] or {}).get('train_vt',0),
                                      _sort_rva(c['target_rva'])))
        highest=candidates[0] if candidates else None
        runner=candidates[1] if len(candidates)>1 else None
        best=highest.get('best_pair') if highest else None
        runner_train=(runner.get('best_pair') or {}).get('train_methods',0) if runner else 0
        margin=(best['train_methods']-runner_train) if best else 0
        # Assess uniqueness of observed TARGET physical arrays for the source run:
        # one table with several methods must not count as multiple independent tables.
        table_scores=defaultdict(int)
        for c in candidates:
            for p in c['run_pairs']:
                key=(p['source_run_start_rva'],p['target_run_start_rva'])
                table_scores[key]=max(table_scores[key],p['train_methods'])
        source_table=best['source_run_start_rva'] if best else None
        competing_tables=sorted(
            [(t,s) for (srun,t),s in table_scores.items()
             if srun==source_table and t!=best['target_run_start_rva']],
            key=lambda v:(-v[1],_sort_rva(v[0]))) if best else []
        competing_table_score=competing_tables[0][1] if competing_tables else 0
        table_margin=best['train_methods']-competing_table_score if best else 0
        # Leave-one-method-out: each observed training method removed in turn.
        # Never interpret these method-count margins as statistical probabilities.
        if best:
            win_sources=set(best['train_source_rvas'])
            runner_sources=set((runner.get('best_pair') or {}).get('train_source_rvas',[])) if runner else set()
            leave_one_min_margin=min(
                [margin-int(source in win_sources)+int(source in runner_sources)
                 for source in (win_sources|runner_sources)] or [margin])
        else:
            leave_one_min_margin=0
        strong = bool(best and best['same_center_index'] and best['conflicts']==0 and
            not best['provenance_truncated'] and
            best['train_methods']>=MIN_TRAIN and best['heldout_methods']>=MIN_TEST and
            best['train_vt']>=MIN_TRAIN_VT and best['heldout_vt']>=MIN_TEST_VT and
            best['train_semantic']+best['heldout_semantic']>=MIN_TOTAL_SEMANTIC and
            margin>=MIN_TRAIN_MARGIN and table_margin>=MIN_TRAIN_MARGIN and
            leave_one_min_margin>=MIN_TRAIN_MARGIN-1)
        if best and best['provenance_truncated']:
            status='TRUNCATED_METHOD_PROVENANCE'
        elif strong:
            status=('POSITIONAL_LEAD_REVIEW_INCOMPLETE_ALTERNATIVES' if n_incomplete else
                    'POSITIONAL_LEAD_REVIEW')
        elif best and best['conflicts']:
            status='CONFLICTING_METHOD_IDENTITIES'
        elif best and best['train_methods'] and not best['same_center_index']:
            status='INDEX_ALIGNMENT_UNCONFIRMED'
        elif not best or not best['train_methods']:
            status='NO_POSITIONAL_SUPPORT'
        elif margin<MIN_TRAIN_MARGIN:
            status='AMBIGUOUS_POSITIONAL_CANDIDATES'
        else:
            status='INSUFFICIENT_HELDOUT_SUPPORT'
        status_counts[status]+=1
        entries.append({'source_rva':source_rva,'names':group.get('names',[]),
            'status':status,'leader_for_review':highest['target_rva'] if strong else None,
            'best_observed_candidate':highest['target_rva'] if highest else None,
            'candidate_count':len(candidates),'candidate_run_missing':n_incomplete,
            'train_margin_to_second_candidate':margin,
            'table_margin_to_second_observed_table':table_margin,
            'leave_one_out_min_train_margin':leave_one_min_margin,
            'distinct_competing_target_tables':len(competing_tables),
            'best_pair':best,'candidates':candidates,
            'caveat':'Internal heldout anchors come from provisional VT and code hashes; not independent verification.'})
    # Require array identity to be unique also relative to candidates from OTHER
    # groups that point at the same source array (not merely within one group).
    global_table_scores=defaultdict(int)
    for row in all_pairs:
        k=(row['source_run_start_rva'],row['target_run_start_rva'])
        global_table_scores[k]=max(global_table_scores[k],row['train_methods'])
    for e in entries:
        best=e.get('best_pair')
        if not best or not e['leader_for_review']:
            continue
        competing=[score for (srun,trun),score in global_table_scores.items()
                  if srun==best['source_run_start_rva'] and trun!=best['target_run_start_rva']]
        new_margin=best['train_methods']-max(competing,default=0)
        e['table_margin_to_second_observed_table']=new_margin
        if new_margin<MIN_TRAIN_MARGIN:
            status_counts[e['status']]-=1
            e['status']='AMBIGUOUS_SOURCE_TABLE_IDENTITY'
            e['leader_for_review']=None
            status_counts[e['status']]+=1
    # Check for cross-group winner collisions (different source methods selecting same target RVA).
    winners=defaultdict(list)
    for e in entries:
        if e['leader_for_review']:
            winners[e['leader_for_review']].append(e)
    for target, same_target in winners.items():
        if len(same_target)>1:
            for e in same_target:
                status_counts[e['status']]-=1
                e['status']='CROSS_FUNCTION_TARGET_COLLISION'
                e['leader_for_review']=None
                status_counts[e['status']]+=1
    status_counts=Counter(e['status'] for e in entries)
    return {'schema':SCHEMA,'pair_identity':pair_ident,
            'summary':{'groups':len(entries),'candidates':sum(e['candidate_count'] for e in entries),
                       'review_leads':sum(bool(e['leader_for_review']) for e in entries),
                       'decisions':dict(status_counts),
                       'observed_pair_rows':len(all_pairs)},
            'items':entries,'pair_rows_flat':all_pairs,
            'warning':('READ ONLY. Internal heldout methods are correlated with the original VT/hash methods; '
                       'not external ground truth. Incomplete alternatives are not eliminated. '
                       'Observed pointer arrays are not proven C++ interfaces. '
                       'No RVA selection, approval or TOML mutation occurs.')}


def write_positional_report(folder,review):
    path=report_root(folder);path.mkdir(parents=True,exist_ok=True)
    atomic_json(path/'positional_review.json',review)
    with (path/'positional_summary.csv').open('w',encoding='utf-8-sig',newline='') as f:
        w=csv.writer(f)
        w.writerow(['function','source_rva','status','leader_for_review','best_observed_candidate',
                    'candidate_count','incomplete_candidates','train_margin','table_margin',
                    'leave_one_out_min_margin','train_methods','heldout_methods','train_vt','heldout_vt',
                    'train_semantic','heldout_semantic'])
        for e in review['items']:
            b=e['best_pair'] or {}
            w.writerow([';'.join(e['names']),e['source_rva'],e['status'],e['leader_for_review'] or '',
                e['best_observed_candidate'] or '',e['candidate_count'],e['candidate_run_missing'],
                e['train_margin_to_second_candidate'],e['table_margin_to_second_observed_table'],
                e['leave_one_out_min_train_margin'],b.get('train_methods',0),b.get('heldout_methods',0),
                b.get('train_vt',0),b.get('heldout_vt',0),b.get('train_semantic',0),b.get('heldout_semantic',0)])
    with (path/'positional_candidates.csv').open('w',encoding='utf-8-sig',newline='') as f:
        w=csv.writer(f)
        w.writerow(['function','source_rva','target_rva','is_leader_for_review','has_run',
                    'train_methods','heldout_methods','train_vt','heldout_vt','train_semantic',
                    'heldout_semantic','conflicts','source_run','target_run','center_index_match'])
        for e in review['items']:
            for c in e['candidates']:
                b=c['best_pair'] or {}
                w.writerow([';'.join(e['names']),e['source_rva'],c['target_rva'],
                    c['target_rva']==e['leader_for_review'],bool(b),
                    b.get('train_methods',0),b.get('heldout_methods',0),b.get('train_vt',0),
                    b.get('heldout_vt',0),b.get('train_semantic',0),b.get('heldout_semantic',0),
                    b.get('conflicts',0),b.get('source_run_start_rva',''),b.get('target_run_start_rva',''),
                    b.get('same_center_index',False)])
    with (path/'positional_run_pairs.csv').open('w',encoding='utf-8-sig',newline='') as f:
        keys=['function','source_rva','target_rva','source_run_start_rva','target_run_start_rva',
              'source_slots','target_slots','source_center_index','target_center_index',
              'train_methods','heldout_methods','train_vt','heldout_vt',
              'train_semantic','heldout_semantic','train_byte','heldout_byte','conflicts']
        w=csv.DictWriter(f,fieldnames=keys);w.writeheader()
        for row in review['pair_rows_flat']:
            w.writerow({k:row.get(k) for k in keys})
    return {'status':'ok',**review['summary'],'files':['positional_review.json',
            'positional_summary.csv','positional_candidates.csv','positional_run_pairs.csv']}


def run_positional_report(folder, source=None):
    """Recalculate from completed HF2 JSON without Ghidra, including offline mode.

    For in-app runs, only an existing report in the selected output dir is read.
    Do not accept same-named data from a different SHA-256 pair silently.
    """
    path=report_root(folder)
    src=Path(source) if source is not None else path/'table_family_review.json'
    family=json.loads(src.read_text(encoding='utf-8'))
    report=evaluate_positional(family)
    return write_positional_report(path,report)
