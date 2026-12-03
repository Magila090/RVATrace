"""v0.10.0 local RVA alignment diagnostics.

Read-only: VT 1:1 anchors -> local offset estimates -> review of *all* union
candidates. Never rewrites TOML, never declares function equivalence proven.
VT holdout reports internal reproducibility, not independently verified accuracy.
"""
from app.core.analysis_control import measured
from bisect import bisect_left
from collections import Counter, defaultdict
import csv
import hashlib
import json
from pathlib import Path
from app.reports.report_layout import report_root

from app.analysis.deep_cfg import normalized_rva
from app.ghidra.vt_bridge import load_vt_csv
from app.core.cache_engine import atomic_json, sha256

SCHEMA = 'dll_analyzer_local_rva_v1'
ANCHOR_METHODS = {'Exact Function Bytes Match', 'Exact Function Instructions Match'}
RADII = (0x1000, 0x4000, 0x10000, 0x20000, 0x80000, 0x200000)
MIN_SUPPORT = 8
MIN_EACH_SIDE = 2
MAX_SOURCE_RVAS = 500000


def hx(v):
    return ('-0x%X' % -v) if v < 0 else ('+0x%X' % v)


def rv(v):
    n = normalized_rva(v)
    if n is None:
        raise ValueError('Bad RVA: {}'.format(v))
    return int(n, 16)


def make_anchors(mappings, excluded=()):
    """Strict cross-correlator one-to-one, with *source* and *target* uniqueness.

    In particular, an instructions match inconsistent with a byte match is not
    silently allowed to support either one. Mnemonic-only is not an anchor.
    """
    banned = {rv(x) for x in excluded}
    forward = defaultdict(set)
    reverse = defaultdict(set)
    tiers = defaultdict(set)
    for source, targets in mappings.items():
        for target, methods in targets.items():
            active = set(methods) & ANCHOR_METHODS
            if not active:
                continue
            s, t = int(source), int(target)
            forward[s].add(t)
            reverse[t].add(s)
            tiers[(s,t)].update(active)
    anchors=[]
    rejected={'excluded_interior': 0, 'source_conflict': 0, 'target_conflict': 0}
    for s, targets in forward.items():
        if s in banned:
            rejected['excluded_interior'] += 1
            continue
        if len(targets)!=1:
            rejected['source_conflict'] += 1
            continue
        t=next(iter(targets))
        if len(reverse[t]) != 1:
            rejected['target_conflict'] += 1
            continue
        methods=tiers[(s,t)]
        anchors.append({'source':s,'target':t,'delta':t-s,
                        'tier':'BYTES' if 'Exact Function Bytes Match' in methods else 'INSTRUCTIONS'})
    anchors.sort(key=lambda a:a['source'])
    if len(anchors)>MAX_SOURCE_RVAS:
        raise ValueError('Too many RVA anchors')
    return anchors,rejected


class AlignmentModel:
    def __init__(self, anchors):
        self.anchors=sorted(anchors,key=lambda a:a['source'])
        self.starts=[a['source'] for a in self.anchors]
        self.offsets=[a['delta'] for a in self.anchors]

    def predict(self, source):
        """Predict without crossing a VT offset change or reusing the source pair.

        v0.10.0 stopped at eight nearby anchors, frequently before collecting
        the second anchor on the other side. We instead expand *both* sides
        within their contiguous offset runs. A nearest-neighbor disagreement
        is a boundary, never overridden by the farther-away majority.
        """
        source = int(source)
        pivot = bisect_left(self.starts, source)
        left_idx = pivot - 1
        right_idx = pivot
        if right_idx < len(self.starts) and self.starts[right_idx] == source:
            right_idx += 1
        if left_idx < 0 and right_idx >= len(self.starts):
            return self._no_prediction()
        nearest_left = self.anchors[left_idx] if left_idx >= 0 else None
        nearest_right = self.anchors[right_idx] if right_idx < len(self.starts) else None
        if nearest_left and nearest_right and nearest_left['delta'] != nearest_right['delta']:
            return {
                **self._no_prediction(), 'status': 'OFFSET_BOUNDARY',
                'nearest_left': '0x%X' % nearest_left['source'],
                'nearest_right': '0x%X' % nearest_right['source'],
                'nearest_left_delta': hx(nearest_left['delta']),
                'nearest_right_delta': hx(nearest_right['delta']),
                'offset_variants': 2, 'boundary_detected': True,
            }
        mode = nearest_left['delta'] if nearest_left else nearest_right['delta']
        MAX_DISTANCE = 0x200000
        MAX_SIDE = 64
        before, after = [], []
        boundary_left = boundary_right = None
        i = left_idx
        while i >= 0 and len(before) < MAX_SIDE:
            a = self.anchors[i]
            if a['delta'] != mode:
                boundary_left = a['source']
                break
            if source - a['source'] > MAX_DISTANCE:
                break
            before.append(a)
            i -= 1
        i = right_idx
        while i < len(self.starts) and len(after) < MAX_SIDE:
            a = self.anchors[i]
            if a['delta'] != mode:
                boundary_right = a['source']
                break
            if a['source'] - source > MAX_DISTANCE:
                break
            after.append(a)
            i += 1
        # Minimal balanced neighborhood; avoid scoring remote anchors when a
        # much closer set already has enough evidence on both sides.
        considered = sorted(before + after, key=lambda a: (abs(a['source']-source), a['source']))
        chosen = []
        count_left = count_right = 0
        for a in considered:
            chosen.append(a)
            count_left += a['source'] < source
            count_right += a['source'] > source
            if (len(chosen) >= MIN_SUPPORT and count_left >= MIN_EACH_SIDE
                    and count_right >= MIN_EACH_SIDE):
                break
        sufficient = (len(chosen) >= MIN_SUPPORT and count_left >= MIN_EACH_SIDE
                      and count_right >= MIN_EACH_SIDE)
        bracket = bool(nearest_left and nearest_right and
                       nearest_left['delta'] == mode == nearest_right['delta'])
        if sufficient and bracket:
            status = 'TWO_SIDED_STABLE'
        elif not nearest_left or not nearest_right:
            status = 'ONE_SIDED'
        elif count_left < MIN_EACH_SIDE or count_right < MIN_EACH_SIDE:
            status = 'SPARSE_SIDE_ANCHORS'
        else:
            status = 'SPARSE_ANCHORS'
        chosen_left = [a for a in chosen if a['source'] < source]
        chosen_right = [a for a in chosen if a['source'] > source]
        maximum_distance = max((abs(a['source']-source) for a in chosen), default=0)
        return {
            'status': status,
            'radius_hex': '0x%X' % maximum_distance,
            'expected_rva': '0x%X' % (source+mode) if source+mode >= 0 else None,
            'mode_delta': hx(mode), 'mode_delta_int': mode,
            'support': len(chosen), 'total': len(chosen),
            'left_anchors': len(chosen_left), 'right_anchors': len(chosen_right),
            'mode_fraction': 1.0, 'nearest_left': '0x%X'%nearest_left['source'] if nearest_left else None,
            'nearest_left_delta': hx(nearest_left['delta']) if nearest_left else None,
            'nearest_right': '0x%X'%nearest_right['source'] if nearest_right else None,
            'nearest_right_delta': hx(nearest_right['delta']) if nearest_right else None,
            'bracketed': bracket, 'offset_variants': 1,
            'boundary_left_rva': '0x%X'%boundary_left if boundary_left is not None else None,
            'boundary_right_rva': '0x%X'%boundary_right if boundary_right is not None else None,
            'boundary_detected': bool(boundary_left is not None or boundary_right is not None),
            'search_policy': 'balanced_contiguous_offset_run_no_crossing',
        }

    @staticmethod
    def _no_prediction():
        return {'status': 'NO_ANCHORS','radius_hex': None,
                'expected_rva': None,'mode_delta': None,'mode_delta_int': None,
                'support': 0,'total': 0, 'left_anchors': 0,'right_anchors': 0,
                'mode_fraction': None,'nearest_left': None,'nearest_right': None,
                'bracketed': False,'offset_variants': 0}


def build_segments(anchors, min_run=4):
    runs=[]
    if not anchors:
        return runs
    start=last=anchors[0]
    count=0; byte_count=0
    for a in anchors+[{'source':None,'delta':None}]:
        if a['delta']!=start['delta']:
            if count>=min_run:
                runs.append({'first_source_rva':'0x%X'%start['source'],
                             'last_source_rva':'0x%X'%last['source'],
                             'delta':hx(start['delta']), 'anchor_count':count,
                             'byte_anchors':byte_count})
            if a['source'] is None:
                break
            start=a;count=0;byte_count=0
        last=a;count+=1
        byte_count+=int(a.get('tier')=='BYTES')
    return runs


def analyze_matching(matching,anchors,manual_hints=None):
    hints=manual_hints or {}
    model=AlignmentModel(anchors)
    items=[]
    reasons=Counter(); total=0; improved=0; original=0
    for item in measured(matching.get('items',[]), 'Локальные смещения'):
        source=rv(item['reference_rva'])
        section=str(item['section'])
        interior=(hints.get(section)=='INSIDE_FUNCTION' or
                  item.get('location_status') not in (None,'FUNCTION_START'))
        pred=model.predict(source)
        targets=[]; seen=set()
        for rank,c in enumerate(item.get('matching_candidates') or [],1):
            t=rv(c['target_function_rva'])
            if t in seen:continue
            seen.add(t)
            expected=rv(pred['expected_rva']) if pred['expected_rva'] else None
            err=abs(t-expected) if expected is not None else None
            exact=err==0
            targets.append({'target_rva':'0x%X'%t,'matching_rank':c.get('matching_rank',rank),
                            'original_rank':c.get('original_rank'),
                            'sources':c.get('sources',[]),'code_evidence':c.get('code_evidence'),
                            'vt_methods':c.get('vt_methods') or [],
                            'bsim_similarity':c.get('bsim_similarity'),
                            'delta':hx(t-source),
                            'distance_to_expected_bytes':err,
                            'distance_hex':'0x%X'%err if err is not None else None,
                            'position_fit':'EXACT' if exact else
                              ('NEAR_16' if err is not None and err<=16 else
                               'NEAR_256' if err is not None and err<=256 else
                               'OUTSIDE_LOCAL_OFFSET' if err is not None else 'NO_PREDICTION')})
        by_distance=sorted(targets,key=lambda c:(
            c['distance_to_expected_bytes'] if c['distance_to_expected_bytes'] is not None else float('inf'),
            c['matching_rank'] or 10**9))
        strong=pred['status']=='TWO_SIDED_STABLE'
        if interior:
            decision='INTERIOR_NEEDS_INSTRUCTION_ALIGNMENT'
        elif not strong:
            decision='INSUFFICIENT_LOCAL_EVIDENCE'
        elif not by_distance:
            decision='NO_CANDIDATES'
        elif len(by_distance)>1 and by_distance[0]['distance_to_expected_bytes']==by_distance[1]['distance_to_expected_bytes']:
            decision='DISTANCE_TIE'
        elif by_distance[0]['distance_to_expected_bytes'] is not None and by_distance[0]['distance_to_expected_bytes']<=16:
            decision='LOCAL_PREFERRED_REVIEW'
        else:
            decision='NO_CANDIDATE_NEAR_PREDICTION'
        local_top=by_distance[0]['target_rva'] if decision=='LOCAL_PREFERRED_REVIEW' else None
        baseline=item.get('matching_top_rva')
        if local_top and baseline and local_top!=baseline:improved+=1
        if local_top and baseline and local_top==baseline:original+=1
        reasons[decision]+=1;total+=len(targets)
        items.append({'section':section,'name':item.get('name'),'reference_rva':'0x%X'%source,
                      'location_status':item.get('location_status'),'interior_hint':interior,
                      'baseline_top':baseline,'local_top_review':local_top,
                      'baseline_agrees':bool(local_top and local_top==baseline),
                      'decision':decision,'local_prediction':pred,
                      'candidate_count':len(targets),'candidates':targets,
                      'local_order':[x['target_rva'] for x in by_distance]})
    return {'schema':SCHEMA,'policy':'diagnostic_only_local_shift_not_proof_no_toml_writes',
            'anchor_count':len(anchors),'summary':{'entries':len(items),'candidates':total,
              'decision_counts':dict(reasons),'preferred_same_as_baseline':original,
              'preferred_differs_from_baseline':improved},
            'items':items,
            'warning':'VT pairs are provisional; address locality is not proof of semantic identity.'}


def vt_holdout_diagnostics(anchors):
    """Deterministic disjoint 10% split; do NOT label as independent accuracy."""
    train=[];test=[]
    for a in anchors:
        bucket=int(hashlib.sha256(('vt-holdout-v1:%X'%a['source']).encode()).hexdigest()[:8],16)%10
        (test if bucket==0 else train).append(a)
    model=AlignmentModel(train)
    statuses=Counter(); strong=0; exact=0; within16=0; errs=[]
    for a in test:
        p=model.predict(a['source'])
        statuses[p['status']]+=1
        if p['status']=='TWO_SIDED_STABLE':
            strong+=1
            if p['expected_rva']:
                err=abs(rv(p['expected_rva'])-a['target'])
                errs.append(err)
                exact+=int(err==0)
                within16+=int(err<=16)
    return {'kind':'INTERNAL_VT_HOLDOUT_NOT_INDEPENDENT_GROUND_TRUTH',
            'train_pairs':len(train),'test_pairs':len(test),
            'strong_predictions':strong,'exact_strong_predictions':exact,
            'within_16_bytes_strong':within16,
            'strong_exact_fraction':round(exact/strong,6) if strong else None,
            'strong_coverage_fraction':round(strong/len(test),6) if test else None,
            'status_counts':dict(statuses),
            'warning':'Withheld VT pairs are reference hypotheses, not independently verified function matches.'}


def _write_csv(path,fields,rows):
    with Path(path).open('w',encoding='utf-8-sig',newline='') as fp:
        w=csv.DictWriter(fp,fieldnames=fields,extrasaction='ignore')
        w.writeheader();w.writerows(rows)


def run_local_review(matching, vt_file, output_dir, source_md5, target_md5,
                     location_hints=None,known_sha256=None,target_sha256=None,
                     progress=print):
    if not vt_file:
        return {'status':'skipped','reason':'No VT CSV supplied'}
    if not matching or not isinstance(matching.get('items'),list):
        raise ValueError('matching_review.json missing items')
    output=report_root(output_dir);output.mkdir(parents=True,exist_ok=True)
    mp,vt_summary=load_vt_csv(vt_file,source_md5,target_md5)
    hints=location_hints or {}
    excluded=set()
    for item in matching['items']:
        if (hints.get(str(item['section']))=='INSIDE_FUNCTION' or
                item.get('location_status') not in (None,'FUNCTION_START')):
            excluded.add(rv(item['reference_rva']))
    anchors, rejected=make_anchors(mp,excluded)
    model_data=analyze_matching(matching,anchors,hints)
    model_data['pair_identity']={'known_sha256':known_sha256,
                                 'target_sha256':target_sha256,
                                 'vt_csv_sha256':sha256(vt_file)}
    model_data['anchor_filter']={'rejected':rejected,'manual_interior_rvas':['0x%X'%v for v in sorted(excluded)],
                                 'method_policy':'strict_1_to_1_bytes_or_instructions_no_mnemonic_only'}
    holdout=vt_holdout_diagnostics(anchors)
    model_data['vt_holdout']=holdout
    atomic_json(output/'local_alignment_review.json',model_data)
    segments=build_segments(anchors)
    atomic_json(output/'local_alignment_map.json',{
        'schema':SCHEMA,'pair_identity':model_data['pair_identity'],
        'anchor_count':len(anchors),'segments':segments,'vt_holdout':holdout,
        'warning':'Segments are inferred from provisional VT anchors.'})
    summary=[]; candidates=[]
    for item in model_data['items']:
        pred=item['local_prediction']
        summary.append({'section':item['section'],'name':item['name'],
             'source_rva':item['reference_rva'],'baseline_top':item['baseline_top'],
             'local_top_review':item['local_top_review'],
             'decision':item['decision'],'prediction_status':pred['status'],
             'expected_rva':pred['expected_rva'],'local_delta':pred['mode_delta'],
             'anchors_agree':pred['support'],'anchors_total':pred['total'],
             'left_anchors':pred['left_anchors'],'right_anchors':pred['right_anchors'],
             'radius':pred['radius_hex'],'candidate_count':item['candidate_count'],
             'interior_hint':item['interior_hint']})
        for c in item['candidates']:
            candidates.append({'section':item['section'],'name':item['name'],
                'source_rva':item['reference_rva'],'predicted_rva':pred['expected_rva'],
                'prediction_status':pred['status'],'review_decision':item['decision'],**c})
    files=['local_alignment_review.json','local_alignment_map.json',
           'local_alignment_summary.csv','local_alignment_candidates.csv']
    _write_csv(output/files[2],['section','name','source_rva','baseline_top',
        'local_top_review','decision','prediction_status','expected_rva',
        'local_delta','anchors_agree','anchors_total','left_anchors','right_anchors',
        'radius','candidate_count','interior_hint'],summary)
    _write_csv(output/files[3],['section','name','source_rva','target_rva',
        'predicted_rva','prediction_status','review_decision','matching_rank',
        'original_rank','delta','distance_to_expected_bytes','distance_hex',
        'position_fit','sources','code_evidence','vt_methods','bsim_similarity'],
        [{**row,'sources':';'.join(row['sources']),'vt_methods':';'.join(row['vt_methods'])}
         for row in candidates])
    progress('Local RVA: {} опор, {} функций, {} кандидатов, {} сильных локальных прогнозов.'.format(
        len(anchors),len(summary),len(candidates),
        sum(i['local_prediction']['status']=='TWO_SIDED_STABLE' for i in model_data['items'])))
    return {'status':'ok','schema':SCHEMA,'anchor_count':len(anchors),
            'decision_counts':model_data['summary']['decision_counts'],
            'preferred_differs_from_baseline':model_data['summary']['preferred_differs_from_baseline'],
            'internal_vt_holdout':holdout,'files':files}
