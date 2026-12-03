"""v0.10.4: conservative candidates when a uniform local RVA shift is unavailable.

Not an independent proof: VT / BSim and shape are correlated. The diagnostic
reports alternatives and never silently overwrites the existing matcher.
"""
from app.core.analysis_control import measured
import csv
from collections import Counter
from pathlib import Path
from app.reports.report_layout import report_root
from app.core.cache_engine import atomic_json

SCHEMA = 'adaptive_candidates_v1'


def _rv(v):
    return int(v, 16) if isinstance(v, str) else int(v)


def _h(v):
    return '0x%X' % int(v)


def _scores(c, reference, pred):
    t = _rv(c['target_function_rva'])
    s = _rv(reference)
    methods = set(c.get('vt_methods') or [])
    vt = ('Exact Function Bytes Match' in methods or
          'Exact Function Instructions Match' in methods)
    sim = c.get('bsim_similarity')
    bsim = isinstance(sim,(float,int)) and not isinstance(sim,bool) and sim >= .98
    code = c.get('code_evidence')
    code_good = code in ('EXACT_INSTRUCTIONS','SEMANTIC_OPERANDS','NORMALIZED_SHAPE')
    cfg = c.get('cfg_agrees') is True and c.get('abi_hypothesis_differs') is not True
    ctx = c.get('context_anchor_agreements') or 0
    strings = c.get('strings_shared') or 0
    context = ctx > 0 or strings > 0
    expected = []
    if pred.get('expected_rva'):
        expected.append(('LOCAL',_rv(pred['expected_rva'])))
    for field,tag in [('nearest_left_delta','LEFT'),('nearest_right_delta','RIGHT')]:
        value=pred.get(field)
        if value:
            try:expected.append((tag,s+int(value,0)))
            except (ValueError,TypeError):pass
    offsets = [{'branch':tag,'expected_rva':_h(rv),
                'difference':abs(t-rv)} for tag,rv in expected if rv>=0]
    nearest = min((x['difference'] for x in offsets),default=None)
    local = nearest is not None and nearest <= 16
    # Context edges and strings may be correlated with a match, so use them
    # as diagnostics, not independent votes of equal weight.
    score = (4 if vt else 0)+(3 if bsim else 0)+(2 if code_good else 0)+(
             1 if cfg else 0)+(2 if context else 0)+(2 if local else 0)
    return {'rva':_h(t),'score':score,'vt_exact':vt,'bsim_strong':bsim,
            'code_good':code_good,'cfg_agrees':cfg,'context_support':bool(context),
            'context_anchor_agreements':ctx,'strings_shared':strings,
            'fits_offset_hypothesis':local,'distance_to_offset_hypothesis':nearest,
            'offset_hypotheses':offsets,
            'sources':c.get('sources') or [],'bsim_similarity':sim,
            'vt_methods':sorted(methods),
            'warning':(c.get('rank_warnings') or [])}


def evaluate(matching,local):
    mi={str(x['section']):x for x in matching['items']}
    items=[];rows=[]
    for x in measured(local['items'], 'Альтернативные кандидаты'):
        section=str(x['section']); m=mi[section]
        pred=x.get('local_prediction') or {}
        initial=x.get('decision');interior=x.get('interior_hint') is True
        scored=sorted((_scores(c,x['reference_rva'],pred)
            for c in m.get('matching_candidates') or []),
            key=lambda t:(-t['score'],t['distance_to_offset_hypothesis'] if
                  t['distance_to_offset_hypothesis'] is not None else float('inf'),
                  _rv(t['rva'])))
        decision='NO_PROPOSAL';preferred=None
        reason='Insufficient independent evidence for a unique candidate'
        if interior:
            decision='INTERIOR_SEPARATE_INSTRUCTION_REVIEW'
            reason='An internal instruction address is not a function entry'
        elif initial == 'LOCAL_PREFERRED_REVIEW':
            decision='EXISTING_LOCAL_REVIEW'
            preferred=x.get('local_top_review')
            reason='Keep current stable-local prediction (no change to baseline)'
        elif not scored:
            decision='NO_CANDIDATES'
            reason='No candidates from existing methods; requires new discovery'
        else:
            a=scored[0]
            b=scored[1] if len(scored)>1 else None
            # No location-only choices. Strong multi-method candidate must be
            # distinguishable *against every existing alternative*.
            supports=(a['vt_exact'] and a['bsim_strong'] and a['cfg_agrees']
                      and a['code_good'])
            unique= b is None or a['score']-b['score']>=4
            further=(a['context_support'] or a['fits_offset_hypothesis'] or b is None)
            if supports and unique and further:
                decision='CROSS_METHOD_CANDIDATE_REVIEW'
                preferred=a['rva']
                reason='Strong VT+BSim+CFG combination with distinguishable alternatives; manual verification required'
            elif a['fits_offset_hypothesis'] and a['cfg_agrees'] and a['code_good'] and (
                    a['vt_exact'] or a['bsim_strong']) and unique and a['score']>=6:
                decision='BOUNDARY_OR_SPARSE_REVIEW'
                preferred=a['rva']
                reason='Candidate fits at least one boundary/sparse offset hypothesis and has code support'
            elif supports and not unique:
                decision='MULTIPLE_STRONG_ALTERNATIVES'
                reason='Several strong candidates; distance cannot arbitrarily break the tie'
        if initial!='LOCAL_PREFERRED_REVIEW':
            for c in scored:
                rows.append({'section':section,'name':x['name'],'reference_rva':x['reference_rva'],
                             'initial_decision':initial,'decision':decision,
                             'preferred_rva':preferred,**c})
        items.append({'section':section,'name':x['name'],'reference_rva':x['reference_rva'],
                      'initial_decision':initial,'prediction_status':pred.get('status'),
                      'decision':decision,'preferred_rva':preferred,'reason':reason,
                      'candidate_count':len(scored),'candidates':scored[:100],
                      'provisional_only':True})
    return {'schema':SCHEMA,'pair_identity':matching.get('pair_identity'),
            'summary':{'entries':len(items),'decision_counts':dict(Counter(x['decision'] for x in items)),
                       'proposals':sum(x['preferred_rva'] is not None for x in items)},
            'items':items,'candidates':rows,
            'warning':'RVA choices are provisional hypotheses, not verified semantics; export requires manual approval.'}


def write_adaptive(out,payload):
    out=report_root(out);out.mkdir(parents=True,exist_ok=True)
    atomic_json(out/'adaptive_review.json',{k:v for k,v in payload.items() if k!='candidates'})
    with (out/'adaptive_summary.csv').open('w',newline='',encoding='utf-8-sig') as fp:
        fields=['section','name','reference_rva','initial_decision','prediction_status',
                'decision','preferred_rva','candidate_count','reason']
        writer=csv.DictWriter(fp,fieldnames=fields);writer.writeheader()
        for entry in payload['items']:
            writer.writerow({k:entry.get(k) for k in fields})
    with (out/'adaptive_candidates.csv').open('w',newline='',encoding='utf-8-sig') as fp:
        fields=['section','name','reference_rva','initial_decision','decision','preferred_rva',
                'rva','score','vt_exact','bsim_strong','code_good','cfg_agrees',
                'context_support','fits_offset_hypothesis','distance_to_offset_hypothesis',
                'sources','vt_methods','bsim_similarity','offset_hypotheses']
        writer=csv.DictWriter(fp,fieldnames=fields,extrasaction='ignore');writer.writeheader()
        for c in payload['candidates']:
            writer.writerow({**c,'sources':';'.join(c['sources']),
                  'vt_methods':';'.join(c['vt_methods']),
                  'offset_hypotheses':';'.join(x['branch']+':'+x['expected_rva']
                                      for x in c['offset_hypotheses'])})
    return {'status':'ok','proposals':payload['summary']['proposals'],
            'decision_counts':payload['summary']['decision_counts'],
            'files':['adaptive_review.json','adaptive_summary.csv','adaptive_candidates.csv']}


def run_adaptive_review(matching,local,out,progress=print):
    result=evaluate(matching,local)
    stats=write_adaptive(out,result)
    progress('Adaptive RVA: {} proposals, breakdown {}'.format(
        stats['proposals'],stats['decision_counts']))
    return stats
