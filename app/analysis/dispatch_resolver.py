"""v0.15.8: an automatic, read-only Dispatch instruction-site resolver.

Uses the same SHA-pair-bound VT and matching evidence as the ordinary Analyze
Two DLLs action, plus narrow Ghidra instruction windows. Unlike generic
interior alignment, Dispatch is always included even when Ghidra classifies the
reference as a function entry. An ambiguous site remains unresolved.
"""
import csv
import json
from pathlib import Path
from app.reports.report_layout import report_root
from collections import defaultdict
from app.core.cache_engine import atomic_json
from app.analysis.interior_alignment import (prepare_instruction_export, _score_at, as_rva)

SCHEMA='dll_analyzer_dispatch_v158_v1'
MAX_TARGETS=24


def hx(i): return '0x{:X}'.format(int(i))
def ri(value):
    if isinstance(value,int) and not isinstance(value,bool):return value
    if not isinstance(value,str):return None
    try:
        return int(value,16) if value.lower().startswith('0x') else None
    except ValueError:return None


def choose_dispatch(refs, matching):
    sections=[x for x in refs if x['name'].rsplit('::',1)[-1].lower()=='dispatch']
    if not sections:return None
    if len(sections)>1:raise ValueError('Several Dispatch functions: choose section explicitly')
    ref=sections[0]
    mr=next((x for x in matching.get('items',[]) if x.get('section')==ref['section']),None)
    return ref,mr


def select_targets(source_rva,matching_item,vt_csv=None,local_item=None,adaptive_item=None):
    """No fixed address or displacement hardcoding; rank only grounded candidates."""
    proposals=[]
    def add(raw,source):
        v=ri(raw)
        if v is not None and 0<=v<=0xFFFFFFFF and v not in {x[0] for x in proposals}:
            proposals.append((v,source))
    if matching_item:
        for x in matching_item.get('matching_candidates',[]):add(x.get('target_function_rva'),'MATCHING')
        add(matching_item.get('matching_top_rva'),'MATCHING_TOP')
    if local_item:
        add(local_item.get('local_top_review'),'LOCAL')
        add((local_item.get('local_prediction') or {}).get('expected_rva'),'LOCAL_PREDICTED')
    if adaptive_item:add(adaptive_item.get('preferred_rva'),'ADAPTIVE')
    if vt_csv and Path(vt_csv).is_file():
        matches=[]
        with open(vt_csv,encoding='utf-8-sig',newline='') as f:
            for row in csv.DictReader(f):
                if ri(row.get('source_rva'))==source_rva:
                    try: sim=float(row.get('similarity') or 0)
                    except ValueError:sim=0
                    if sim>=0.999999:
                        candidate=ri(row.get('target_rva'))
                        if candidate is not None:matches.append((candidate,row.get('correlator','VT')))
        for v,method in sorted(set(matches)):add(hx(v),'VT_'+method)
    return proposals[:MAX_TARGETS],len(proposals)>MAX_TARGETS


def _short_window_distinguished(details, truncated=False):
    """Limited-scope provisional result, never semantic proof or global uniqueness.

    The center must be exactly at the requested RVA, all available instructions
    must match (minimum 6), at least 3 distinct token types must match, and
    every OTHER investigated candidate must lose by >=2 matched instructions.
    A strong result can still be wrong when the candidate universe is incomplete.
    """
    if truncated or not isinstance(details,list) or len(details)<2:
        return None
    first=details[0]
    if not all(isinstance(first.get(k),int) and not isinstance(first[k],bool) for k in
               ('matched','compared','distinctive_tokens','contiguous_match')):
        return None
    if (first.get('center_exact') is not True or first.get('center_matches') is not True
            or not 6 <= first['matched'] <= first['compared']
            or first['matched']!=first['compared']
            or first['contiguous_match']<first['matched']
            or first['distinctive_tokens']<3
            or ri(first.get('target_rva')) is None):
        return None
    for rival in details[1:]:
        if (not isinstance(rival.get('matched'),int) or
            first['matched']-rival['matched']<2 or
            first['distinctive_tokens'] <= rival.get('distinctive_tokens',999)):
            return None
    return first['target_rva']


def reviewed_dispatch_choice(report):
    """Re-evaluate a saved, SHA-pair-bound v158 short window without Ghidra.

    This is explicitly a *provisional* RVA, not a retroactive verified claim.
    Used only after the caller validates report pair and requested source RVA.
    """
    if not isinstance(report,dict) or report.get('selected_rva'):
        return report
    if (report.get('status')!='AMBIGUOUS_OR_SHORT_INSTRUCTION_WINDOW' or
        report.get('source_location')!='OK' or
        report.get('source_cross_function_fallthrough') is not False or
        report.get('has_close_competitor') is not False):
        return report
    target=_short_window_distinguished(report.get('candidate_details'),
                                       report.get('target_request_limit_hit', True))
    if not target:
        return report
    return {**report,'selected_rva':target,'status':'SHORT_WINDOW_PROVISIONAL_LEAD',
            'selection_basis':'Full 6+ instruction short-window match, 3+ distinctive tokens, clear rivalry margin; provisional only.',
            'selected_is_semantically_verified':False}


def compare_windows(old,windows,targets,limit_hit=False):
    if old.get('status')!='OK' or old.get('exact_instruction_start') is not True:
        return {'status':'SOURCE_INSTRUCTION_NOT_EXACT','selected_rva':None,'candidate_details':[]}
    details={}
    for requested,kind in targets:
        window=windows.get(hx(requested))
        if not window or window.get('status') not in ('OK','SNAPPED'):continue
        for index,instr in enumerate(window.get('instructions') or []):
            # Only report exact target instructions; never use snapped request
            r=ri(instr.get('rva'))
            if r is None:continue
            score=_score_at(old,window,index)
            if not score['center_matches']:continue
            entry={'target_rva':hx(r),'requested_window_rva':hx(requested),
                   'request_kind':kind,'center_exact':r==requested,
                   **score}
            prev=details.get(r)
            if prev is None or (score['matched'],score['distinctive_tokens'],score['contiguous_match']) > (
                    prev['matched'],prev['distinctive_tokens'],prev['contiguous_match']):
                details[r]=entry
    ranked=sorted(details.values(),key=lambda x:(-x['matched'],-x['distinctive_tokens'],
                       -x['contiguous_match'],-x['match_fraction'],ri(x['target_rva'])))
    if not ranked:return {'status':'NO_MATCHING_INSTRUCTION','selected_rva':None,'candidate_details':[]}
    first=ranked[0];second=ranked[1] if len(ranked)>1 else None
    strong=(first['matched']>=8 and first['distinctive_tokens']>=2 and
            first['match_fraction']>=0.5 and not limit_hit)
    tied=bool(second and (second['matched']>=first['matched']-1 and
         second['distinctive_tokens']>=first['distinctive_tokens']-1))
    provisional=_short_window_distinguished(ranked,limit_hit) if not strong else None
    status=('INSTRUCTION_LEAD_REVIEW' if strong and not tied else
            'SHORT_WINDOW_PROVISIONAL_LEAD' if provisional and not tied else
            'AMBIGUOUS_OR_SHORT_INSTRUCTION_WINDOW')
    return {'status':status,'selected_rva':first['target_rva'] if strong and not tied else provisional if not tied else None,
            'best_candidate_rva':first['target_rva'],'has_close_competitor':tied,
            'candidate_details':ranked[:30],
            'selected_is_semantically_verified':False,
            'selection_basis':('Short 6+ instruction window, 3+ distinctive tokens, clear margin; provisional only'
                               if status=='SHORT_WINDOW_PROVISIONAL_LEAD' else status)}


def run(ghidra_home,k_project,n_project,refs,matching,folder,vt_csv=None,progress=print):
    folder=report_root(folder)
    found=choose_dispatch(refs,matching)
    if not found:
        result={'schema':SCHEMA,'status':'NO_DISPATCH_IN_REFERENCE','selected_rva':None,'pair_identity':None}
        atomic_json(folder/'dispatch_v158_review.json',result);return result
    ref,mr=found
    pair={'known_sha256':k_project['sha256'],
          'target_sha256':n_project['sha256']}
    local_path=folder/'local_alignment_review.json';adapt_path=folder/'adaptive_review.json'
    def corresponding(path):
        if not path.is_file():return None
        data=json.loads(path.read_text(encoding='utf-8-sig'))
        if data.get('pair_identity')!=pair:return None
        return next((x for x in data.get('items',[]) if x.get('section')==ref['section']),None)
    targets,truncated=select_targets(ref['old_rva'],mr,vt_csv,corresponding(local_path),corresponding(adapt_path))
    review={'schema':SCHEMA,'pair_identity':pair,'section':ref['section'],'name':ref['name'],
       'source_rva':ref['old_rva_text'],'target_windows':[
           {'rva':hx(v),'reason':why} for v,why in targets],
       'target_request_limit_hit':truncated,'selected_rva':None,
       'best_candidate_rva':None,'candidate_details':[],
       'source_location':'NOT_CHECKED',
       'status':'NO_CANDIDATES' if not targets else 'NEEDS_INSTRUCTION_WINDOWS',
       'note':'This compares exact Ghidra instruction locations, not assumed function offsets. Never auto-confirms semantic equivalence.'}
    if targets:
        try:
            old,km=prepare_instruction_export(ghidra_home,k_project,[ref['old_rva_text']],folder,'known',progress)
            new,tm=prepare_instruction_export(ghidra_home,n_project,[hx(x) for x,_ in targets],folder,'target',progress)
            src=old.get(ref['old_rva_text']);review['source_location']=src.get('status') if src else 'MISSING'
            if src:
                review['source_function_entry_rva']=src.get('function_entry_rva')
                review['source_cross_function_fallthrough']=src.get('cross_function_fallthrough')
                review.update(compare_windows(src,new,targets,truncated))
            review['export_cache']={'source':km,'target':tm}
        except Exception as exc:
            review['status']='GHIDRA_EXPORT_FAILED';review['error']=str(exc)
    atomic_json(folder/'dispatch_v158_review.json',review)
    progress('Dispatch: {}; candidate {}'.format(review['status'],review.get('selected_rva')))
    return review
