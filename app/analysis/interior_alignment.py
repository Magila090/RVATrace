"""v0.10.2: read-only instruction-boundary alignment diagnostics.

The source RVA can lie *inside* a logical function even if Ghidra marks a
function entry. Matching uses concrete instruction starts in local windows,
not a constant address delta. Identical code or incomplete windows produce an
abstention; results are never written back to TOML.
"""
from collections import Counter
import csv
import hashlib
import json
import os
from pathlib import Path
from app.reports.report_layout import report_root

from app.core.cache_engine import (ExclusiveLock, PROJECT_NAME, atomic_json, execute,
                          find_headless, ghidra_build_fingerprint, resource_dir, sha256)
from app.analysis.deep_cfg import normalized_rva

SCHEMA = 1
MAX_ENTRIES = 64
MAX_TARGET_RVAS = 16
SCAN_BYTES = 0x100
ALIGN_SIDE = 18
MIN_MATCHED = 8
MIN_STREAK = 5
MIN_DISTINCTIVE = 2
# Short windows are never declared verified. They may yield a *review proposal*
# only if all available source instructions match one locally unique position.
SHORT_MIN_INSTRUCTIONS = 5
SHORT_MAX_INSTRUCTIONS = 7
SHORT_MIN_LEAD = 3
SHORT_MAX_PREDICTION_DISTANCE = 16


def as_rva(value):
    if value is None:
        return None
    return normalized_rva(value)


def select_interior_targets(matching, local_review, hints=None):
    """Select by diagnostics and explicit hints, never by hardcoded function name."""
    hints = hints or {}
    local_by_section = {str(r['section']): r for r in (local_review or {}).get('items', [])}
    entries, known, targets = [], set(), set()
    for item in matching.get('items', []):
        section = str(item.get('section'))
        local = local_by_section.get(section, {})
        interior = (hints.get(section) == 'INSIDE_FUNCTION' or
                    local.get('interior_hint') is True or
                    item.get('location_status') not in (None, 'FUNCTION_START'))
        if not interior:
            continue
        source = as_rva(item.get('reference_rva'))
        if not source:
            continue
        pred = as_rva((local.get('local_prediction') or {}).get('expected_rva'))
        seen, chosen = set(), []
        all_candidates = item.get('matching_candidates') or []
        # Include local forecast even when the old matcher didn't provide it.
        options = [pred] if pred else []
        options.extend(x.get('target_function_rva') for x in all_candidates)
        for val in options:
            r = as_rva(val)
            if r is None or r in seen:
                continue
            if len(chosen) >= MAX_TARGET_RVAS:
                break
            seen.add(r)
            chosen.append(r)
        if not chosen:
            continue
        known.add(source)
        targets.update(chosen)
        entries.append({'section': section, 'name': item.get('name'),
                        'source_rva': source, 'target_windows': chosen,
                        'local_prediction': pred,
                        'baseline_top': as_rva(item.get('matching_top_rva')),
                        'original_union_count': len(all_candidates),
                        'target_windows_selected': len(chosen),
                        'target_limit_hit': len(chosen) < len({as_rva(x.get('target_function_rva')) for x in all_candidates if as_rva(x.get('target_function_rva'))}),
                        'source_location_status': item.get('location_status'),
                        'manual_hint': hints.get(section) == 'INSIDE_FUNCTION'})
        if len(entries) >= MAX_ENTRIES:
            break
    return {'schema': SCHEMA, 'entries': entries,
            'known_rvas': sorted(known, key=lambda x:int(x,16)),
            'target_rvas': sorted(targets,key=lambda x:int(x,16)),
            'policy': 'read_only_interior_instruction_review_no_proven_equivalence'}


def validate_window_export(path, requested):
    expected = set(requested)
    rows = {}
    with Path(path).open('r', encoding='utf-8') as handle:
        for number, line in enumerate(handle,1):
            if not line.strip():
                continue
            rec = json.loads(line)
            r = as_rva(rec.get('rva'))
            if rec.get('schema') != SCHEMA or r not in expected or r in rows:
                raise ValueError('Unexpected/duplicate instruction RVA at line {}: {}'.format(number,r))
            status = rec.get('status')
            if status not in ('OK','SNAPPED','NOT_INSTRUCTION','NO_FUNCTION','BAD_ADDRESS','ERROR'):
                raise ValueError('Invalid instruction export status: '+str(status))
            if status in ('OK','SNAPPED'):
                data = rec.get('instructions')
                center = rec.get('center_index')
                if (not isinstance(data,list) or not 1 <= len(data) <= 97 or
                        not isinstance(center,int) or not 0 <= center < len(data)):
                    raise ValueError('Invalid instruction list for '+r)
                positions=[]
                for ins in data:
                    ins_rva = as_rva(ins.get('rva'))
                    if (not ins_rva or not isinstance(ins.get('token'),str) or
                            not ins.get('token') or not isinstance(ins.get('mnemonic'),str) or
                            not isinstance(ins.get('length'),int) or not 1 <= ins['length'] <= 16):
                        raise ValueError('Malformed instruction for '+r)
                    positions.append(int(ins_rva,16))
                if positions != sorted(set(positions)):
                    raise ValueError('Instruction addresses out of order: '+r)
                if as_rva(rec.get('actual_center_rva')) != as_rva(data[center]['rva']):
                    raise ValueError("Center does not match instruction list: "+r)
                if (status == 'OK') != (r == rec.get('actual_center_rva')):
                    raise ValueError('Invalid center address/status for '+r)
            rows[r] = rec
    if set(rows) != expected:
        raise ValueError('Missing instruction RVA(s): '+str(sorted(expected-set(rows))))
    return rows


def prepare_instruction_export(ghidra_home, project, requested, output_dir, role, progress=print):
    rvas = sorted({as_rva(x) for x in requested if as_rva(x)}, key=lambda x:int(x,16))
    if not rvas:
        return {}, {'cache_hit':True,'requested':0,'path':None}
    exporter = resource_dir()/'ExportInstructionWindows.java'
    if not exporter.is_file():
        raise FileNotFoundError('Missing ExportInstructionWindows.java')
    build = ghidra_build_fingerprint(ghidra_home)
    script_hash = sha256(exporter)
    expected_meta = {'schema':SCHEMA, 'binary_sha256':project['sha256'],
                     'ghidra_build_fingerprint':build,'exporter_sha256':script_hash,
                     'program_name':project['program_name'],'rvas':rvas}
    fingerprint = hashlib.sha256(json.dumps(expected_meta,sort_keys=True).encode()).hexdigest()[:24]
    folder = Path(project['project_dir'])/'interior_instruction_exports'
    folder.mkdir(parents=True,exist_ok=True)
    path=folder/('windows_{}.jsonl'.format(fingerprint))
    meta=folder/('windows_{}.meta.json'.format(fingerprint))
    if path.exists() or meta.exists():
        if not (path.is_file() and meta.is_file()):
            raise RuntimeError('Incomplete instruction cache: '+str(path))
        saved=json.loads(meta.read_text(encoding='utf-8'))
        if (any(saved.get(k)!=v for k,v in expected_meta.items()) or
                saved.get('complete') is not True or saved.get('output_sha256')!=sha256(path)):
            raise RuntimeError('Instruction cache provenance/checksum mismatch: '+str(path))
        rows=validate_window_export(path,rvas)
        progress('Instruction windows {}: кэш {} RVA.'.format(role,len(rows)))
        return rows, {'cache_hit':True,'requested':len(rvas),'path':str(path)}
    with ExclusiveLock(folder/'windows.lock'):
        temp=folder/('windows_{}.partial.jsonl'.format(fingerprint))
        request=folder/('windows_{}.requests.txt'.format(fingerprint))
        if temp.exists():
            raise RuntimeError('Partial instruction export: '+str(temp))
        if request.exists() and request.read_text(encoding='ascii').splitlines()!=rvas:
            raise RuntimeError('Instruction request mismatch: '+str(request))
        request.write_text('\n'.join(rvas)+'\n',encoding='ascii')
        cmd=[str(find_headless(ghidra_home)),str(project['project_dir']),PROJECT_NAME,
             '-process',project['program_name'],'-scriptPath',str(resource_dir()),
             '-postScript',exporter.name,str(temp),str(request),
             '-noanalysis','-readOnly','-max-cpu','4']
        progress('Instruction windows {}: Ghidra, {} RVA.'.format(role,len(rvas)))
        execute(cmd,report_root(output_dir)/('ghidra_interior_{}.log'.format(role)),progress,
                required_marker='INTERIOR_WINDOWS_OK:')
        rows=validate_window_export(temp,rvas)
        os.replace(temp,path)
        atomic_json(meta,{**expected_meta,'complete':True,'output_sha256':sha256(path),
                          'row_count':len(rows)})
    return rows, {'cache_hit':False,'requested':len(rvas),'path':str(path)}


def _score_at(source, target, index):
    src=source['instructions'];dst=target['instructions']
    si=source['center_index']
    src_tokens=[x['token'] for x in src]
    freq=Counter(src_tokens)
    matches=[]
    for rel in range(-ALIGN_SIDE,ALIGN_SIDE+1):
        ai=si+rel;bi=index+rel
        if 0 <= ai < len(src) and 0 <= bi < len(dst):
            if src[ai]['token']==dst[bi]['token']:
                matches.append((rel,src[ai]['token']))
    match_set=set(rel for rel,_ in matches)
    continuous=0
    if 0 in match_set:
        continuous=1
        for direction in (-1,1):
            step=direction
            while step in match_set:
                continuous+=1
                step+=direction
    tested=sum(0 <= si+r < len(src) and 0 <= index+r < len(dst)
               for r in range(-ALIGN_SIDE,ALIGN_SIDE+1))
    distinctive=len({token for _,token in matches
                     if freq[token] <= 2 and not token.startswith(('NOP','INT3'))})
    central=0 in match_set
    return {'center_matches': central,'matched':len(matches),'compared':tested,
            'match_fraction':round(len(matches)/tested,4) if tested else 0.0,
            'contiguous_match':continuous,'distinctive_tokens':distinctive}


def _short_context_candidate(source, candidate, prediction):
    """Conservative *local-window* proposal for a short source window.

    It does not establish global uniqueness or function identity. Only invoke
    after comparing all selected target starts, including those in other
    windows; do not use displacement to break a tie.
    """
    if prediction is None:
        return False
    count = len(source.get('instructions') or [])
    if not SHORT_MIN_INSTRUCTIONS <= count <= SHORT_MAX_INSTRUCTIONS:
        return False
    if source.get('cross_function_before', 0) or source.get('cross_function_after', 0):
        return False
    # Ensure a complete source window was actually compared, not 5/5 of an
    # available 6/7 tokens after target truncation.
    if candidate['compared'] != count or candidate['matched'] != count:
        return False
    if candidate['contiguous_match'] != count or not candidate['center_matches']:
        return False
    if candidate['distinctive_tokens'] < MIN_DISTINCTIVE:
        return False
    return abs(int(candidate['target_instruction_rva'],16)-int(prediction,16)) <= SHORT_MAX_PREDICTION_DISTANCE


def _short_context_clear_lead(best, runner_up):
    if runner_up is None:
        return True
    # Reject exact matches anywhere in the selected windows; a more distant
    # clone must not be rejected based only on location.
    if _near_tie(best, runner_up):
        return False
    if runner_up['center_matches'] and runner_up['matched'] >= best['matched'] - 1:
        return False
    return best['matched'] - runner_up['matched'] >= SHORT_MIN_LEAD


def compare_interior_window(source, target_windows, prediction=None,
                            target_limit_hit=False):
    """Compare instruction starts. SHORT_CONTEXT is a review proposal only."""
    if not source or source.get('status')!='OK':
        return {'decision':'SOURCE_INSTRUCTION_UNAVAILABLE','preferred_rva':None,
                'matches':[],'reason':'Original RVA is not a recognized exact instruction start',
                'global_uniqueness_checked':False}
    scored={}
    for requested, window in target_windows.items():
        if window.get('status') not in ('OK','SNAPPED'):
            continue
        for index, instr in enumerate(window['instructions']):
            r=as_rva(instr['rva'])
            if abs(int(r,16)-int(requested,16))>SCAN_BYTES:
                continue
            measure=_score_at(source,window,index)
            candidate={'target_instruction_rva':r,'requested_window':requested,**measure,
                       'distance_to_local_prediction':(abs(int(r,16)-int(prediction,16))
                            if prediction is not None else None),
                       'target_function_entry':window.get('function_entry_rva')}
            if r not in scored or _rank(candidate)<_rank(scored[r]):
                scored[r]=candidate
    rows=sorted(scored.values(),key=_rank)
    for i,c in enumerate(rows,1):c['rank']=i
    eligible=[c for c in rows if (c['center_matches'] and c['matched']>=MIN_MATCHED and
              c['contiguous_match']>=MIN_STREAK and c['distinctive_tokens']>=MIN_DISTINCTIVE and
              c['match_fraction']>=0.80)]
    short_equivalents=[c for c in rows if _short_context_candidate(
        source,c,c['target_instruction_rva'])]
    short_matches=[c for c in short_equivalents if _short_context_candidate(source,c,prediction)]
    short_lead=(bool(short_matches) and
                _short_context_clear_lead(short_matches[0],rows[1] if len(rows)>1 else None))
    all_windows_ok = bool(target_windows) and all(
        r.get('status') == 'OK' for r in target_windows.values())
    short_proposal=(not eligible and not target_limit_hit and all_windows_ok and
                    len(short_equivalents)==1 and len(short_matches)==1 and
                    short_matches[0] is rows[0] and short_lead)
    if not rows:
        decision='NO_TARGET_INSTRUCTIONS'
    elif eligible:
        if len(eligible)>1 and _near_tie(eligible[0],eligible[1]):
            decision='AMBIGUOUS_INSTRUCTION_CONTEXT'
        elif source.get('cross_function_before',0) or source.get('cross_function_after',0):
            decision='BOUNDARY_CROSSING_CONTEXT_REVIEW'
        elif source.get('before_count',0)<2 or source.get('after_count',0)<2:
            decision='ONE_SIDED_INSTRUCTION_REVIEW'
        else:
            decision='INSTRUCTION_CONTEXT_REVIEW'
    elif len(short_equivalents)>1:
        decision='AMBIGUOUS_SHORT_CONTEXT'
    elif short_proposal:
        decision='SHORT_CONTEXT_CANDIDATE_REVIEW'
    else:
        decision='LOW_DISCRIMINATION'
    acceptable=('ONE_SIDED_INSTRUCTION_REVIEW','INSTRUCTION_CONTEXT_REVIEW',
                'BOUNDARY_CROSSING_CONTEXT_REVIEW','SHORT_CONTEXT_CANDIDATE_REVIEW')
    top=(eligible[0] if eligible else short_matches[0] if short_proposal else None)
    if decision not in acceptable:top=None
    short_source=(len(source.get('instructions') or []) <= SHORT_MAX_INSTRUCTIONS)
    return {'decision':decision,'preferred_rva':top['target_instruction_rva'] if top else None,
            'selection_scope':'SELECTED_TARGET_WINDOWS_ONLY',
            'global_uniqueness_checked':False,
            'short_source_window':short_source,
            'source_instruction_count':len(source.get('instructions') or []),
            'short_context_candidates':len(short_matches),
            'short_context_exact_equivalents':len(short_equivalents),
            'target_limit_hit':bool(target_limit_hit),
            'all_target_windows_complete':all_windows_ok,
            'provisional_only':True,
            'comparable_instruction_starts':len(rows),'eligible_starts':len(eligible),
            'source_cross_function_before':source.get('cross_function_before',0),
            'source_cross_function_after':source.get('cross_function_after',0),
            'top_score':{k:top[k] for k in ('matched','compared','contiguous_match',
                                         'distinctive_tokens','match_fraction')} if top else None,
            'matches':rows[:80],
            'reason':('A short, locally unique sequence agrees with the RVA forecast. '
                      'Only selected windows were scanned; this is not global uniqueness or proof.'
                      if decision=='SHORT_CONTEXT_CANDIDATE_REVIEW' else
                      'Instruction evidence is diagnostic only; global uniqueness and functional equivalence are unverified.')}


def _rank(c):
    # Location is *not* a tie breaker for normalized instruction evidence.
    return (-int(c['center_matches']),-c['contiguous_match'],-c['matched'],
            -c['distinctive_tokens'],-c['match_fraction'],int(c['target_instruction_rva'],16))


def _near_tie(a,b):
    return (a['contiguous_match']-b['contiguous_match']<=1 and
            a['matched']-b['matched']<=2 and
            a['distinctive_tokens']-b['distinctive_tokens']<=1 and
            a['match_fraction']-b['match_fraction']<=.05)


def build_interior_review(selection,known_exports,target_exports,known_meta=None,target_meta=None):
    items=[]
    for e in selection['entries']:
        known=known_exports.get(e['source_rva'])
        available={r:target_exports[r] for r in e['target_windows'] if r in target_exports}
        result=compare_interior_window(known,available,e['local_prediction'],
                                       target_limit_hit=e.get('target_limit_hit',False))
        result.update({**e,'source_export_status':known.get('status') if known else 'MISSING',
                       'target_export_statuses':{r:available.get(r,{}).get('status','MISSING')
                                                  for r in e['target_windows']}})
        items.append(result)
    return {'schema':SCHEMA,'items':items,'summary':dict(Counter(e['decision'] for e in items)),
            'known_cache':known_meta,'target_cache':target_meta,
            'policy':'diagnostic_only_no_toml_write_no_claim_of_functional_equivalence',
            'warning':'A matching instruction window is not independently verified identity; short-context proposals have only local-window uniqueness.'}


def write_interior_review(output_dir, selection, review):
    out=report_root(output_dir)
    out.mkdir(parents=True,exist_ok=True)
    atomic_json(out/'interior_selection.json',selection)
    atomic_json(out/'interior_review.json',review)
    summary=['section','name','source_rva','local_prediction','baseline_top','decision',
             'preferred_rva','source_export_status','eligible_starts','comparable_instruction_starts',
             'target_limit_hit','target_windows_selected',
             'short_source_window','source_instruction_count','short_context_candidates',
             'short_context_exact_equivalents',
             'all_target_windows_complete','global_uniqueness_checked','selection_scope']
    candidates=['section','name','source_rva','target_instruction_rva','rank',
                'requested_window','target_function_entry','matched','compared',
                'contiguous_match','distinctive_tokens','match_fraction',
                'distance_to_local_prediction','center_matches']
    def csvout(file,headers,rows):
        partial=out/(file+'.partial')
        with partial.open('w',encoding='utf-8-sig',newline='') as stream:
            writer=csv.DictWriter(stream,fieldnames=headers,extrasaction='ignore')
            writer.writeheader();writer.writerows(rows)
        os.replace(partial,out/file)
    csvout('interior_summary.csv',summary,review['items'])
    csvout('interior_candidates.csv',candidates,(
        {'section':it['section'],'name':it['name'],'source_rva':it['source_rva'],**c}
        for it in review['items'] for c in it['matches']))
    return {'status':'ok','selected_entries':len(review['items']),
            'decision_counts':review['summary'],
            'known_export':review['known_cache'],'target_export':review['target_cache'],
            'files':['interior_selection.json','interior_review.json',
                     'interior_summary.csv','interior_candidates.csv']}


def run_interior_review(ghidra_home,known_project,target_project,matching,
                        local_review,output_dir,hints=None,progress=print):
    selection=select_interior_targets(matching,local_review,hints)
    if not selection['entries']:
        return {'status':'skipped','reason':'No interior locations or candidate instruction windows'}
    known,km=prepare_instruction_export(ghidra_home,known_project,selection['known_rvas'],
                                        output_dir,'known',progress)
    target,tm=prepare_instruction_export(ghidra_home,target_project,selection['target_rvas'],
                                         output_dir,'target',progress)
    review=build_interior_review(selection,known,target,km,tm)
    return write_interior_review(output_dir,selection,review)
