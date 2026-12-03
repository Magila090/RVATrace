"""v0.9.9 Hotfix 1: per-entry VT anchors, unique support and export auditing.

No guessed address is written back to TOML, no confidence probability is emitted.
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
from app.analysis.call_xref import load_vt_anchors
from app.analysis.deep_cfg import normalized_rva
from app.diagnostics.deep_quality import matching_hash

TABLE_SCHEMA = 2
MAX_SELECTION = 4096
MAX_SLOTS = 256
MAX_RUN_NEIGHBORS = 257
MAX_REFS = 1024


def _rva_sort(value):
    return int(value, 16)


def select_table_targets(matching, location_hints=None):
    """Select full union ambiguities, non-start/hinted RVA or reported conflicts.

    Raise rather than silently dropping candidates at the export safety bound.
    """
    entries = []
    sources, targets = set(), set()
    hints = location_hints or {}
    for item in matching.get('items', []):
        original_many = int(item.get('original_candidate_count') or 0) > 1
        union_many = (int(item.get('union_candidate_count') or
                          len(item.get('matching_candidates') or [])) > 1)
        nonstart = item.get('location_status') not in ('FUNCTION_START', None)
        interior_hint = hints.get(str(item.get('section'))) == 'INSIDE_FUNCTION'
        top_conflicts = bool(item.get('top_claim_conflicts'))
        reasons = ([name for yes, name in (
            (original_many, 'MULTIPLE_BASELINE_CANDIDATES'),
            (union_many, 'MULTIPLE_UNION_CANDIDATES'),
            (nonstart, 'NONSTART_RVA'),
            (interior_hint, 'MANUAL_INTERIOR_HINT'),
            (top_conflicts, 'TOP_CLAIM_CONFLICT')) if yes])
        if not reasons:
            continue
        known = normalized_rva(item.get('reference_rva'))
        if known is None:
            raise ValueError('Missing valid reference RVA in matching entry')
        selected = []
        seen = set()
        for c in item.get('matching_candidates') or []:
            target = normalized_rva(c.get('target_function_rva'))
            if target is None:
                raise ValueError('Candidate has invalid target RVA at '+str(item.get('name')))
            if target not in seen:
                seen.add(target)
                selected.append(target)
        if not selected:
            continue
        entry = {'section':str(item.get('section')), 'name':item.get('name'),
                 'source_rva':known, 'target_rvas':selected,
                 'baseline_top':normalized_rva(item.get('matching_top_rva')),
                 'total_union_candidates':len(selected),
                 'location_status':item.get('location_status'),
                 'interior_hint':interior_hint, 'selection_reasons':reasons}
        entries.append(entry)
        sources.add(known)
        targets.update(selected)
    if len(sources)>MAX_SELECTION or len(targets)>MAX_SELECTION:
        raise ValueError('Exceeded safe selection cap of {} RVAs; cannot claim full coverage'.format(MAX_SELECTION))
    return {'schema':TABLE_SCHEMA, 'policy':'union_ambiguity_nonstart_or_manual_hint_no_silent_truncation',
            'entries':entries,
            'known_rvas':sorted(sources,key=_rva_sort),
            'target_rvas':sorted(targets,key=_rva_sort),
            'unique_target_count':len(targets),
            'all_candidates_selected':True}


def _validate_export(path, selection):
    required=set(selection)
    found={}
    with Path(path).open(encoding='utf-8') as stream:
        for number,line in enumerate(stream,1):
            if not line.strip():
                continue
            obj=json.loads(line)
            if not isinstance(obj,dict) or obj.get('schema')!=TABLE_SCHEMA:
                raise ValueError('Bad table schema line '+str(number))
            rva=normalized_rva(obj.get('rva'))
            if rva not in required or rva in found:
                raise ValueError('Unknown or duplicate table RVA: '+str(rva))
            if obj.get('status') not in ('OK','TRUNCATED','NOT_FUNCTION','BAD_ADDRESS','ERROR'):
                raise ValueError('Bad table export status at '+rva)
            if obj['status'] in ('OK','TRUNCATED'):
                if (obj.get('address_kind') not in ('FUNCTION_START','INTERIOR_FUNCTION') or
                        normalized_rva(obj.get('function_entry_rva')) is None or
                        obj.get('pointer_size') not in (4,8) or
                        not isinstance(obj.get('scan_complete'),bool)):
                    raise ValueError('Bad table row function metadata: '+rva)
                obj['function_entry_rva']=normalized_rva(obj['function_entry_rva'])
                slots=obj.get('table_slots'); refs=obj.get('data_refs')
                if not isinstance(slots,list) or len(slots)>MAX_SLOTS or not isinstance(refs,list) or len(refs)>MAX_REFS:
                    raise ValueError('Bad table/ref collection: '+rva)
                for name,items in (('table_slots',slots),('data_refs',refs)):
                    count=obj.get(name+'_total')
                    if isinstance(count,bool) or not isinstance(count,int) or count<len(items):
                        raise ValueError('Bad collection total at '+rva)
                seen_slots=[]
                for slot in slots:
                    at=normalized_rva(slot.get('slot_rva'))
                    if (at is None or slot.get('kind') not in ('POINTER_ARRAY_CANDIDATE','SINGLE_POINTER') or
                        not isinstance(slot.get('raw_detected'),bool) or
                        not isinstance(slot.get('ghidra_reference'),bool) or
                        not isinstance(slot.get('run_complete'),bool) or
                        not isinstance(slot.get('left_complete'),bool) or
                        not isinstance(slot.get('right_complete'),bool)):
                        raise ValueError('Bad pointer slot metadata at '+rva)
                    run=slot.get('neighbors')
                    if not isinstance(run,list) or not 1<=len(run)<=MAX_RUN_NEIGHBORS:
                        raise ValueError('Invalid pointer run at '+rva)
                    offsets=[n.get('offset') for n in run]
                    if (any(type(x)!=int or x<-128 or x>128 for x in offsets) or
                        offsets != list(range(offsets[0],offsets[-1]+1)) or 0 not in offsets or
                        slot.get('run_slots') != len(run) or
                        normalized_rva(slot.get('run_start_rva')) is None or
                        normalized_rva(slot.get('run_end_rva')) is None or
                        slot.get('run_complete')!=(slot.get('left_complete') and slot.get('right_complete'))):
                        raise ValueError('Invalid pointer run boundaries at '+rva)
                    for n in run:
                        n['rva']=normalized_rva(n.get('rva'))
                        if n['rva'] is None:
                            raise ValueError('Invalid pointer neighbor at '+rva)
                    if run[offsets.index(0)]['rva'] != obj['function_entry_rva']:
                        raise ValueError('Run center does not contain function: '+rva)
                    slot['slot_rva']=at
                    seen_slots.append(at)
                if seen_slots!=sorted(set(seen_slots),key=_rva_sort):
                    raise ValueError('Pointer slots not ordered/unique at '+rva)
                for ref in refs:
                    if (ref.get('kind') not in ('STRING','DATA') or
                        normalized_rva(ref.get('data_rva')) is None):
                        raise ValueError('Bad data reference at '+rva)
                    if ref['kind']=='STRING':
                        digest=ref.get('digest')
                        if (not isinstance(digest,str) or len(digest)!=64 or
                                any(ch not in '0123456789abcdef' for ch in digest)):
                            raise ValueError('Bad string digest at '+rva)
            obj['rva']=rva
            found[rva]=obj
    if set(found)!=required:
        raise ValueError('Missing exported table RVAs: '+str(sorted(required-set(found))))
    return found


def _reuse_previous_exports(folder, expected, requested, progress=print):
    """Reuse only fully validated rows from previous same-program export sets.

    This avoids re-exporting hundreds of unchanged functions when the selection
    expands. A different binary, exporter or Ghidra fingerprint is never reused.
    Old caches are never modified, even if a stale/corrupt cache is encountered.
    """
    available = {}
    required = set(requested)
    identity_keys = ('schema','binary_sha256','program_name',
                     'exporter_sha256','ghidra_build_fingerprint')
    for path in sorted(report_root(folder).glob('selected_*.meta.json')):
        try:
            meta = json.loads(path.read_text(encoding='utf-8'))
            if not all(meta.get(k)==expected[k] for k in identity_keys):
                continue
            if meta.get('complete') is not True or not isinstance(meta.get('rvas'),list):
                continue
            overlap = set(meta['rvas']) & (required - set(available))
            if not overlap:
                continue
            result = path.with_name(path.name[:-len('.meta.json')] + '.jsonl')
            if not result.is_file() or meta.get('output_sha256')!=sha256(result):
                progress('Table: повреждённый дополнительный кэш не использован: '+str(result))
                continue
            verified = _validate_export(result,meta['rvas'])
            for rva in overlap:
                available[rva] = verified[rva]
        except (OSError, ValueError, TypeError, KeyError, json.JSONDecodeError) as exc:
            progress('Table: старый дополнительный кэш отклонён: {}: {}'.format(path,exc))
    return available


def prepare_table_export(ghidra_home, project, selection, output_dir, role, progress=print):
    rvas=sorted(set(selection),key=_rva_sort)
    if not rvas:
        return {}, {'cache_hit':True,'requested':0,'path':None,
                    'reused_rvas':0,'exported_rvas':0}
    script=resource_dir()/'ExportTableAlignment.java'
    if not script.is_file():
        raise FileNotFoundError(str(script))
    expected={'schema':TABLE_SCHEMA,'binary_sha256':project['sha256'],
              'program_name':project['program_name'],'rvas':rvas,
              'exporter_sha256':sha256(script),
              'ghidra_build_fingerprint':ghidra_build_fingerprint(ghidra_home)}
    digest=hashlib.sha256(json.dumps(expected,sort_keys=True).encode('utf-8')).hexdigest()[:24]
    folder=Path(project['project_dir'])/'table_alignment_exports'
    folder.mkdir(parents=True,exist_ok=True)
    result=folder/('selected_'+digest+'.jsonl')
    manifest=folder/('selected_'+digest+'.meta.json')
    if result.exists() or manifest.exists():
        if not (result.is_file() and manifest.is_file()):
            raise RuntimeError('Incomplete table cache '+str(result))
        meta=json.loads(manifest.read_text(encoding='utf-8'))
        if (meta.get('complete') is not True or any(meta.get(k)!=v for k,v in expected.items()) or
                meta.get('output_sha256')!=sha256(result)):
            raise RuntimeError('Table cache checksum or provenance mismatch '+str(result))
        rows=_validate_export(result,rvas)
        progress('Table {}: использую кэш ({} RVA).'.format(role,len(rows)))
        return rows, {'cache_hit':True,'requested':len(rows),'path':str(result),
                      'reused_rvas':len(rows),'exported_rvas':0}
    with ExclusiveLock(folder/'table_alignment.lock'):
        partial=folder/('selected_'+digest+'.partial.jsonl')
        request=folder/('selected_'+digest+'.requests.txt')
        fresh=folder/('selected_'+digest+'.fresh.jsonl')
        if partial.exists() or fresh.exists():
            raise RuntimeError('Incomplete table export '+str(partial))
        existing=_reuse_previous_exports(folder,expected,rvas,progress)
        missing=sorted(set(rvas)-set(existing),key=_rva_sort)
        if request.exists() and request.read_text(encoding='ascii').splitlines()!=missing:
            raise RuntimeError('Table RVA request mismatch '+str(request))
        if missing:
            request.write_text('\n'.join(missing)+'\n',encoding='ascii')
            cmd=[str(find_headless(ghidra_home)),str(project['project_dir']),PROJECT_NAME,
                 '-process',project['program_name'],'-scriptPath',str(resource_dir()),
                 '-postScript',script.name,str(fresh),str(request),
                 '-noanalysis','-readOnly','-max-cpu','4']
            progress('Table {}: {} RVA из кэша; дополнительно экспортирую {} RVA.'.format(
                role,len(existing),len(missing)))
            execute(cmd,report_root(output_dir)/('ghidra_table_{}.log'.format(role)),progress,
                    required_marker='TABLE_ALIGNMENT_EXPORT_OK:')
            new_rows=_validate_export(fresh,missing)
        else:
            new_rows={}
            progress('Table {}: {} RVA из прежних экспортов, Ghidra не запускаю.'.format(
                role,len(existing)))
        combined={**existing,**new_rows}
        if set(combined)!=set(rvas):
            raise RuntimeError('Incomplete merged table export')
        with partial.open('w',encoding='utf-8') as f:
            for rva in rvas:
                f.write(json.dumps(combined[rva],ensure_ascii=False,sort_keys=True)+'\n')
        rows=_validate_export(partial,rvas)
        os.replace(partial,result)
        if fresh.exists():
            fresh.unlink()
        atomic_json(manifest,{**expected,'complete':True,'row_count':len(rows),
                              'output_sha256':sha256(result)})
        return rows,{'cache_hit':False,'requested':len(rows),'path':str(result),
                     'reused_rvas':len(existing),'exported_rvas':len(missing)}

def align_table_runs(source, target, anchors, selected_source_rvas=()):
    """Score distinct VT anchor *functions*, not repeated pointer occurrences.

    Anchors of the current source must not confirm its own target candidate.
    Anchors of other selected entries are allowed as provisional context and
    recorded separately, so widening the selection cannot silently erase them.
    An anchor repeated in 20 table slots counts as ONE corroborating function.
    """
    def unusable(reason):
        return {'status':reason, 'comparable':False, 'table_fraction':None,
                'table_hits':0, 'table_tested':0, 'table_misses':0,
                'anchor_offset_hits':0, 'anchor_offset_tested':0,
                'unique_anchor_sources':0, 'selected_anchor_sources':0,
                'duplicate_anchor_positions':0, 'equal_best_slot_pairs':0}
    if source is None or target is None:
        return unusable('MISSING_EXPORT')
    if source.get('status') != 'OK' or target.get('status') != 'OK':
        return unusable('INCOMPLETE_EXPORT')
    if source.get('address_kind') != 'FUNCTION_START' or target.get('address_kind') != 'FUNCTION_START':
        return unusable('INTERIOR_LOCATION_REVIEW')
    source_slots=[s for s in source['table_slots'] if s['kind']=='POINTER_ARRAY_CANDIDATE' and s['run_complete']]
    target_slots=[s for s in target['table_slots'] if s['kind']=='POINTER_ARRAY_CANDIDATE' and s['run_complete']]
    if not source_slots or not target_slots:
        partial=any(s['kind']=='POINTER_ARRAY_CANDIDATE' and not s['run_complete']
                    for s in source['table_slots']+target['table_slots'])
        return unusable('TRUNCATED_TABLE_RUN' if partial else 'NO_COMPLETE_TABLE_RUN')
    selected=set(selected_source_rvas)
    pairs=[]
    for s in source_slots:
        # Keep both the slot position and the source RVA: a repeated function
        # pointer is not independent evidence when it appears many times.
        expected={n['offset']:(n['rva'],anchors[n['rva']]['target'])
                  for n in s['neighbors']
                  if n['offset']!=0 and n['rva'] in anchors and
                  anchors[n['rva']]['target']!=target['function_entry_rva']}
        if not expected:
            continue
        by_source={}
        for off,(src,dest) in expected.items():
            by_source.setdefault(src,[]).append((off,dest))
        for t in target_slots:
            actual={n['offset']:n['rva'] for n in t['neighbors'] if n['offset']!=0}
            matching_offsets=[]
            contradicting_offsets=[]
            missing_offsets=[]
            matched_sources=[]
            failed_sources=[]
            mixed_sources=[]
            for src,positions in by_source.items():
                matched=[off for off,dest in positions if actual.get(off)==dest]
                contradictions=[off for off,dest in positions if off in actual and actual[off]!=dest]
                absent=[off for off,dest in positions if off not in actual]
                matching_offsets.extend(matched)
                contradicting_offsets.extend(contradictions)
                missing_offsets.extend(absent)
                if matched:
                    matched_sources.append(src)
                else:
                    failed_sources.append(src)
                if matched and (contradictions or absent):
                    mixed_sources.append(src)
            hits=len(matched_sources)
            tested=len(by_source)
            pairs.append({'source_slot':s['slot_rva'], 'target_slot':t['slot_rva'],
                          'source_run_length':s['run_slots'],
                          'target_run_length':t['run_slots'],
                          'source_run_start':s['run_start_rva'],
                          'target_run_start':t['run_start_rva'],
                          'table_hits':hits, 'table_tested':tested,
                          'table_misses':tested-hits,
                          'anchor_offset_hits':len(matching_offsets),
                          'anchor_offset_tested':len(expected),
                          'unique_anchor_sources':tested,
                          'selected_anchor_sources':len(set(by_source)&selected),
                          'matched_selected_anchor_sources':len(set(matched_sources)&selected),
                          'duplicate_anchor_positions':len(expected)-tested,
                          'mixed_repeated_anchor_sources':len(mixed_sources),
                          'matching_offsets':sorted(matching_offsets),
                          'contradicting_offsets':sorted(contradicting_offsets),
                          'missing_offsets':sorted(missing_offsets),
                          'matched_anchor_sources':sorted(matched_sources,key=_rva_sort),
                          'failed_anchor_sources':sorted(failed_sources,key=_rva_sort)})
    if not pairs:
        return unusable('NO_ANCHORED_NEIGHBORS')
    pairs.sort(key=lambda p:(-p['table_hits'],p['table_misses'],-p['table_tested'],
                             _rva_sort(p['source_slot']),_rva_sort(p['target_slot'])))
    first=pairs[0]
    quality=(first['table_hits'],first['table_misses'],first['table_tested'])
    equals=sum((p['table_hits'],p['table_misses'],p['table_tested'])==quality for p in pairs)
    return {'status':'TABLE_CONTEXT_REVIEW' if first['table_tested']>=2 else 'WEAK_TABLE_CONTEXT',
            'comparable':first['table_tested']>=2,
            'table_fraction':round(first['table_hits']/first['table_tested'],5),
            'table_hits':first['table_hits'], 'table_tested':first['table_tested'],
            'table_misses':first['table_misses'],
            'anchor_offset_hits':first['anchor_offset_hits'],
            'anchor_offset_tested':first['anchor_offset_tested'],
            'unique_anchor_sources':first['unique_anchor_sources'],
            'selected_anchor_sources':first['selected_anchor_sources'],
            'matched_selected_anchor_sources':first['matched_selected_anchor_sources'],
            'duplicate_anchor_positions':first['duplicate_anchor_positions'],
            'mixed_repeated_anchor_sources':first['mixed_repeated_anchor_sources'],
            'equal_best_slot_pairs':equals,
            'source_slot_count':len(source_slots), 'target_slot_count':len(target_slots),
            'best_pair':first,
            'warning':('One vote per distinct source function, even when its pointer repeats. '
                       'Other selected sources are provisional VT anchors, not independently '
                       'verified ground truth; a shared context may be circular.')}


def _prior_context(folder,matching):
    result={}
    expected=matching_hash(matching)
    for label,filename,field in (('cfg','deep_review.json','deep'),
                                  ('xref','xref_review.json','xref'),
                                  ('short_data','data_review.json','data_xref')):
        path=report_root(folder)/filename
        if not path.is_file():
            continue
        try:
            obj=json.loads(path.read_text(encoding='utf-8'))
            if obj.get('matching_sha256')!=expected:
                continue
            index={}
            for entry in obj.get('items',[]):
                for cand in entry.get('candidates',[]):
                    index[(str(entry['section']),normalized_rva(cand['target_rva']))]=cand.get(field)
            result[label]=index
        except (ValueError,OSError,KeyError,TypeError):
            continue
    return result


def _other_evidence(c,section,rva,old):
    shape=c.get('shape') or {}
    return {'matching_rank':c.get('matching_rank'),
            'matching_score':c.get('diagnostic_score'),
            'sources':list(c.get('sources') or []),
            'vt_methods':list(c.get('vt_methods') or []),
            'bsim_similarity':c.get('bsim_similarity'),
            'bsim_confidence':c.get('bsim_confidence'),
            'shape_similarity':shape.get('similarity'),
            'cfg':old.get('cfg',{}).get((section,rva)),
            'xref':old.get('xref',{}).get((section,rva)),
            'short_data':old.get('short_data',{}).get((section,rva))}


def _cross_checks(other, table):
    """Evidence-ledger only. Channels overlap and are never treated as votes.

    No result in the old first-eight review means NOT TESTED, not negative evidence.
    """
    observations = {}
    if other.get('vt_methods'):
        observations['VT'] = 'MATCH_REPORTED'
    else:
        observations['VT'] = 'NOT_REPORTED'
    bsim = other.get('bsim_similarity')
    observations['BSIM'] = ('HIGH_SIMILARITY' if bsim is not None and bsim>=.95 else
                            'LOWER_SIMILARITY' if bsim is not None else 'NOT_REPORTED')
    cfg = other.get('cfg')
    if isinstance(cfg,dict) and cfg.get('score') is not None:
        observations['CFG'] = ('CLOSE' if cfg['score']>=.98 else
                               'DIFFERENT' if cfg['score']<=.6 else 'PARTIAL')
    else:
        observations['CFG'] = 'NOT_TESTED'
    for key, label in [('xref','XREF'),('short_data','SHORT_DATA')]:
        item=other.get(key)
        if isinstance(item,dict) and item.get('score') is not None and (item.get('total_tested') or 0)>=2:
            observations[label] = ('CONSISTENT' if item['score']>=.8 else
                                   'INCONSISTENT' if item['score']<=.25 else 'MIXED')
        else:
            observations[label] = 'NOT_TESTED'
    observations['WIDE_TABLE'] = ('CONSISTENT' if table.get('comparable') and
                                  table['table_fraction']>=.8 else
                                  'INCONSISTENT' if table.get('comparable') and
                                  table['table_fraction']<=.25 else
                                  'MIXED' if table.get('comparable') else 'NOT_TESTED')
    supportive=[label for label,state in observations.items() if state in
                ('MATCH_REPORTED','HIGH_SIMILARITY','CLOSE','CONSISTENT')]
    contradicting=[label for label,state in observations.items() if state in ('DIFFERENT','INCONSISTENT')]
    return {'observations':observations,'supporting':supportive,'contradicting':contradicting,
            'warning':'These channels partly share code features/VT anchors: counts are not independent votes.'}


def build_table_review(matching,selection,known,target,anchors,anchor_meta,old=None):
    old=old or {}
    index={str(item['section']):item for item in matching['items']}
    entries=[]
    selected_sources=set(selection['known_rvas'])
    # Never use a known interior/non-start point as a cross-entry VT anchor.
    # A VT function-entry match cannot validate the original interior RVA.
    unsuitable_sources={e['source_rva'] for e in selection['entries']
                        if e.get('interior_hint') or
                        e.get('location_status') not in ('FUNCTION_START', None)}
    for item in selection['entries']:
        section=item['section']
        original=index[section]
        prior={normalized_rva(c['target_function_rva']):c
               for c in original['matching_candidates']}
        rows=[]
        # Per-entry leave-one-out. Alias TOML sections sharing this source RVA
        # receive the same exclusion. Never use the current hypothesis as its
        # own independent table anchor.
        local_anchors={a:b for a,b in anchors.items()
                       if a!=item['source_rva'] and a not in unsuitable_sources}
        for rva in item['target_rvas']:
            c=prior[rva]
            diag=align_table_runs(known.get(item['source_rva']),target.get(rva),
                                  local_anchors,selected_sources-{item['source_rva']})
            if item.get('interior_hint'):
                diag = {**diag, 'status': 'INTERIOR_HINT_REVIEW',
                        'comparable': False,
                        'warning': ('Source RVA is manually marked INSIDE_FUNCTION. '
                                    'Function-entry pointer alignment does not identify '
                                    'the equivalent interior instruction.')}
            src=known.get(item['source_rva']) or {}
            dst=target.get(rva) or {}
            strings_a={ref['digest'] for ref in src.get('data_refs',[]) if ref.get('kind')=='STRING'}
            strings_b={ref['digest'] for ref in dst.get('data_refs',[]) if ref.get('kind')=='STRING'}
            other=_other_evidence(c,section,rva,old)
            rows.append({'target_rva':rva,'table_alignment':diag,
                         'cross_checks':_cross_checks(other,diag),
                         'strings_matching':len(strings_a&strings_b),
                         'strings_source':len(strings_a),
                         'other_evidence':other})
        rows.sort(key=lambda row:(-row['table_alignment']['table_hits'],
                                  row['table_alignment']['table_misses'],
                                  -row['table_alignment']['table_tested'],
                                  -(row['strings_matching']),
                                  row['other_evidence'].get('matching_rank') or 999999,
                                  _rva_sort(row['target_rva'])))
        valid=[r for r in rows if r['table_alignment']['comparable']]
        if not valid:
            decision='INSUFFICIENT_TABLE_EVIDENCE';top=None;tie=0;margin=None
        else:
            best=valid[0]
            score=(best['table_alignment']['table_hits'],best['table_alignment']['table_misses'],
                   best['table_alignment']['table_tested'])
            ties=[r for r in valid if
                  (r['table_alignment']['table_hits'],r['table_alignment']['table_misses'],
                   r['table_alignment']['table_tested'])==score]
            tie=len(ties)
            top=best if tie==1 else None
            second=valid[1] if len(valid)>1 else None
            margin=(best['table_alignment']['table_hits']-second['table_alignment']['table_hits']) if second else None
            if tie>1:decision='TABLE_TIE'
            elif top and top['table_alignment']['table_hits']<2:decision='INSUFFICIENT_TABLE_EVIDENCE';top=None
            elif len(valid)==1:decision='ONE_COMPARABLE'
            elif top['cross_checks']['contradicting']:
                decision='EVIDENCE_CONFLICT_REVIEW'
            elif top['target_rva']!=item['baseline_top']:decision='DIFFERENT_TABLE_LEADER_REVIEW'
            else:decision='TABLE_LEADER_REVIEW'
        entries.append({**item,'evaluated_candidates':len(rows),'comparable_candidates':len(valid),
                        'unique_table_leader':top['target_rva'] if top else None,
                        'tied_best_count':tie,'table_hit_margin':margin,
                        'decision':decision,'anchor_scope':'PER_SOURCE_LEAVE_ONE_OUT',
                        'available_vt_anchors':len(local_anchors),'candidates':rows})
    return {'schema':TABLE_SCHEMA,'matching_sha256':matching_hash(matching),
            'anchor_provenance':{**anchor_meta,
                'scope':'PER_SOURCE_LEAVE_ONE_OUT',
                'selected_other_sources_allowed_as_provisional_anchors':True,
                'known_interior_or_nonstart_anchor_excluded':len(unsuitable_sources)},
            'items':entries,'entries':len(entries),
            'total_candidates':sum(len(x['candidates']) for x in entries),
            'decision_counts':dict(Counter(x['decision'] for x in entries)),
            'policy':'diagnostic_only_no_TOML_changes_no_ground_truth',
            'warning':('Every union candidate is included. Repeated slots are deduplicated per distinct VT source function. '
                       'Selected neighbors remain provisional. Pointer runs are not proven vtables; '
                       'CFG, VT and BSim are partly correlated; no probability/verified rank claimed.')}


def _export_issues(known_rows, target_rows):
    """Expose every non-OK/partial row, including the exact requested RVA."""
    issues=[]
    for role,rows in (('known',known_rows or {}),('target',target_rows or {})):
        for rva,obj in sorted(rows.items(),key=lambda x:_rva_sort(x[0])):
            status=obj.get('status','MISSING_EXPORT')
            flags=[]
            if status!='OK':
                flags.append(status)
            if status in ('OK','TRUNCATED') and obj.get('scan_complete') is False:
                flags.append('SCAN_INCOMPLETE')
            if status in ('OK','TRUNCATED'):
                partial=sum(not z.get('run_complete',False) for z in obj.get('table_slots',[]))
                if partial:
                    flags.append('PARTIAL_POINTER_RUNS:'+str(partial))
            if flags:
                issues.append({'role':role,'rva':rva,'status':status,
                               'address_kind':obj.get('address_kind'),
                               'function_entry_rva':obj.get('function_entry_rva'),
                               'details':'; '.join(flags), 'ghidra_error':str(obj.get('error') or '')})
    return issues


def _compare_previous_review(folder,report):
    """Detect loss of supporting evidence without trusting a different DLL pair."""
    filename=report_root(folder)/'table_review.json'
    if not filename.is_file():
        return []
    try:
        old=json.loads(filename.read_text(encoding='utf-8'))
        if old.get('matching_sha256')!=report.get('matching_sha256'):
            return []
        by_section={str(i['section']):i for i in old.get('items',[])}
        changed=[]
        for entry in report['items']:
            prev=by_section.get(str(entry['section']))
            if not prev:
                continue
            old_candidates={c['target_rva']:c['table_alignment']
                            for c in prev.get('candidates',[])}
            for new in entry['candidates']:
                old_diag=old_candidates.get(new['target_rva'])
                if old_diag is None:
                    continue
                old_hits=old_diag.get('table_hits',0)
                new_hits=new['table_alignment'].get('table_hits',0)
                old_tested=old_diag.get('table_tested',0)
                new_tested=new['table_alignment'].get('table_tested',0)
                if old_tested and not new_tested:
                    reason='LOST_ALL_ANCHORS'
                elif old_hits and new_hits==0:
                    reason='LOST_ALL_MATCHES'
                elif old_hits>new_hits or old_tested>new_tested:
                    reason='SUPPORT_COUNT_CHANGED_CHECK_DEDUP'
                else:
                    continue
                changed.append({'section':entry['section'],'name':entry['name'],
                                'target_rva':new['target_rva'],
                                'old_hits':old_hits,'old_tested':old_tested,
                                'new_hits':new_hits,'new_tested':new_tested,
                                'reason':reason})
        return changed
    except (OSError, ValueError, TypeError, KeyError):
        return []


def write_table_review(folder,selection,report,known_meta,target_meta,
                       known_rows=None,target_rows=None):
    folder=report_root(folder);folder.mkdir(parents=True,exist_ok=True)
    issues=_export_issues(known_rows,target_rows)
    regressions=_compare_previous_review(folder,report)
    report['export_health']={'known':dict(Counter(x.get('status') for x in (known_rows or {}).values())),
                             'target':dict(Counter(x.get('status') for x in (target_rows or {}).values())),
                             'issue_count':len(issues),'regression_count':len(regressions)}
    report['export_issues']=issues
    report['evidence_regressions']=regressions
    atomic_json(folder/'table_selection.json',selection)
    atomic_json(folder/'table_review.json',report)
    def save_csv(name,fields,rows):
        path=folder/name;partial=folder/(name+'.partial')
        with partial.open('w',encoding='utf-8-sig',newline='') as stream:
            writer=csv.DictWriter(stream,fieldnames=fields,extrasaction='ignore')
            writer.writeheader();writer.writerows(rows)
        os.replace(partial,path)
    fields=['section','name','source_rva','baseline_top','total_union_candidates',
            'evaluated_candidates','comparable_candidates','unique_table_leader',
            'selection_reasons','interior_hint',
            'tied_best_count','table_hit_margin','decision']
    save_csv('table_summary.csv',fields,[{**e,'selection_reasons':'; '.join(e.get('selection_reasons',[]))}
                                         for e in report['items']])
    rows=[]
    for entry in report['items']:
        for c in entry['candidates']:
            t=c['table_alignment'];o=c['other_evidence']
            best=t.get('best_pair') or {}
            rows.append({'section':entry['section'],'name':entry['name'],
                         'source_rva':entry['source_rva'],'target_rva':c['target_rva'],
                         'previous_rank':o.get('matching_rank'),'previous_score':o.get('matching_score'),
                         'table_status':t['status'],'table_fraction':t.get('table_fraction'),
                         'table_tested':t['table_tested'],'table_hits':t['table_hits'],
                         'table_misses':t['table_misses'],
                         'unique_anchor_sources':t.get('unique_anchor_sources'),
                         'anchor_offset_hits':t.get('anchor_offset_hits'),
                         'anchor_offset_tested':t.get('anchor_offset_tested'),
                         'duplicate_anchor_positions':t.get('duplicate_anchor_positions'),
                         'selected_anchor_sources':t.get('selected_anchor_sources'),
                         'matched_selected_anchor_sources':t.get('matched_selected_anchor_sources'),
                         'source_slot':best.get('source_slot'),'target_slot':best.get('target_slot'),
                         'source_run_length':best.get('source_run_length'),
                         'target_run_length':best.get('target_run_length'),
                         'matching_strings':c['strings_matching'],'source_strings':c['strings_source'],
                         'vt_methods':'; '.join(o.get('vt_methods') or []),
                         'bsim_similarity':o.get('bsim_similarity'),
                         'cfg_scored':o.get('cfg') is not None,
                         'xref_scored':o.get('xref') is not None,
                         'short_data_scored':o.get('short_data') is not None,
                         'supporting_channels':'; '.join(c['cross_checks']['supporting']),
                         'contradicting_channels':'; '.join(c['cross_checks']['contradicting'])})
    detail=['section','name','source_rva','target_rva','previous_rank','previous_score',
            'table_status','table_fraction','table_tested','table_hits','table_misses',
            'unique_anchor_sources','anchor_offset_hits','anchor_offset_tested',
            'duplicate_anchor_positions','selected_anchor_sources',
            'matched_selected_anchor_sources',
            'source_slot','target_slot','source_run_length','target_run_length',
            'matching_strings','source_strings','vt_methods','bsim_similarity',
            'cfg_scored','xref_scored','short_data_scored',
            'supporting_channels','contradicting_channels']
    save_csv('table_candidates.csv',detail,rows)
    save_csv('table_export_issues.csv',
             ['role','rva','status','address_kind','function_entry_rva','details','ghidra_error'],issues)
    save_csv('table_evidence_regressions.csv',
             ['section','name','target_rva','old_hits','old_tested','new_hits','new_tested','reason'],
             regressions)
    return {'status':'ok','entries':len(report['items']),
            'candidate_rows':len(rows),'decision_counts':report['decision_counts'],
            'export_health':report['export_health'],
            'known_export':known_meta,'target_export':target_meta,
            'files':['table_selection.json','table_review.json','table_summary.csv',
                     'table_candidates.csv','table_export_issues.csv',
                     'table_evidence_regressions.csv']}


def run_table_review(ghidra_home,known_project,target_project,matching,output_dir,
                     vt_csv=None,known_md5=None,target_md5=None,progress=print,
                     location_hints=None):
    selection=select_table_targets(matching,location_hints=location_hints)
    if not selection['entries']:
        return {'status':'skipped','reason':'No ambiguous/nonstart/hinted source entries'}
    # Do NOT globally drop all selected sources: this made expanding the selection
    # erase anchors of unrelated entries and broke FileExists in v0.9.9.
    anchors,anchor_meta=load_vt_anchors(vt_csv,(),known_md5,target_md5)
    known,km=prepare_table_export(ghidra_home,known_project,selection['known_rvas'],output_dir,'known',progress)
    target,tm=prepare_table_export(ghidra_home,target_project,selection['target_rvas'],output_dir,'target',progress)
    old=_prior_context(output_dir,matching)
    review=build_table_review(matching,selection,known,target,anchors,anchor_meta,old)
    status=write_table_review(output_dir,selection,review,km,tm,known,target)
    # Derived only from validated table exports; never invokes Ghidra again.
    from app.analysis.table_structures import build_structure_review, write_structure_review
    structures=build_structure_review(review,known,target)
    produced=write_structure_review(output_dir,structures)
    status['files']+=produced
    status['structures']={k:structures[k] for k in
                          ('table_families','repeated_contexts','relative_layout_checks')}
    return status
