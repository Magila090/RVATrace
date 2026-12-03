"""DLL Analyzer v0.15.4: targeted, read-only RVA verification ledger.

Strictly distinguishes observed evidence, absent evidence and disproof. The
report NEVER certifies semantic equivalence or writes TOML. The known binary
pair, candidate universe and Ghidra feature caches are checked before reuse.
"""
from __future__ import annotations
import collections
import csv
import json
from pathlib import Path
from app.reports.report_layout import report_root
from app.analysis.multi_method_recovery import hx, rva, load_snapshot, verified_vt
from app.analysis.deep_dataflow_matching import operation_specific_pcode
from app.ghidra.deep_dataflow_export import load_saved as load_v152
from app.ghidra.interface_owner_export import load_saved as load_v153
from app.ghidra.extended_owner_export import load_saved as load_v154

SCHEMA = 'dll_analyzer_targeted_verification_v154_v1'
FILEEXISTS = 0x61F6F0
TICKETS = (0x72C7A0, 0x82C680)
FLUSH = 0x5B9030
CONTEXT_SOURCES = {FILEEXISTS, *TICKETS}


def site_window_evidence(old, new, vt):
    """Count independent owner-function matches and precise code-site matches.

    Match: unique reciprocal VT function; same owner-relative instruction RVA;
    same table-relative slot delta. Repeated call sites in one owner are NOT
    independent owner matches. Offset mismatch is not automatically negative.
    """
    mapped = collections.defaultdict(set)
    dst = collections.defaultdict(set)
    for ref in old.get('owner_code_refs', []):
        original = rva(ref.get('owner_rva'))
        site = rva(ref.get('site_rva'))
        if original not in vt or site is None or site < original:
            continue
        mapped[(vt[original], int(ref['delta']))].add((site - original, original, site))
    for ref in new.get('owner_code_refs', []):
        owner = rva(ref.get('owner_rva'))
        site = rva(ref.get('site_rva'))
        if owner is None or site is None or site < owner:
            continue
        dst[(owner, int(ref['delta']))].add((site - owner, site))
    matched_owner_delta = set(mapped) & set(dst)
    evidence = []
    for owner, delta in sorted(matched_owner_delta):
        local = {off: (old_owner, old_site) for off, old_owner, old_site in mapped[(owner, delta)]}
        target = {off: site for off, site in dst[(owner, delta)]}
        for offset in sorted(set(local) & set(target)):
            old_owner, old_site = local[offset]
            evidence.append({'old_owner_rva': hx(old_owner), 'target_owner_rva': hx(owner),
                             'source_site_rva': hx(old_site), 'target_site_rva': hx(target[offset]),
                             'site_offset': hx(offset), 'table_delta': delta})
    source_total = len({(key[0], key[1], offset) for key, val in mapped.items() for offset, *_ in val})
    target_total = len({(key[0], key[1], offset) for key, val in dst.items() for offset, *_ in val})
    return {'matching_owner_delta_count': len({owner for owner, _ in matched_owner_delta}),
            'exact_owner_site_count': len(evidence),
            'exact_owner_site_distinct_owners': len({e['target_owner_rva'] for e in evidence}),
            'source_mapped_sites': source_total, 'target_observed_sites': target_total,
            'source_owner_refs_truncated': bool(old.get('owner_refs_truncated')),
            'target_owner_refs_truncated': bool(new.get('owner_refs_truncated')),
            'source_slot_rva': old.get('slot_rva'), 'target_slot_rva': new.get('slot_rva'),
            'evidence': evidence}


def pair_windows(source, target, vt):
    if not source or not target:
        return None
    sw = source.get('pointer_slots') or source.get('pointer_windows') or []
    tw = target.get('pointer_slots') or target.get('pointer_windows') or []
    if not sw or not tw:
        return None
    values = [site_window_evidence(a, b, vt) for a in sw for b in tw]
    return max(values, key=lambda r: (r['exact_owner_site_distinct_owners'], r['exact_owner_site_count'],
                                     r['matching_owner_delta_count'],
                                     r['source_slot_rva'] or '', r['target_slot_rva'] or ''))


def _indexed_method(report, source):
    result = next((entry for entry in report if rva(entry.get('source_rva')) == source), None)
    if result is None:
        raise ValueError('v152 lacks required group ' + hx(source))
    return {rva(item['target_rva']): item for item in result['rows']}


def _score(row):
    if row is None or row.get('status') not in ('OBSERVED', 'LOW_INFORMATIVE_COVERAGE'):
        return None
    v = row.get('score')
    return float(v) if isinstance(v, (float, int)) else None


def _full_coverage(rows, source, expected):
    lookup = _indexed_method(rows, source)
    if set(lookup) != expected:
        raise ValueError('v152 method coverage mismatch for ' + hx(source))
    return lookup


def _legacy_matches(root, pair):
    path = root/'experimental_v153'/'experimental_v153_review.json'
    if not path.is_file():
        raise FileNotFoundError('Run v0.15.3 and preserve experimental_v153_review.json')
    d = json.loads(path.read_text(encoding='utf-8-sig'))
    if d.get('pair_identity') != pair or d.get('summary', {}).get('candidate_pairs') != 201:
        raise ValueError('v153 report wrong pair or incomplete candidate ledger')
    return d


def _call_discrepancies(v153):
    return v153.get('call_arg_discrepancies') or []


def build_report(folder, features_dir=None):
    root = report_root(folder)
    snap = load_snapshot(root)
    pair, groups = snap['pair'], snap['groups']
    vt = verified_vt(snap['vt_path'])
    v152features = load_v152(root/'experimental_v152_data', pair)
    if not v152features['known'] or not v152features['target']:
        raise ValueError('Need SHA-verified v152 feature exports for both DLLs')
    expected_old = {rva(g['source_rva']) for g in groups}
    expected_new = {rva(c['rva']) for g in groups for c in g['candidates']}
    if set(v152features['known']) != expected_old or set(v152features['target']) != expected_new:
        raise ValueError('v152 feature export does not cover exact 7-group candidate ledger')
    v152 = json.loads((root/'experimental_v152'/'experimental_v152_review.json').read_text(encoding='utf-8-sig'))
    if v152.get('pair_identity') != pair:
        raise ValueError('v152 scores belong to another DLL pair')
    v153 = _legacy_matches(root, pair)
    saved_v153 = load_v153(root/'experimental_v153_data', pair)
    requested_old = expected_old & CONTEXT_SOURCES
    requested_new = {rva(c['rva']) for g in groups if rva(g['source_rva']) in requested_old for c in g['candidates']}
    if set(saved_v153['known']) != requested_old or set(saved_v153['target']) != requested_new:
        raise ValueError('v153 owner Ghidra records incomplete')
    exported_v154 = load_v154(Path(features_dir or root/'experimental_v154_data'), pair)
    if bool(exported_v154['known']) != bool(exported_v154['target']):
        raise ValueError('v154 only one DLL exported; cannot compare')
    enhanced = bool(exported_v154['known'])
    if enhanced and (set(exported_v154['known']) != requested_old or set(exported_v154['target']) != requested_new):
        raise ValueError('v154 owner export missing source/target competitors')
    # Full candidate-set consistency is important: no missing rival can be
    # treated as a negative, and new suggested winners cannot be invented.
    v153_candidates = collections.defaultdict(set)
    for row in v153['table_candidates']:
        v153_candidates[rva(row['source_rva'])].add(rva(row['target_rva']))
    for g in groups:
        s = rva(g['source_rva'])
        if s in CONTEXT_SOURCES and v153_candidates[s] != {rva(c['rva']) for c in g['candidates']}:
            raise ValueError('v153 table candidate coverage changed for ' + hx(s))

    call_scores, pcode_scores = v152['method_reports']['vt_ordered_callsite_profiles'], v152['method_reports']['operation_specific_pcode']
    old_153 = { (rva(row['source_rva']), rva(row['target_rva'])): row for row in v153['table_candidates']}
    out_groups, ledger, owner_sites = [], [], []
    for group in groups:
        s = rva(group['source_rva'])
        name = ','.join(group['names'])
        candidates = {rva(c['rva']) for c in group['candidates']}
        callrows = _full_coverage(call_scores, s, candidates)
        pcoderows = _full_coverage(pcode_scores, s, candidates)
        rows = []
        for t in sorted(candidates):
            callscore = _score(callrows[t]);pcodescore = _score(pcoderows[t])
            tab = old_153.get((s,t), {})
            selected = None
            if s in CONTEXT_SOURCES:
                a = (exported_v154['known'][s] if enhanced else saved_v153['known'][s])
                b = (exported_v154['target'][t] if enhanced else saved_v153['target'][t])
                selected = pair_windows(a,b,vt)
            sites = (selected or {}).get('evidence',[])
            for site in sites:
                owner_sites.append({'name':name,'source_rva':hx(s),'target_rva':hx(t),**site})
            record = {'name':name,'source_rva':hx(s),'target_rva':hx(t),
                      'previous_best':hx(group.get('best_rva')),
                      'call_score':callscore,'call_status':callrows[t]['status'],
                      'pcode_score':pcodescore,'pcode_status':pcoderows[t]['status'],
                      'exact_slot_anchors':tab.get('exact_slot_anchors'),
                      'wrong_slot_best_shift':tab.get('wrong_slot_best_shift'),
                      'wrong_slot_shifted_anchors':tab.get('wrong_slot_shifted_anchors'),
                      'matching_owner_functions':(selected or {}).get('matching_owner_delta_count'),
                      'matching_owner_site_functions':(selected or {}).get('exact_owner_site_distinct_owners'),
                      'matching_owner_sites':(selected or {}).get('exact_owner_site_count'),
                      'source_owner_refs_truncated':(selected or {}).get('source_owner_refs_truncated'),
                      'target_owner_refs_truncated':(selected or {}).get('target_owner_refs_truncated'),
                      'source_slot_rva':(selected or {}).get('source_slot_rva'),
                      'target_slot_rva':(selected or {}).get('target_slot_rva'),
                      'observation_coverage':('NO_TABLE_WINDOWS' if selected is None
                            else 'TRUNCATED_OWNER_REFS' if (selected['source_owner_refs_truncated'] or selected['target_owner_refs_truncated'])
                            else 'NEW_GHIDRA_EXPORT_COMPLETE' if enhanced else 'V153_WINDOW_OBSERVED'),
                      'excluded_as_wrong':False}
            rows.append(record);ledger.append(record)
        if s == FILEEXISTS:
            key = lambda x:(x['matching_owner_site_functions'] or 0,x['matching_owner_sites'] or 0,
                            x['matching_owner_functions'] or 0,x['call_score'] or -1,x['pcode_score'] or -1)
        elif s in TICKETS:
            key = lambda x:(x['exact_slot_anchors'] or 0,x['matching_owner_site_functions'] or 0,
                            x['call_score'] if x['call_score'] is not None else -1)
        else:
            key = lambda x:(x['call_score'] if x['call_score'] is not None else -1,
                            x['pcode_score'] if x['pcode_score'] is not None else -1)
        ordered = sorted(rows, key=lambda row:(key(row),-(rva(row['target_rva']) or 0)),reverse=True)
        leading = ordered[0]; runner = ordered[1] if len(ordered)>1 else None
        # Equal evidence is unresolved; never arbitrarily take the earlier RVA.
        tie = bool(runner and key(leading)==key(runner))
        if tie:
            decision = 'TIED_EVIDENCE_NO_DECISION'
        elif s == FILEEXISTS:
            decision = ('OWNER_SITE_LEAD_NEEDS_IDENTITY_CHECK'
                        if (leading['matching_owner_site_functions'] or 0)>=3 else 'NO_UNIQUE_INTERFACE_OWNER')
        elif s in TICKETS:
            decision = ('EXACT_SLOT_LEAD_NEEDS_INTERFACE_CHECK'
                        if (leading['exact_slot_anchors'] or 0)>=5 else 'AMBIGUOUS_TICKET_INTERFACE')
        elif s == FLUSH:
            decision = 'CALL_ARGUMENT_CONFLICTS_REVIEW_REQUIRED'
        else:
            decision = ('MULTIPLE_STATIC_FEATURES_NEED_CONTROL'
                        if leading['call_score'] is not None and leading['pcode_score'] is not None else
                        'INSUFFICIENT_COMPARABLE_FEATURES')
        group_report = {'source_rva':hx(s),'name':name,'candidate_count':len(rows),
          'previous_best_rva':hx(group.get('best_rva')),'targeted_leader_rva':None if tie else leading['target_rva'],
          'runner_rva':runner['target_rva'] if runner else None,
          'changed_from_previous':not tie and rva(group.get('best_rva'))!=rva(leading['target_rva']),
          'decision':decision,'confirmed_rva':None,'rejected_rvas':[],
          'call_covered':sum(x['call_score'] is not None for x in rows),
          'pcode_covered':sum(x['pcode_score'] is not None for x in rows),
          'table_window_covered':sum(x['source_slot_rva'] is not None for x in rows),
          'top_owner_site_functions':leading['matching_owner_site_functions'],
          'top_owner_site_count':leading['matching_owner_sites'],
          'top_exact_slot_anchors':leading['exact_slot_anchors'],
          'owner_source_truncated':leading['source_owner_refs_truncated'],
          'owner_target_truncated':leading['target_owner_refs_truncated'],
          'first_rivals':[{'target_rva':x['target_rva'],'call_score':x['call_score'],
              'pcode_score':x['pcode_score'],'owner_site_functions':x['matching_owner_site_functions'],
              'exact_slot_anchors':x['exact_slot_anchors'],'coverage':x['observation_coverage']} for x in ordered[:5]]}
        out_groups.append(group_report)

    # Same input source for the original and target means high scores correlate.
    # This is a *diagnostic* ledger, not a likelihood or confidence percentage.
    flush_details = []
    for row in _call_discrepancies(v153):
        if rva(row.get('source_rva')) == FLUSH:
            flush_details.append(row)
    summary = {'groups':len(out_groups),'candidate_pairs':len(ledger),
        'enhanced_ghidra_export':enhanced,'reciprocal_vt_anchors':len(vt),
        'owner_site_matches':len(owner_sites),
        'pending_interface_checks':sum(x['decision'] in ('OWNER_SITE_LEAD_NEEDS_IDENTITY_CHECK','EXACT_SLOT_LEAD_NEEDS_INTERFACE_CHECK') for x in out_groups),
        'new_semantically_confirmed_rvas':0,'toml_writes':0,
        'discrepancy_sites_for_flush_candidates':len(flush_details)}
    return {'schema':SCHEMA,'pair_identity':pair,'summary':summary,'groups':out_groups,
       'candidate_ledger':ledger,'owner_site_matches':owner_sites,
       'flush_argument_discrepancies':flush_details,
       'limitations':[
          'VT, P-code and CALL evidence are correlated static observations; no semantic equivalence was proved.',
          'Owner-reference matches can come from related arrays or subobjects, not necessarily the same interface identity.',
          'Truncated v153 refs are NOT negative evidence; v154 export increases per-table ref cap from 64 to 512.',
          'No competitor is rejected simply for missing a feature, and no TOML or prior output is modified.',
          'Dispatch is excluded by the original unresolved candidate snapshot.']}


def write_report(folder,doc):
    path=report_root(folder)/'experimental_v154';path.mkdir(parents=True,exist_ok=True)
    (path/'experimental_v154_review.json').write_text(json.dumps(doc,ensure_ascii=False,indent=2)+'\n',encoding='utf-8')
    def write_csv(filename,rows,fields):
        with (path/filename).open('w',newline='',encoding='utf-8-sig') as f:
            writer=csv.DictWriter(f,fieldnames=fields,extrasaction='ignore');writer.writeheader()
            for row in rows:
                writer.writerow({k:json.dumps(row.get(k),ensure_ascii=False) if isinstance(row.get(k),(dict,list,tuple)) else row.get(k) for k in fields})
    write_csv('experimental_v154_summary.csv',doc['groups'],
        ['name','source_rva','previous_best_rva','targeted_leader_rva','runner_rva','changed_from_previous','decision',
         'candidate_count','call_covered','pcode_covered','table_window_covered','top_owner_site_functions',
         'top_owner_site_count','top_exact_slot_anchors','owner_source_truncated','owner_target_truncated'])
    write_csv('experimental_v154_candidate_ledger.csv',doc['candidate_ledger'],
        ['name','source_rva','target_rva','previous_best','call_score','call_status','pcode_score','pcode_status',
         'exact_slot_anchors','wrong_slot_best_shift','wrong_slot_shifted_anchors','matching_owner_functions',
         'matching_owner_site_functions','matching_owner_sites','observation_coverage',
         'source_slot_rva','target_slot_rva','excluded_as_wrong'])
    write_csv('experimental_v154_owner_sites.csv',doc['owner_site_matches'],
        ['name','source_rva','target_rva','old_owner_rva','target_owner_rva','source_site_rva',
         'target_site_rva','site_offset','table_delta'])
    write_csv('experimental_v154_flush_arg_discrepancies.csv',doc['flush_argument_discrepancies'],
        ['name','source_rva','target_rva','old_site','target_site','callee_rva','old_offset',
         'target_offset','different_registers','old_args','target_args'])
    instructions = [
       'DLL Analyzer v0.15.4 — адресная проверка семи RVA',
       '================================================',
       'Все адреса являются структурными гипотезами. TOML НЕ изменяется.',
       'Вкладка CSV содержит все 201 пары; отсутствие сведений НЕ означает неверный RVA.','']
    for g in doc['groups']:
        instructions += [g['name']+' ('+g['source_rva']+'):',
             '  лидер: '+str(g['targeted_leader_rva'])+'; прошлый: '+str(g['previous_best_rva']),
             '  статус: '+g['decision'],
             '  охват CALL/P-code/таблиц: '+str(g['call_covered'])+'/'+str(g['pcode_covered'])+'/'+str(g['table_window_covered'])+' из '+str(g['candidate_count']),
             '  конкуренты: '+', '.join(x['target_rva'] for x in g['first_rivals'][1:3]),'']
    instructions += ['Приоритет: 1) FileExists: подтвердить принадлежность одной таблице и индекс метода.',
       '2) Ticket-функции: проверить слот с учетом разных смещений соседних методов.',
       '3) FlushToDisk: проверить различия регистра R8/R9 и передаваемых констант.',
       '4) RecvPkt, OptedInMask, BuildSpawnEnvBlock: контрольные проверки на независимых функциях.','',
       'Никаких новых доказанных RVA программа не утверждает.']
    (path/'experimental_v154_checklist.txt').write_text('\n'.join(instructions)+'\n',encoding='utf-8')
    return str(path)


def run(folder,features_dir=None):
    doc=build_report(folder,features_dir)
    dest=write_report(folder,doc)
    return {**doc['summary'],'report_dir':dest,'report_path':str(Path(dest)/'experimental_v154_review.json')}
