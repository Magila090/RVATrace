"""v0.11.0 — bounded automatic RVA candidate discovery, decision and proxy validation.

No manual candidate choice; never writes TOML. Crucially, a *selected* candidate
is NOT described as semantically verified. Provisional baseline anchors do not
become ground truth by voting for one another. Ghidra inventory is optional only
for a report-only preview; automatic acceptance requires complete inventories.
"""
from app.core.analysis_control import measured
from collections import Counter, defaultdict
from pathlib import Path
from app.reports.report_layout import report_root
import csv
import json
import math
from app.core.cache_engine import atomic_json, load_inventory, sha256
from app.analysis.structural_recovery import ri, hx, _shape

SCHEMA = 'dll_analyzer_automatic_recovery_v110_v1'
DISPATCH = 'IClientRemoteStorage::Dispatch'
HASH_FIELDS = ('byte_sha256', 'semantic_sha256', 'normalized_sha256', 'mnemonic_sha256')
MAX_DISCOVERIES = 3000
REPORT_LIMIT = 40


def _read(folder, name, required=False):
    file = report_root(folder) / name
    if not file.is_file():
        if required:
            raise FileNotFoundError('Для v0.11.0 нужен файл: '+str(file))
        return None
    return json.loads(file.read_text(encoding='utf-8-sig'))


def _validate_reports(reports):
    pair = reports['matching_review.json'].get('pair_identity')
    if not isinstance(pair, dict) or not pair.get('known_sha256') or not pair.get('target_sha256'):
        raise ValueError('Отсутствует идентичность пары DLL в matching_review')
    for key, data in reports.items():
        if key == 'analysis_summary.json' or data is None:
            continue
        if 'pair_identity' in data and data['pair_identity'] != pair:
            raise ValueError('Разные пары DLL в '+key)
    summary = reports.get('analysis_summary.json')
    if summary:
        for role, digest_key in [('known','known_sha256'),('target','target_sha256')]:
            if (summary.get(role) or {}).get('sha256') != pair[digest_key]:
                raise ValueError('SHA-256 в analysis_summary не соответствует '+role)
    return pair


def load_reports(folder):
    names = ('matching_review.json','adaptive_review.json','joint_graph_review.json',
             'structural_recovery_review.json','global_consistency_review.json',
             'table_crossvalidation_review.json','auto_location_review.json',
             'analysis_summary.json')
    reports = {n:_read(folder,n,n in names[:3]) for n in names}
    _validate_reports(reports)
    return reports


def resolve_inventories(folder, reports, known_inventory=None, target_inventory=None, cache_root=None):
    """Strict on explicit paths; optional automatic paths needn't exist after moving reports."""
    if bool(known_inventory) != bool(target_inventory):
        raise ValueError('Нужно указать ОБА инвентаря функций или не указывать ни одного')
    summary = reports.get('analysis_summary.json') or {}
    if known_inventory:
        pair = (Path(known_inventory), Path(target_inventory))
        if any(not f.is_file() for f in pair):
            raise FileNotFoundError('Указанный inventory JSONL отсутствует')
        paths = pair
    else:
        paths = tuple(Path((summary.get(role) or {}).get('inventory') or '')
                      for role in ('known','target'))
        if not all(x.is_file() for x in paths) and cache_root:
            root=Path(cache_root)
            recovered=[]
            identities=reports['matching_review.json']['pair_identity']
            for role in ('known','target'):
                sha=identities[role+'_sha256']
                matches=[]
                for inv in sorted((root/sha).glob('ghidra_*/function_inventories/inventory_*.jsonl')):
                    meta=inv.with_suffix('.meta.json')
                    if not meta.is_file():continue
                    try:
                        data=json.loads(meta.read_text(encoding='utf-8'))
                        if data.get('complete') is True and data.get('source_binary_sha256')==sha:
                            matches.append(inv)
                    except (ValueError,OSError):pass
                if len(matches)>1:
                    raise ValueError('Несколько подходящих инвентарей в кэше для '+role+
                        ': укажи точные пути inventory JSONL через CLI')
                recovered.append(matches[0] if matches else None)
            if all(recovered):paths=tuple(recovered)
        if not all(x and x.is_file() for x in paths):
            return None, None, {'mode':'REPORT_ONLY', 'reason':'FULL_INVENTORY_NOT_AVAILABLE',
                'paths':[str(x) for x in paths],
                'hint':'Select previous analysis_cache or supply --known-inventory and --target-inventory'}
    from app.core.cache_engine import INVENTORY_SCHEMA
    identities = reports['matching_review.json']['pair_identity']
    rows=[]
    for role,path in zip(('known','target'),paths):
        meta = path.with_suffix('.meta.json')
        # Ghidra owns this cache. Validate identity and content before using it.
        if not meta.is_file():
            raise RuntimeError('Отсутствует meta.json для inventory: '+str(path))
        manifest=json.loads(meta.read_text(encoding='utf-8'))
        if (manifest.get('complete') is not True or
            manifest.get('source_binary_sha256') != identities[role+'_sha256'] or
            manifest.get('inventory_sha256') != sha256(path) or
            manifest.get('inventory_schema') != INVENTORY_SCHEMA):
            raise RuntimeError('Неполный/чужой/повреждённый inventory: '+str(path))
        rr=load_inventory(path)
        if len(rr)!=manifest.get('function_count'):
            raise RuntimeError('Неверное количество строк inventory: '+str(path))
        rows.append(rr)
    return rows[0], rows[1], {'mode':'FULL_INVENTORY_VERIFIED',
        'known_count':len(rows[0]),'target_count':len(rows[1]),
        'paths':[str(x) for x in paths]}


def _calls(row):
    return {r for x in (row.get('direct_call_targets') or []) if (r:=ri(x)) is not None}


def _strings(row):
    return {x for x in (row.get('string_reference_tokens') or [])
            if isinstance(x,str) and x.startswith('S:')}


def _index(rows):
    by_rva = {r: row for row in rows if (r:=ri(row.get('rva'))) is not None}
    hash_maps={field:defaultdict(set) for field in HASH_FIELDS}
    token_maps=defaultdict(set);incoming=defaultdict(set)
    for rva, row in by_rva.items():
        for field in HASH_FIELDS:
            val=row.get(field)
            if isinstance(val,str) and len(val)==64:
                hash_maps[field][val].add(rva)
        for tok in _strings(row):
            token_maps[tok].add(rva)
        for callee in _calls(row):
            incoming[callee].add(rva)
    return {'rva':by_rva,'hash':hash_maps,'strings':token_maps,'incoming':incoming}


def _groups(adaptive):
    groups={}
    excluded=[]
    for ent in adaptive['items']:
        if ent.get('name')==DISPATCH:
            excluded.append(ent['section']); continue
        src=ri(ent.get('reference_rva'))
        if src is None:
            raise ValueError('Некорректный reference_rva в adaptive')
        group=groups.setdefault(src,{'source_rva':hx(src),'sections':[],'names':[],
            'baseline_values':set(),'missing_baseline':False})
        group['sections'].append(ent['section']);group['names'].append(ent['name'])
        if ent.get('preferred_rva'):
            group['baseline_values'].add(ri(ent['preferred_rva']))
        else:group['missing_baseline']=True
    for src, group in groups.items():
        group['baseline_ambiguous']=(len(group['baseline_values'])>1 or
            (group['baseline_values'] and group['missing_baseline']))
        group['baseline_rva']=next(iter(group['baseline_values'])) if (
            len(group['baseline_values'])==1 and not group['missing_baseline']) else None
    return groups,excluded


def _baseline_anchors(groups, reports):
    suspicious={x.get('section') for x in (reports.get('auto_location_review.json') or {}).get('items',[])
                if x.get('interpretation') in ('INSIDE_FUNCTION','SUSPECTED_INTERIOR')}
    anchors={src:g['baseline_rva'] for src,g in groups.items() if
             g['baseline_rva'] is not None and not any(s in suspicious for s in g['sections'])}
    # A target claimed by two *different* source RVA groups is not a safe anchor.
    counts=Counter(anchors.values())
    return {s:t for s,t in anchors.items() if counts[t]==1}


def _sources(reports):
    match={x['section']:x for x in reports['matching_review.json']['items']}
    structural={x['section']:x for x in (reports.get('structural_recovery_review.json') or {}).get('items',[])}
    joint={s:x for x in (reports.get('joint_graph_review.json') or {}).get('items',[])
           for s in x.get('sections',[])}
    global_map={s:x for x in (reports.get('global_consistency_review.json') or {}).get('items',[])
                for s in x.get('sections',[])}
    tables={s:x for x in (reports.get('table_crossvalidation_review.json') or {}).get('items',[])
            for s in x.get('sections',[])}
    return match,structural,joint,global_map,tables


def _pool_for_group(g, source_maps, target_index, scan=None):
    match,structural,joint,global_map,tables=source_maps
    p=defaultdict(lambda:{'origins':set(), 'matching':None, 'joint':None,
                         'table_lead':False, 'table_candidate':False})
    def add(rv,origin,c=None):
        r=ri(rv)
        if r is None:return
        data=p[r];data['origins'].add(origin)
        if origin=='MATCHING' and c is not None:
            if data['matching'] is None or (c.get('diagnostic_score') or 0)>(data['matching'].get('diagnostic_score') or 0):
                data['matching']=c
        if origin=='JOINT' and c is not None:
            if data['joint'] is None or (c.get('score') or 0)>(data['joint'].get('score') or 0):
                data['joint']=c
    for s in g['sections']:
        for c in match.get(s,{}).get('matching_candidates',[]):add(c.get('target_function_rva'),'MATCHING',c)
        for c in structural.get(s,{}).get('candidates',[]):add(c.get('target_rva'),'STRUCTURAL')
        for c in joint.get(s,{}).get('ranked_candidates',[]):add(c.get('rva'),'JOINT',c)
        for c in global_map.get(s,{}).get('top_candidates',[]):add(c.get('rva'),'GLOBAL')
        c=global_map.get(s,{}).get('global_scenario_rva')
        if c:add(c,'GLOBAL_SCENARIO')
        for c in tables.get(s,{}).get('candidates',[]):
            r=c.get('target_rva');add(r,'CROSSVALIDATION')
            if ri(r) is not None:p[ri(r)]['table_candidate']=True
        tl=tables.get(s,{}).get('leader_for_review')
        if tl:
            add(tl,'STRUCTURAL_TABLE_LEAD');p[ri(tl)]['table_lead']=True
    if scan:
        for r, how in scan.items():add(r,how)
    legacy = None
    for section in g['sections']:
        for suggested in (tables.get(section,{}).get('leader_for_review'),
                          joint.get(section,{}).get('best_rva'),
                          global_map.get(section,{}).get('global_scenario_rva')):
            if ri(suggested) is not None:
                legacy=ri(suggested);break
        if legacy is not None:break
    g['legacy_best_rva']=legacy
    # Never discard a candidate merely because a prior module displayed only top N.
    if target_index:
        missing=[r for r in p if r not in target_index['rva']]
        for r in missing:p[r]['origins'].add('MISSING_FROM_TARGET_INVENTORY')
    return p


def discover(source_rva, known_idx, target_idx, anchors):
    """Whole-DLL indexed discovery; no nearest-RVA assumptions.

    Uses provisional anchors only as graph retrieval hints. Returns a bounded
    set; truncation is reported and blocks high-confidence decisions.
    """
    if not known_idx or not target_idx or source_rva not in known_idx['rva']:
        return {}, {'status':'INVENTORY_MISSING', 'scanned_all_target':False}
    src=known_idx['rva'][source_rva]
    discoveries=defaultdict(set)
    for field in HASH_FIELDS[:3]:
        h=src.get(field)
        if not isinstance(h,str) or len(h)!=64:continue
        if len(known_idx['hash'][field].get(h,()))>4:continue
        found=target_idx['hash'][field].get(h,())
        if len(found)<=64:
            for dst in found:discoveries[dst].add('INDEX_'+field.upper())
    # Rare source strings are searched against the *entire* target inventory.
    # Rare means rare in BOTH DLLs, and no single common token can flood results.
    for tok in _strings(src):
        if (len(known_idx['strings'].get(tok,()))<=8 and
                len(target_idx['strings'].get(tok,()))<=8):
            for dst in target_idx['strings'].get(tok,()):discoveries[dst].add('INDEX_RARE_STRING')
    # Direct callers/callees of reliable *previous* anchors. No unresolved
    # candidate ever enters the anchor set, preventing recursive self-support.
    anchor_callees={anchors[s] for s in _calls(src) if s in anchors and s!=source_rva}
    for target_anchor in anchor_callees:
        if len(target_idx['incoming'].get(target_anchor,()))<=MAX_DISCOVERIES:
            for dst in target_idx['incoming'].get(target_anchor,()):
                discoveries[dst].add('INDEX_CALLS_ANCHOR')
    for src_caller in known_idx['incoming'].get(source_rva,()):
        if src_caller in anchors and src_caller!=source_rva:
            target_caller=target_idx['rva'].get(anchors[src_caller],{})
            for dst in _calls(target_caller):
                if dst in target_idx['rva']:discoveries[dst].add('INDEX_CALLED_BY_ANCHOR')
    if len(discoveries)>MAX_DISCOVERIES:
        return {}, {'status':'TOO_MANY_DISCOVERIES','scanned_all_target':False,
                    'discovered_before_limit':len(discoveries)}
    return {r:next(iter(sorted(origins))) for r,origins in discoveries.items()}, {
        'status':'COMPLETE','scanned_all_target':True,'discovered':len(discoveries),
        'evidence_types':dict(Counter(o for ors in discoveries.values() for o in ors))}


def _evaluate_candidate(source_rva, target_rva, item, known_idx, target_idx, anchors,
                        tables=None):
    match=item.get('matching') or {}
    jt=item.get('joint') or {}
    result={'rva':hx(target_rva),'origins':sorted(item['origins']),
            'families':[], 'indicators':[], 'scores':{},'support_rvas':[],
            'warnings':[],'score':0.0}
    score=0.0;families=set()
    if known_idx and target_idx:
        a=known_idx['rva'].get(source_rva)
        b=target_idx['rva'].get(target_rva)
        if a and b:
            results={}
            complexity=min(a.get('instruction_count') or 0,b.get('instruction_count') or 0)
            for field,points in [('byte_sha256',28),('semantic_sha256',15),
                                 ('normalized_sha256',11),('mnemonic_sha256',3)]:
                h=a.get(field)
                same=bool(isinstance(h,str) and len(h)==64 and h==b.get(field))
                unique=bool(same and len(known_idx['hash'][field][h])==1 and
                            len(target_idx['hash'][field][h])==1 and complexity>=8)
                results[field]={'match':same,'globally_unique':unique}
            if results['byte_sha256']['globally_unique']:
                score+=28;families.add('EXACT_MACHINE_BYTES');result['indicators'].append('UNIQUE_BYTE_SHA256')
            elif results['semantic_sha256']['globally_unique']:
                score+=15;families.add('CODE_FINGERPRINT');result['indicators'].append('UNIQUE_SEMANTIC_SHA256')
            elif results['normalized_sha256']['globally_unique']:
                score+=11;families.add('CODE_FINGERPRINT');result['indicators'].append('UNIQUE_NORMALIZED_SHA256')
            elif results['mnemonic_sha256']['globally_unique']:
                score+=3;families.add('CODE_FINGERPRINT');result['indicators'].append('UNIQUE_MNEMONIC_SHA256')
            shape=_shape(a,b)
            if shape is not None:
                score+=4*shape;result['scores']['shape']=shape
            result['scores']['hashes']=results
            out_s=_calls(a); out_t=_calls(b)
            tested_out={s for s in out_s if s in anchors and s!=source_rva}
            matched_out={s for s in tested_out if anchors[s] in out_t}
            tested_in={s for s in known_idx['incoming'].get(source_rva,()) if s in anchors and s!=source_rva}
            matched_in={s for s in tested_in if target_rva in _calls(target_idx['rva'].get(anchors[s],{}))}
            matched=matched_in|matched_out
            if matched:
                score+=7*min(len(matched),4);families.add('ANCHORED_CALL_GRAPH')
                result['support_rvas']=[hx(x) for x in sorted(matched)]
            if (a.get('direct_call_targets_truncated') is not True and
                b.get('direct_call_targets_truncated') is not True):
                missing=len((tested_out-matched_out)|(tested_in-matched_in))
                score-=4*min(missing,3)
                result['scores']['graph_missing']=missing
            else:
                result['warnings'].append('TRUNCATED_CALL_GRAPH')
            result['scores']['graph_matched']=len(matched)
            result['scores']['graph_tested']=len(tested_in|tested_out)
            shared=_strings(a)&_strings(b)
            rare=[t for t in shared if len(known_idx['strings'][t])<=8 and
                  len(target_idx['strings'][t])<=8]
            if rare:
                score+=5*min(len(rare),4);families.add('RARE_DATA_REFERENCES')
            result['scores']['rare_strings']=len(rare)
            if a.get('reference_features_truncated') or b.get('reference_features_truncated'):
                result['warnings'].append('TRUNCATED_REFERENCE_FEATURES')
            result['scores']['function_complexity_min']=complexity
        else:
            result['warnings'].append('FUNCTION_NOT_IN_INVENTORY')
    else:
        result['warnings'].append('NO_FULL_INVENTORY')
    methods=set(match.get('vt_methods') or [])
    vt_exact=bool(methods & {'Exact Function Bytes Match','Exact Function Instructions Match'})
    bs=match.get('bsim_similarity')
    strong_bsim=isinstance(bs,(float,int)) and not isinstance(bs,bool) and bs>=.98
    # Do not count VT/BSim as independent of the code-family fingerprints.
    if vt_exact or strong_bsim:
        score+=5 if vt_exact and strong_bsim else 3
        result['indicators'].append('VT_BSIM_CODE_FAMILY')
    if item['table_lead']:
        score+=10;families.add('POSITIONAL_TABLE_PAIR');result['indicators'].append('STRUCTURAL_LEAD_REVIEW')
    # Joint's score is not added: it comes from the SAME strings, code, and graph.
    if jt and jt.get('anchor_missing'):
        result['warnings'].append('JOINT_GRAPH_MISSING_ANCHORS')
    result['scores']['vt_exact']=vt_exact
    result['scores']['bsim_strong']=strong_bsim
    result['score']=round(score,3)
    result['families']=sorted(families)
    return result


def _decision(group, ranked, discovery, full_inventory, baseline_targets):
    if not ranked:return 'NO_CANDIDATES','No candidate survived the union of previous reports and discovery'
    leader=ranked[0]
    if not full_inventory:
        return 'REPORT_ONLY_LEAD','Full SHA-256 validated inventories are required for automatic checks'
    if discovery['status']!='COMPLETE':
        return 'INCOMPLETE_CANDIDATE_SEARCH',discovery['status']
    if any(w in leader['warnings'] for w in ('FUNCTION_NOT_IN_INVENTORY','TRUNCATED_CALL_GRAPH','TRUNCATED_REFERENCE_FEATURES')):
        return 'INCOMPLETE_EVIDENCE','Candidate has missing or truncated critical features'
    if ri(leader['rva']) in baseline_targets:
        return 'COLLISION_WITH_BASELINE','Target RVA already belongs to an unchanged baseline source'
    second=ranked[1] if len(ranked)>1 else None
    margin=leader['score']-second['score'] if second else leader['score']
    families=set(leader['families']);detail=leader['scores'];hashes=detail.get('hashes') or {}
    if hashes.get('byte_sha256',{}).get('globally_unique') and (
            margin>=12 and leader['score']>=26):
        return 'AUTO_SELECTED_STRONG','Unique complete machine bytes across both DLL inventories'
    independent=families&{'ANCHORED_CALL_GRAPH','RARE_DATA_REFERENCES'}
    if ('CODE_FINGERPRINT' in families and len(independent)>=1 and
            detail.get('graph_matched',0)>=2 and margin>=12 and leader['score']>=30):
        return 'AUTO_SELECTED_STRONG','Unique code fingerprint and multiple anchored graph links'
    if ('POSITIONAL_TABLE_PAIR' in families and detail.get('graph_matched',0)>=2 and
            (hashes.get('semantic_sha256',{}).get('globally_unique') or
             hashes.get('normalized_sha256',{}).get('globally_unique')) and
            margin>=12 and leader['score']>=30):
        return 'AUTO_SELECTED_STRONG','Positionally supported pair and non-table corroboration'
    if len(ranked)>1 and margin<4:
        return 'AMBIGUOUS_CANDIDATES','Leading candidates are not distinct on evaluated features'
    if 'POSITIONAL_TABLE_PAIR' in families:
        return 'STRUCTURAL_LEAD_UNCONFIRMED','Strong positional structure but independent evidence is insufficient'
    if len(ranked)==1:
        return 'SINGLE_CANDIDATE_UNCONFIRMED','Only one observed candidate; uniqueness is not proof'
    return 'RANKED_LEAD_UNCONFIRMED','Ranked lead is not sufficiently corroborated'


def _rank_group(src,g,source_maps,kidx,tidx,anchors,baseline_targets):
    dynamic,coverage=discover(src,kidx,tidx,anchors)
    pool=_pool_for_group(g,source_maps,tidx,dynamic)
    ranked=sorted((_evaluate_candidate(src,d,item,kidx,tidx,anchors)
                   for d,item in pool.items()),key=lambda x:(-x['score'],
                       0 if ri(x['rva'])==g.get('legacy_best_rva') else 1,ri(x['rva'])))
    decision,why=_decision(g,ranked,coverage,bool(kidx and tidx),baseline_targets)
    if ranked:
        top=ranked[0]
        margin=round(top['score']-ranked[1]['score'],3) if len(ranked)>1 else None
    else:top=None;margin=None
    return {'sections':g['sections'],'names':g['names'],'source_rva':g['source_rva'],
            'decision':decision,'reason':why,'best_rva':top['rva'] if top else None,
            'best_score':top['score'] if top else None,'margin':margin,
            'candidate_count':len(ranked),'candidates_explored_in_full':len(ranked),
            'discovery':coverage,'prior_lead_rva':(hx(g['legacy_best_rva'])
                if g.get('legacy_best_rva') is not None else None),
            'top_evidence':top,'candidates':ranked[:REPORT_LIMIT]}


def _test_masked_baselines(groups,srcmaps,kidx,tidx,anchors,max_tests=40):
    """Leave-one-BASELINE-group-out consistency; not a ground truth accuracy estimate."""
    if not kidx or not tidx:
        return {'mode':'UNAVAILABLE_WITHOUT_INVENTORY','tested':0,'agreements':0,'errors':0,
                'abstentions':0,'warning':'Cannot infer accuracy from previous report scores'}
    held=[]
    for src,g in measured(sorted(groups.items()), 'Группы восстановления'):
        if len(held)>=max_tests:break
        if src not in anchors:continue
        hidden={s:t for s,t in anchors.items() if s!=src}
        reserved=set(hidden.values())
        result=_rank_group(src,g,srcmaps,kidx,tidx,hidden,reserved)
        chosen=ri(result['best_rva'])
        status=('AGREES_WITH_WITHHELD_PROVISIONAL' if chosen==anchors[src]
                else 'DIFFERS_FROM_WITHHELD_PROVISIONAL' if chosen is not None
                else 'ABSTAINS')
        held.append({'source_rva':hx(src),'withheld_baseline_rva':hx(anchors[src]),
            'recovered_rva':result['best_rva'],'result':status,
            'decision':result['decision'],'candidate_count':result['candidate_count']})
    counts=Counter(x['result'] for x in held)
    return {'mode':'MASKED_PROVISIONAL_BASELINE_CONSISTENCY','tested':len(held),
            'agreements':counts['AGREES_WITH_WITHHELD_PROVISIONAL'],
            'errors':counts['DIFFERS_FROM_WITHHELD_PROVISIONAL'],
            'abstentions':counts['ABSTAINS'],
            'items':held,
            'warning':('Withheld anchors come from earlier provisional RVA choices, NOT independently '
                       'verified ground truth. They are also present among original matching candidates. '
                       'This measures internal consistency, not real-world accuracy.')}


def evaluate(reports,known_inventory=None,target_inventory=None,inventory_status=None):
    pair=_validate_reports(reports)
    if bool(known_inventory) != bool(target_inventory):
        raise ValueError('Both inventories required together')
    kidx=_index(known_inventory) if known_inventory is not None else None
    tidx=_index(target_inventory) if target_inventory is not None else None
    srcmaps=_sources(reports)
    groups,excluded=_groups(reports['adaptive_review.json'])
    anchors=_baseline_anchors(groups,reports)
    reserved=set(anchors.values())
    original_baseline={src:g['baseline_rva'] for src,g in groups.items() if g['baseline_rva'] is not None}
    results=[]
    matched_by_section=srcmaps[0]
    table_by_section=srcmaps[4]
    for src,g in measured(sorted(groups.items()), 'Проверка предложений восстановления'):
        if g['baseline_rva'] is not None and not g['baseline_ambiguous']:
            results.append({'sections':g['sections'],'names':g['names'],
                'source_rva':hx(src),'best_rva':hx(g['baseline_rva']),
                'decision':'BASELINE_PRESERVED_PROVISIONAL','reason':'No silent changes to old proposals',
                'candidate_count':0,'candidates':[], 'margin':None})
        else:
            r=_rank_group(src,g,srcmaps,kidx,tidx,anchors,reserved)
            if g['baseline_ambiguous']:
                r['decision']='ALIAS_BASELINE_CONFLICT'
                r['reason']='Different entries at same source RVA disagree; do not auto-select'
            matching_count=max((len(matched_by_section.get(sec,{}).get('matching_candidates',[]))
                                for sec in g['sections']),default=0)
            table_lead=any(table_by_section.get(sec,{}).get('leader_for_review')
                           for sec in g['sections'])
            r['upstream_matching_candidates']=matching_count
            r['workstream']=('TABLE_FAMILY_VERIFICATION' if table_lead else
                'SINGLETON_CHALLENGE' if matching_count==1 else
                'ZERO_INITIAL_CANDIDATES' if matching_count==0 else
                'MULTI_CANDIDATE_DISAMBIGUATION')
            results.append(r)
    # Cross-pending claims: no new accepted result can silently collide.
    pending=[r for r in results if r['decision']=='AUTO_SELECTED_STRONG']
    pending_counts=Counter(r['best_rva'] for r in pending)
    for r in pending:
        if pending_counts[r['best_rva']]>1:
            r['decision']='CROSS_PENDING_COLLISION'
            r['reason']='Different source groups selected the same target RVA'
    tests=_test_masked_baselines(groups,srcmaps,kidx,tidx,anchors)
    counts=Counter(x['decision'] for x in results)
    workstreams=Counter(x.get('workstream') for x in results if x.get('workstream'))
    return {'schema':SCHEMA,'pair_identity':pair,
            'inventory_status':inventory_status or {'mode':'IN_PROCESS_FULL' if kidx else 'REPORT_ONLY'},
            'summary':{'source_groups':len(groups),'excluded_dispatch_sections':excluded,
                'baseline_provisional_groups':counts['BASELINE_PRESERVED_PROVISIONAL'],
                'pending_groups':sum(x['decision']!='BASELINE_PRESERVED_PROVISIONAL' for x in results),
                'auto_selected_strong':counts['AUTO_SELECTED_STRONG'],
                'new_best_candidate_groups':sum(x['decision']!='BASELINE_PRESERVED_PROVISIONAL' and x.get('best_rva') is not None for x in results),
                'decision_counts':dict(counts),'baseline_source_rva_count':len(anchors),
                'selected_are_semantically_proven':False,
                'workstreams':dict(workstreams)},
            'items':results,'masked_baseline_check':tests,
            'warning':('AUTO_SELECTED_STRONG means automatically selected as a strong hypothesis, NOT '
                'formal semantic equivalence or permission to export. Provisional anchors are not ground truth. '
                'No TOML writing; no Dispatch matching; rank data from correlated sources is not independent.')}


def write_reports(out, payload):
    dest=report_root(out);dest.mkdir(parents=True,exist_ok=True)
    atomic_json(dest/'automatic_recovery_review.json',payload)
    header=['source_rva','name','sections','decision','workstream','best_rva','candidate_count',
            'best_score','margin','full_search','reason']
    with (dest/'automatic_recovery_summary.csv').open('w',encoding='utf-8-sig',newline='') as f:
        w=csv.DictWriter(f,fieldnames=header);w.writeheader()
        for g in payload['items']:
            w.writerow({'source_rva':g['source_rva'],'name':';'.join(g['names']),
                'sections':';'.join(g['sections']),'decision':g['decision'],
                'workstream':g.get('workstream'),
                'best_rva':g.get('best_rva'),'candidate_count':g['candidate_count'],
                'best_score':g.get('best_score'),'margin':g.get('margin'),
                'full_search':(g.get('discovery') or {}).get('status'),'reason':g['reason']})
    with (dest/'automatic_recovery_candidates.csv').open('w',encoding='utf-8-sig',newline='') as f:
        fields=['source_rva','name','candidate_rva','rank','score','families','indicators',
            'graph_matched','graph_tested','rare_strings','origins','warnings']
        w=csv.DictWriter(f,fieldnames=fields);w.writeheader()
        for g in payload['items']:
            for rank,c in enumerate(g.get('candidates') or [],1):
                details=c.get('scores') or {}
                w.writerow({'source_rva':g['source_rva'],'name':';'.join(g['names']),
                    'candidate_rva':c['rva'],'rank':rank,'score':c['score'],
                    'families':';'.join(c['families']),'indicators':';'.join(c['indicators']),
                    'graph_matched':details.get('graph_matched'),
                    'graph_tested':details.get('graph_tested'),
                    'rare_strings':details.get('rare_strings'),
                    'origins':';'.join(c['origins']),'warnings':';'.join(c['warnings'])})
    with (dest/'automatic_recovery_masked_baselines.csv').open('w',encoding='utf-8-sig',newline='') as f:
        fields=['source_rva','withheld_baseline_rva','recovered_rva','result','decision','candidate_count']
        w=csv.DictWriter(f,fieldnames=fields);w.writeheader()
        for item in payload['masked_baseline_check'].get('items',[]):
            w.writerow({k:item.get(k) for k in fields})
    return {'status':'ok',**payload['summary'],
        'inventory_mode':payload['inventory_status'].get('mode'),
        'masked_tests':payload['masked_baseline_check'].get('tested',0),
        'files':['automatic_recovery_review.json','automatic_recovery_summary.csv',
                 'automatic_recovery_candidates.csv','automatic_recovery_masked_baselines.csv']}


def run_automatic_recovery(out, known_inventory=None, target_inventory=None, progress=print,
                           inventory_paths=None, cache_root=None, ground_truth_file=None,
                           focused_ghidra=None, wrapper_ghidra=None, call_ghidra=None, transfer_ghidra=None, argument_ghidra=None, flow_ghidra=None, project_paths=None):
    """v0.12.3 unified evidence: preserve cached overlays and audit JMP independently.

    Repeated offline, focused, wrapper and call-site runs must operate on the
    same effective inventories. Never let a wrapper-only rerun drop earlier
    focused feature recovery. Neither DLLs nor TOML nor raw inventories change.
    """
    reports=load_reports(out)
    if inventory_paths is not None:
        known_inventory,target_inventory,status=resolve_inventories(
            out,reports,*inventory_paths,cache_root=cache_root)
    else:
        status={'mode':'IN_PROCESS_FULL' if known_inventory is not None else 'REPORT_ONLY'}

    from app.analysis.rva_challenge import evaluate_challenges, write_challenge_reports
    from app.analysis.evidence_resolution import evaluate_resolution, write_resolution_reports
    from app.core.cache_engine import atomic_json
    from app.analysis.evidence_union import load_union

    def calculate(krows,trows,wrappers=None):
        base=evaluate(reports,krows,trows,status)
        challenge=evaluate_challenges(reports,krows,trows,base)
        adjudication=evaluate_resolution(reports,krows,trows,base,challenge,
                                         short_wrappers=wrappers)
        return base,challenge,adjudication

    if project_paths is None and inventory_paths is not None and cache_root and status.get('paths'):
        identities=reports['matching_review.json']['pair_identity']
        selected={}
        for role, raw in zip(('known','target'),status['paths']):
            path=Path(raw).resolve()
            if path.parent.name=='function_inventories' and path.parent.parent.parent==Path(cache_root).resolve()/identities[role+'_sha256']:
                selected[role]=str(path.parent.parent)
        project_paths=selected or None

    before_union=None
    effective_known,effective_target,union_audit=load_union(
        known_inventory,target_inventory,cache_root,
        reports['matching_review.json']['pair_identity'],project_paths=project_paths)
    result,challenges,resolution=calculate(effective_known,effective_target)
    if union_audit.get('total_unique_overlays',0):
        _,_,before_union=calculate(known_inventory,target_inventory)
        atomic_json(report_root(out)/'evidence_resolution_before_union.json',before_union)
    union_audit['before_decisions']=(before_union or resolution)['summary'].get('decision_counts',{})
    union_audit['after_decisions']=resolution['summary'].get('decision_counts',{})
    before_by_source={item['source_rva']:item for item in (before_union or resolution)['items']}
    union_audit['changed_items']=[{
        'source_rva':item['source_rva'],
        'names':item['names'],
        'previous_decision':before_by_source[item['source_rva']]['decision'],
        'merged_decision':item['decision'],
        'candidate_rva':item['best_rva']}
        for item in resolution['items'] if item['source_rva'] in before_by_source and
        before_by_source[item['source_rva']]['decision']!=item['decision']]
    union_audit['changed_groups']=len(union_audit['changed_items'])

    if focused_ghidra and (effective_known is None or effective_target is None):
        raise RuntimeError('Focused Ghidra requires both SHA-verified inventories')
    focused_info={'mode':'NOT_REQUESTED','known_exported':0,'target_exported':0}
    if focused_ghidra and effective_known is not None and effective_target is not None:
        from app.analysis.focused_evidence import export_focused, merge_focused_inventory
        requests=resolution['focused_requests']
        pairs=reports['matching_review.json']['pair_identity']
        if any(requests.values()):
            if not cache_root:raise ValueError('Focused export requires analysis_cache root')
            progress('v0.12.2: repair {} source and {} target feature captures'.format(
                len(requests['known']),len(requests['target'])))
            revised=[effective_known,effective_target]
            for idx,role in enumerate(('known','target')):
                wanted=requests[role]
                if not wanted:continue
                fresh=[]
                for offset in range(0,len(wanted),200):
                    fresh+=export_focused(focused_ghidra,cache_root,pairs[role+'_sha256'],
                         wanted[offset:offset+200],out,role,progress=progress)
                revised[idx]=merge_focused_inventory(revised[idx],fresh,wanted)
            atomic_json(report_root(out)/'evidence_resolution_before_focused.json',resolution)
            effective_known,effective_target=revised
            result,challenges,resolution=calculate(effective_known,effective_target)
            focused_info={'mode':'FOCUSED_READONLY_GHIDRA_VERIFIED',
                          'known_exported':len(requests['known']),
                          'target_exported':len(requests['target']),
                          'initial_decision_counts':union_audit['after_decisions'],
                          'final_decision_counts':resolution['summary']['decision_counts']}
        else:
            focused_info={'mode':'NO_TRUNCATED_FEATURES','known_exported':0,'target_exported':0}
    resolution['focused_export']=focused_info

    from app.analysis.short_wrapper import short_requests, export_or_load, write_wrapper_reports
    selected_short=short_requests(resolution)
    wrapper_records={}
    wrapper_info={'mode':'NOT_REQUESTED','count':0,'requested':len(selected_short)}
    if (wrapper_ghidra or call_ghidra or transfer_ghidra or argument_ghidra or flow_ghidra) and (effective_known is None or effective_target is None):
        raise RuntimeError('Short-function Ghidra audit requires SHA-verified inventories')
    if (wrapper_ghidra or call_ghidra or transfer_ghidra or argument_ghidra or flow_ghidra) and not cache_root:
        raise ValueError('Short-function Ghidra audit requires analysis_cache root')
    if selected_short and effective_target is not None and cache_root:
        target_sha=reports['matching_review.json']['pair_identity']['target_sha256']
        wrapper_records,wrapper_info=export_or_load(wrapper_ghidra or call_ghidra or transfer_ghidra or argument_ghidra or flow_ghidra,
            cache_root,target_sha,selected_short,effective_target,out,progress=progress)
        if wrapper_records:
            atomic_json(report_root(out)/'evidence_resolution_before_wrapper.json',resolution)
            # CRITICAL: do not regress to known_inventory / target_inventory.
            result,challenges,resolution=calculate(effective_known,effective_target,wrapper_records)
            resolution['focused_export']=focused_info
    elif selected_short:
        wrapper_info={'mode':'CACHE_NOT_AVAILABLE','count':0,'requested':len(selected_short)}
    resolution['short_wrapper_export']=wrapper_info
    wrapper_files=write_wrapper_reports(out,result['pair_identity'],wrapper_records,
        selected_short,wrapper_info,resolution)

    from app.analysis.short_call_targets import (select_call_requests,export_or_load as export_calls,
                                    write_call_reports)
    requested_calls=select_call_requests(wrapper_records)
    call_records={};call_info={'mode':'NOT_REQUESTED','count':0,
                               'requested':len(requested_calls)}
    if requested_calls and cache_root and effective_target is not None:
        target_sha=reports['matching_review.json']['pair_identity']['target_sha256']
        call_records,call_info=export_calls(call_ghidra,cache_root,target_sha,
            requested_calls,effective_target,wrapper_records,out,progress=progress)
    elif requested_calls:
        call_info={'mode':'CACHE_NOT_AVAILABLE','count':0,'requested':len(requested_calls)}
    call_files=write_call_reports(out,result['pair_identity'],requested_calls,call_records,call_info)
    # Descriptive-only: do not promote/dismiss a candidate because the Ghidra
    # no-return flag or a direct CALL target happened to be available.
    # v0.12.3: classify actual JMP/modified registers independently from
    # Ghidra's CALL_TERMINATOR label. These observations are diagnostic only;
    # neither tail endpoints nor their wrapper entrypoints are auto-approved.
    from app.analysis.short_transfer import (select_transfer_requests,
        export_or_load as export_transfers, build_transfer_audit,
        write_transfer_reports)
    selected_transfers=select_transfer_requests(wrapper_records)
    transfer_records={}
    transfer_info={'mode':'NOT_REQUESTED','count':0,'requested':len(selected_transfers)}
    if selected_transfers and cache_root and effective_target is not None:
        target_sha=reports['matching_review.json']['pair_identity']['target_sha256']
        transfer_records,transfer_info=export_transfers(
            transfer_ghidra or argument_ghidra or flow_ghidra,cache_root,target_sha,selected_transfers,
            effective_target,out,progress=progress)
    elif selected_transfers:
        transfer_info={'mode':'CACHE_NOT_AVAILABLE','count':0,'requested':len(selected_transfers)}
    transfer_audit=build_transfer_audit(result['pair_identity'],selected_transfers,
        transfer_records,transfer_info,effective_known,effective_target,resolution)
    transfer_files=write_transfer_reports(out,transfer_audit)
    # v0.12.4: compare observed entry R8/R9 use in the old function,
    # winning target and the wrapper's final tail destination. This is an
    # evidence audit, NOT a proof of equivalence or safe competitor exclusion.
    from app.analysis.entry_argument_audit import (select_argument_requests,
        export_or_load as export_entry_arguments, build_argument_audit,
        write_argument_reports)
    argument_requests=select_argument_requests(transfer_audit)
    arg_known={};arg_target={}
    arg_known_info={'mode':'NOT_REQUESTED','count':0,'role':'known'}
    arg_target_info={'mode':'NOT_REQUESTED','count':0,'role':'target'}
    if (argument_ghidra or flow_ghidra) and (effective_known is None or effective_target is None):
        raise RuntimeError('Entry argument Ghidra audit requires SHA-verified inventories')
    if (argument_ghidra or flow_ghidra) and not cache_root:
        raise ValueError('Entry argument Ghidra audit requires analysis_cache root')
    if argument_requests['involved'] and cache_root and effective_known is not None and effective_target is not None:
        pairs=reports['matching_review.json']['pair_identity']
        arg_known,arg_known_info=export_entry_arguments(argument_ghidra or flow_ghidra,cache_root,
            pairs['known_sha256'],argument_requests['known'],effective_known,out,'known',progress)
        arg_target,arg_target_info=export_entry_arguments(argument_ghidra or flow_ghidra,cache_root,
            pairs['target_sha256'],argument_requests['target'],effective_target,out,'target',progress)
    elif argument_requests['involved']:
        arg_known_info={'mode':'CACHE_NOT_AVAILABLE','count':0,'role':'known'}
        arg_target_info={'mode':'CACHE_NOT_AVAILABLE','count':0,'role':'target'}
    arg_audit=build_argument_audit(result['pair_identity'],argument_requests,
        arg_known,arg_target,arg_known_info,arg_target_info)
    argument_files=write_argument_reports(out,arg_audit)
    # v0.12.5: conservative observed data-flow and direct-call-site audit.
    # This stage NEVER changes candidate ranks, decisions, TOML or prior reports.
    from app.analysis.argument_flow_call_audit import (select_flow_requests,
        export_or_load as export_argument_flow, build_flow_audit, write_flow_reports)
    flow_requests=select_flow_requests(arg_audit)
    flow_known={};flow_target={}
    flow_known_info={'mode':'NOT_REQUESTED','count':0,'role':'known'}
    flow_target_info={'mode':'NOT_REQUESTED','count':0,'role':'target'}
    if flow_ghidra and (effective_known is None or effective_target is None):
        raise RuntimeError('Argument-flow audit requires SHA-verified inventories')
    if flow_ghidra and not cache_root:
        raise ValueError('Argument-flow audit requires analysis_cache root')
    if (flow_requests['involved'] and cache_root and
            effective_known is not None and effective_target is not None):
        pair=reports['matching_review.json']['pair_identity']
        flow_known,flow_known_info=export_argument_flow(flow_ghidra,cache_root,
            pair['known_sha256'],flow_requests['known'],effective_known,out,'known',progress)
        flow_target,flow_target_info=export_argument_flow(flow_ghidra,cache_root,
            pair['target_sha256'],flow_requests['target'],effective_target,out,'target',progress)
    elif flow_requests['involved']:
        flow_known_info={'mode':'CACHE_NOT_AVAILABLE','count':0,'role':'known'}
        flow_target_info={'mode':'CACHE_NOT_AVAILABLE','count':0,'role':'target'}
    flow_audit=build_flow_audit(result['pair_identity'],flow_requests,
        flow_known,flow_target,flow_known_info,flow_target_info)
    flow_files=write_flow_reports(out,flow_audit)
    resolution['argument_flow_export']={'known':flow_known_info,'target':flow_target_info}
    resolution['summary']['v125_flow_comparisons']=flow_audit['summary']['audited_comparisons']
    resolution['summary']['v125_observed_nonzero_calls']=flow_audit['summary']['observed_explicit_nonzero_calls']
    resolution['entry_argument_export']={'known':arg_known_info,'target':arg_target_info}
    resolution['summary']['entry_argument_comparisons']=arg_audit['summary']['audited_comparisons']
    resolution['summary']['entry_argument_risk_observations']=arg_audit['summary']['observed_collapse_risks']
    resolution['short_transfer_export']=transfer_info
    resolution['summary']['short_transfer_records']=len(transfer_records)
    resolution['call_target_export']=call_info
    resolution['evidence_union']=union_audit
    resolution['summary']['call_target_records']=len(call_records)
    resolution['summary']['union_overlay_rows']=union_audit.get('total_unique_overlays',0)
    atomic_json(report_root(out)/'evidence_union_review.json',union_audit)

    if ground_truth_file:
        result['external_reference_comparison']=compare_external_reference(result,ground_truth_file)
    counts=write_reports(out,result)
    challenge_files=write_challenge_reports(out,challenges)
    resolution_files=write_resolution_reports(out,resolution)
    counts['files']+=challenge_files+resolution_files+wrapper_files+call_files+transfer_files+argument_files+flow_files+['evidence_union_review.json']
    if before_union is not None:counts['files'].append('evidence_resolution_before_union.json')
    if focused_info['mode']=='FOCUSED_READONLY_GHIDRA_VERIFIED':
        counts['files'].append('evidence_resolution_before_focused.json')
    if wrapper_records:counts['files'].append('evidence_resolution_before_wrapper.json')
    counts['guarded_auto_selections']=challenges['summary']['guarded_auto_selections']
    counts['blind_inventory_only_tests']=challenges['summary']['blind_tests']
    counts['v120_guarded_hypotheses']=resolution['summary']['guarded_proposals']
    counts['v120_focused_export']=focused_info['mode']
    counts['v121_short_wrapper_export']=wrapper_info['mode']
    counts['v121_short_wrapper_count']=len(wrapper_records)
    counts['v122_union_mode']=union_audit['mode']
    counts['v122_union_rows']=union_audit.get('total_unique_overlays',0)
    counts['v122_call_export']=call_info['mode']
    counts['v122_call_count']=len(call_records)
    counts['v123_transfer_export']=transfer_info['mode']
    counts['v123_transfer_count']=len(transfer_records)
    counts['v124_argument_known']=arg_known_info['mode']
    counts['v124_argument_target']=arg_target_info['mode']
    counts['v124_argument_comparisons']=arg_audit['summary']['audited_comparisons']
    counts['v124_argument_risks']=arg_audit['summary']['observed_collapse_risks']
    counts['v125_flow_known']=flow_known_info['mode']
    counts['v125_flow_target']=flow_target_info['mode']
    counts['v125_flow_comparisons']=flow_audit['summary']['audited_comparisons']
    counts['v125_flow_nonzero_calls']=flow_audit['summary']['observed_explicit_nonzero_calls']
    counts['v120_pending_groups']=resolution['summary']['pending_groups']
    counts['v120_competitor_rows']=resolution['summary']['total_competitors']
    progress('v0.12.5: {} pending groups, {} guarded hypotheses, union={}, CALL={}'.format(
        counts['v120_pending_groups'],counts['v120_guarded_hypotheses'],
        counts['v122_union_mode'],counts['v122_call_export']))
    return counts



def compare_external_reference(result, json_path):
    """Only post-hoc scoring: supplied expected RVAs never influence candidate ranking."""
    doc=json.loads(Path(json_path).read_text(encoding='utf-8'))
    if doc.get('pair_identity')!=result.get('pair_identity'):
        raise ValueError('Ground-truth JSON belongs to a different DLL pair')
    truths=doc.get('verified_sections')
    if not isinstance(truths,dict):
        raise ValueError('Expected {"pair_identity": ..., "verified_sections": {"TOML_ID":"0x..."}}')
    checks=[]
    for item in result['items']:
        entries={ri(truths[s]) for s in item['sections'] if s in truths}
        if not entries:continue
        if None in entries or len(entries)!=1:
            raise ValueError('Conflicting/invalid externally verified reference: '+str(item['sections']))
        true_rva=next(iter(entries))
        predicted=ri(item.get('best_rva'))
        accepted=item['decision']=='AUTO_SELECTED_STRONG'
        checks.append({'source_rva':item['source_rva'],'true_rva':hx(true_rva),
            'predicted_rva':item.get('best_rva'),'auto_selected':accepted,
            'correct':bool(accepted and predicted==true_rva)})
    accepted=sum(x['auto_selected'] for x in checks)
    right=sum(x['correct'] for x in checks)
    return {'evaluated_groups':len(checks),'auto_selected':accepted,'correct_auto_selected':right,
        'wrong_auto_selected':accepted-right,
        'precision_of_selected':(right/accepted if accepted else None),
        'coverage_on_supplied_verified_groups':(accepted/len(checks) if checks else None),
        'items':checks,'caveat':'Ground truth is user supplied. The program cannot independently verify its correctness.'}
