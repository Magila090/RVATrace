"""v0.15.8: pair-bound proposal ledger and opt-in full TOML export.

The plan uses only the most recent, SHA-bound available outputs. It NEVER
silently mixes source and target RVA. A valid full TOML requires ALL rows,
verifiable executable target bytes and explicit user confirmation. Signatures
retain original wildcard slots (without claiming new relocations are safe).
"""
import csv
import hashlib
import json
import os
from pathlib import Path
from app.reports.report_layout import report_root
from app.core.cache_engine import sha256, atomic_json
from app.core.reference_audit import parse_reference
from app.core.pe_validation import PEImage
from app.reports.rva_export import (_parse_rva,_hx,_read_json,_exe_regions,_executable_read,
                        _mask_signature,_signature_occurrences,_replace_toml_fields)

SCHEMA='dll_analyzer_final_rva_plan_v158_v1'


def _paired_doc(path,pair):
    if not path.is_file():return None
    d=_read_json(path)
    return d if d.get('pair_identity')==pair else None


def _mapping(root,pair):
    """Each proposal is traceable; later exploratory analyses have precedence."""
    mapping={}
    def propose(old,target,provenance,decision,rank):
        old=_parse_rva(old);target=_parse_rva(target)
        if old is None or target is None:return
        prev=mapping.get(old)
        if prev is None or rank>prev['priority']:
            mapping[old]={'rva':target,'source':provenance,'decision':decision,'priority':rank}
    strategy=_paired_doc(root/'strategy_fusion_review.json',pair)
    if strategy:
        # Read the pair-bound JSON itself, not a CSV potentially left from a
        # previous run. Baselines + groups are the full 46-group snapshot.
        for item in strategy.get('baseline_proposals',[]):
            propose(item.get('source_rva'),item.get('best_rva'),
                    'STRATEGY_FUSION_BASELINE','BASELINE_PRESERVED_PROVISIONAL',40)
        for item in strategy.get('groups',[]):
            propose(item.get('source_rva'),item.get('best_rva'),
                    'STRATEGY_FUSION',item.get('status',''),41)
    matching=_paired_doc(root/'matching_review.json',pair)
    if matching:
        for row in matching.get('items',[]):
            propose(row.get('reference_rva'),row.get('matching_top_rva'),'MATCHING_REVIEW',row.get('decision',''),10)
    local=_paired_doc(root/'local_alignment_review.json',pair)
    if local:
        for row in local.get('items',[]):
            if row.get('decision')=='LOCAL_PREFERRED_REVIEW':
                propose(row.get('reference_rva'),row.get('local_top_review'),'LOCAL_PREFERRED_REVIEW',row['decision'],20)
    adaptive=_paired_doc(root/'adaptive_review.json',pair)
    if adaptive:
        for row in adaptive.get('items',[]):
            if row.get('decision') in ('CROSS_METHOD_CANDIDATE_REVIEW','BOUNDARY_OR_SPARSE_REVIEW'):
                propose(row.get('reference_rva'),row.get('preferred_rva'),'ADAPTIVE',row['decision'],21)
    # v0.15.8.1: the earlier one-click pipeline passed inventory LISTS rather
    # than JSONL paths to Caller First and thus skipped Strategy Fusion. Do not
    # discard the SHA-bound, complete global shortlist when it is the ONLY
    # source for a missing RVA. Structural evidence remains provisional.
    global_doc=_paired_doc(root/'global_consistency_review.json',pair)
    joint_doc=_paired_doc(root/'joint_graph_review.json',pair)
    if global_doc and joint_doc:
        joint_by_src={_parse_rva(x.get('source_rva')):x for x in joint_doc.get('items',[])}
        for item in global_doc.get('items',[]):
            old=_parse_rva(item.get('source_rva'))
            target=_parse_rva(item.get('global_scenario_rva'))
            other=joint_by_src.get(old)
            if (old is None or target is None or old in mapping or not other
                or item.get('decision')!='GLOBAL_CONTEXT_LEAD_REVIEW'
                or item.get('baseline_target_collision') is True
                or item.get('chosen_evidence',{}).get('baseline_target_collision') is True
                or not isinstance(item.get('candidate_count'),int)
                or not 2 <= item['candidate_count'] <= 5000
                or item.get('candidates_evaluated')!=item['candidate_count']
                or not isinstance(item.get('global_margin'),(float,int))
                or item['global_margin']<3.0
                or not isinstance(item.get('chosen_evidence',{}).get('rare_strings'),int)
                or item['chosen_evidence']['rare_strings']<5
                or _parse_rva(other.get('best_rva'))!=target
                or not isinstance(other.get('margin'),(float,int))
                or other['margin']<3.0):
                continue
            propose(old,target,'GLOBAL_JOINT_RECOVERY_PROVISIONAL',
                    'COMPLETE_RIVAL_COVERAGE_CONSISTENT_GLOBAL_JOINT_LEAD',9)
    v154=_paired_doc(root/'experimental_v154'/'experimental_v154_review.json',pair)
    if v154:
        for g in v154.get('groups',[]):
            if g.get('decision') in ('OWNER_SITE_LEAD_NEEDS_IDENTITY_CHECK','EXACT_SLOT_LEAD_NEEDS_INTERFACE_CHECK','MULTIPLE_STATIC_FEATURES_NEED_CONTROL'):
                propose(g.get('source_rva'),g.get('targeted_leader_rva'),'V154_TARGETED',g['decision'],50)
    dispatch=_paired_doc(root/'dispatch_v158_review.json',pair)
    if dispatch:
        from app.analysis.dispatch_resolver import reviewed_dispatch_choice
        dispatch=reviewed_dispatch_choice(dispatch)
    if dispatch and dispatch.get('selected_rva'):
        propose(dispatch.get('source_rva'),dispatch['selected_rva'],'DISPATCH_INSTRUCTION_ALIGNMENT',dispatch['status'],65)
    return mapping,dispatch


def build_plan(source_toml,known_dll,target_dll,result_dir):
    root=report_root(result_dir).expanduser().resolve()
    source=Path(source_toml).expanduser().resolve();known=Path(known_dll).expanduser().resolve();target=Path(target_dll).expanduser().resolve()
    if not (source.is_file() and known.is_file() and target.is_file()):
        raise ValueError('Нужны оба DLL, исходный TOML и текущая папка результатов')
    summary=_read_json(root/'analysis_summary.json')
    pair={'known_sha256':sha256(known),'target_sha256':sha256(target)}
    if pair['known_sha256']==pair['target_sha256'] or any(summary.get(k,{}).get('sha256')!=pair[v] for k,v in
            [('known','known_sha256'),('target','target_sha256')]):
        raise ValueError('SHA-256 выбранных DLL не совпадают с текущим анализом')
    refs=parse_reference(source)
    if summary.get('toml_reference',{}).get('entries')!=len(refs):
        raise ValueError('Количество записей TOML изменилось после анализа')
    # Pair SHA on its own is insufficient if the user loaded a different
    # reference TOML with the same entry count: compare names/RVAs to current
    # analysis reference_validation.csv.
    validation=root/'reference_validation.csv'
    if not validation.is_file():raise ValueError('Нет актуального reference_validation.csv')
    seen={}
    with validation.open(encoding='utf-8-sig',newline='') as fp:
        for row in csv.DictReader(fp):
            seen[row['section']]=(row['name'],_parse_rva(row['reference_rva']),row['signature_check'])
    if {(r['section'],r['name'],r['old_rva']) for r in refs}!={(s,n,r) for s,(n,r,_status) in seen.items()}:
        raise ValueError('Набор секций/старых RVA не совпадает с результатом анализа')
    proposals,dispatch=_mapping(root,pair)
    pe=PEImage(target);old_pe=PEImage(known);regions=_exe_regions(pe);old_regions=_exe_regions(old_pe)
    if not regions or not old_regions:raise ValueError('Нет исполняемых PE-секций')
    rows=[]
    for ref in refs:
        src=ref['old_rva'];sec=ref['section'];selection=proposals.get(src)
        warn=[]
        # The generic function-top mapper may point to a related but different
        # internal site. Dispatch MUST be selected by our exact instruction
        # alignment, never just a matching/VT suggestion.
        if ref['name'].rsplit('::',1)[-1].lower()=='dispatch' and not (
                dispatch and dispatch.get('selected_rva') and
                _parse_rva(dispatch.get('source_rva'))==src):
            selection=None
            warn.append('DISPATCH_INSTRUCTION_SITE_NOT_VALIDATED')
        new=selection['rva'] if selection else None
        source_bytes=_executable_read(old_pe,old_regions,src,ref['signature_bytes'])
        if seen[sec][2]!='SIGNATURE_MATCH' or source_bytes is None or any(
                a!='??' and int(a,16)!=source_bytes[i] for i,a in enumerate(ref['signature'].split())):
            warn.append('SOURCE_SIGNATURE_INVALID')
        if new is None:warn.append('MISSING_TARGET_RVA')
        target_bytes=_executable_read(pe,regions,new,ref['signature_bytes']) if new is not None else None
        sig=None;uniqueness='NOT_TESTED'
        if new is not None and target_bytes is None:warn.append('NEW_RVA_NOT_EXECUTABLE')
        if target_bytes is not None:
            sig,_=_mask_signature(ref['signature'],target_bytes)
            uniqueness,count=_signature_occurrences(pe,regions,sig)
            if uniqueness!='UNIQUE':warn.append('SIGNATURE_'+uniqueness)
            if sum(x!='??' for x in sig.split())<6:warn.append('SIGNATURE_SHORT_ANCHOR')
            if ref['signature_wildcards']:warn.append('WILDCARDS_INHERITED_FROM_OLD_SIG')
        if selection is not None:warn.append('PROVISIONAL_RVA_REQUIRES_REVIEW')
        if selection is not None and selection['source']=='DISPATCH_INSTRUCTION_ALIGNMENT' and (
                dispatch and dispatch.get('status')=='SHORT_WINDOW_PROVISIONAL_LEAD'):
            warn.append('DISPATCH_SHORT_WINDOW_NOT_SEMANTICALLY_VERIFIED')
        if selection is not None and selection['source']=='GLOBAL_JOINT_RECOVERY_PROVISIONAL':
            warn.append('GLOBAL_JOINT_PROVISIONAL_WITHOUT_STRATEGY_FUSION')
        rows.append({'section':sec,'name':ref['name'],'source_rva':_hx(src),
            'target_rva':_hx(new) if new is not None else '',
            'old_sig':ref['signature'],'new_sig':sig,'sig_uniqueness':uniqueness,
            'provenance':selection['source'] if selection else 'NONE',
            'decision':selection['decision'] if selection else 'NO_CANDIDATE',
            'valid_target_bytes':bool(target_bytes is not None),
            'source_signature_valid':'SOURCE_SIGNATURE_INVALID' not in warn,
            'warnings':warn})
    # Identical old RVA aliases MUST have identical target RVAs; different
    # old RVA entries must not silently collapse onto a single target RVA.
    by_old={};by_new={}
    for r in rows:
        by_old.setdefault(r['source_rva'],set()).add(r['target_rva'])
        if r['target_rva']:by_new.setdefault(r['target_rva'],set()).add(r['source_rva'])
    for r in rows:
        if len(by_old[r['source_rva']])>1:r['warnings'].append('SOURCE_ALIAS_DIVERGED')
        if r['target_rva'] and len(by_new[r['target_rva']])>1:r['warnings'].append('TARGET_COLLISION_DISTINCT_SOURCES')
    missing=[r['section'] for r in rows if not r['target_rva'] or not r['valid_target_bytes'] or
              not r['source_signature_valid'] or any('COLLISION' in x or 'DIVERGED' in x for x in r['warnings'])]
    fingerprint={'schema':SCHEMA,'pair':pair,'source_toml_sha256':sha256(source),
                 'mapping':[(r['section'],r['source_rva'],r['target_rva'],r['new_sig']) for r in rows]}
    token=hashlib.sha256(json.dumps(fingerprint,sort_keys=True).encode()).hexdigest()
    return {'schema':SCHEMA,'pair_identity':pair,'source_toml_path':str(source),
        'source_toml_sha256':sha256(source),'known_dll_path':str(known),'target_dll_path':str(target),
        'result_dir':str(root),'proposal_sha256':token,'rows':rows,
        'summary':{'total':len(rows),'mapped':sum(bool(r['target_rva']) for r in rows),
                   'safe_to_write':len(missing)==0,'blocking_sections':missing,
                   'provisional':sum('PROVISIONAL_RVA_REQUIRES_REVIEW' in r['warnings'] for r in rows),
                   'nonunique_signatures':sum(r['sig_uniqueness']!='UNIQUE' for r in rows)},
        'note':'All mappings are provisional and must be reviewed. Signatures inherit old wildcard positions; no new relocation safety is asserted.'}


def format_full_export_confirmation(summary):
    """User-visible prompt; use the exact build_plan summary schema.

    Keeping this in a tested, UI-independent function prevents GUI-only
    KeyError failures after an otherwise valid 48/48 RVA plan has been made.
    """
    return (
        'Доступны RVA и sig для всех {total} записей.\n'
        'Из них {provisional} остаются предварительными, '
        'сигнатур неуникальных или с непроверенной уникальностью: {nonunique_signatures}.\n\n'
        'Сформировать TOML с этими кандидатами? Исходный файл останется неизменным.'
    ).format(**summary)


def write_plan(plan):
    folder=report_root(plan['result_dir']);atomic_json(folder/'rva_final_v158_review.json',plan)
    path=folder/'rva_final_v158_review.csv'
    with path.open('w',encoding='utf-8-sig',newline='') as fp:
        columns=['section','name','source_rva','target_rva','provenance','decision','new_sig','sig_uniqueness','valid_target_bytes','warnings']
        writer=csv.DictWriter(fp,fieldnames=columns,extrasaction='ignore');writer.writeheader()
        for r in plan['rows']:writer.writerow({**r,'warnings':'; '.join(r['warnings'])})
    return path


def save_full_toml(plan,destination,approved=False):
    if approved is not True:raise ValueError('Нужна явная проверка/подтверждение пользователем')
    if not plan['summary']['safe_to_write']:
        raise ValueError('Неполный список RVA: '+', '.join(plan['summary']['blocking_sections']))
    source=Path(plan['source_toml_path']);target=Path(plan['target_dll_path'])
    dest=Path(destination).expanduser().resolve()
    if dest.suffix.lower()!='.toml' or dest==source or dest.exists():
        raise ValueError('Выбери новый несуществующий *.toml, не исходный файл')
    audit=dest.with_suffix('.export.json')
    if audit.exists():raise FileExistsError('Журнал экспорта уже существует')
    actual=build_plan(source, plan['known_dll_path'],target,plan['result_dir'])
    if actual['proposal_sha256']!=plan['proposal_sha256']:
        raise ValueError('Выбранные RVA/файлы изменились после предпросмотра')
    raw=source.read_bytes();bom=b'\xef\xbb\xbf' if raw.startswith(b'\xef\xbb\xbf') else b''
    text=raw[len(bom):].decode('utf-8')
    changes={r['section']:{'rva':r['target_rva'],'sig':r['new_sig']} for r in plan['rows']}
    updated=_replace_toml_fields(text,changes)
    import tomllib
    parsed=tomllib.loads(updated)
    if len(parsed)!=len(plan['rows']):raise ValueError('TOML потерял секции')
    for r in plan['rows']:
        if parsed[r['section']]['rva']!=r['target_rva'] or parsed[r['section']]['sig']!=r['new_sig'] or parsed[r['section']]['name']!=r['name']:
            raise ValueError('Повреждена запись TOML: '+r['section'])
    tmp=dest.with_suffix('.toml.partial')
    if tmp.exists():raise RuntimeError('Незавершённый экспорт: '+str(tmp))
    dest.parent.mkdir(parents=True,exist_ok=True)
    with tmp.open('xb') as fp:fp.write(bom+updated.encode('utf-8'))
    os.replace(tmp,dest)
    atomic_json(audit,{'schema':SCHEMA,'pair_identity':plan['pair_identity'],
            'reference_sha256':plan['source_toml_sha256'], 'proposal_sha256':plan['proposal_sha256'],
            'exported_sha256':sha256(dest),'provisional':True,'warnings':
            {r['section']:r['warnings'] for r in plan['rows']}})
    return {'toml':str(dest),'audit':str(audit),'sha256':sha256(dest),'provisional':True}


def _find_known(plan):
    path=report_root(plan['result_dir'])/'analysis_summary.json'
    summary=_read_json(path)
    known=Path(summary['known']['path'])
    if not known.exists():raise FileNotFoundError('Исходная DLL не найдена: '+str(known))
    return known
