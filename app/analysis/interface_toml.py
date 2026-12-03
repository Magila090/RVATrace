"""v0.15.9.1: wrapper-first, then full-run vtable selection and export.

No inferred ABI/funcHash/fencepost and no automatic TOML mutation. A known,
SHA-bound pair, verified old pointer slots, exact VT matches, and consensus on
actual target PE pointers form a defensible address proposal. Incomplete or
inconsistent virtual tables never yield an invented export.
"""
from __future__ import annotations

import csv
import hashlib
import json
import os
import re
import struct
import tomllib
from collections import defaultdict
from pathlib import Path
from app.reports.report_layout import report_root

from app.core.cache_engine import sha256, atomic_json
from app.core.pe_validation import PEImage
from app.reports.rva_final import _mapping

SCHEMA='dll_analyzer_interface_toml_v159_v1'
HEX=re.compile(r'0[xX][0-9A-Fa-f]+\Z')
EXACT_TOLERANCE=0.999999
MAX_SLOTS=256
MIN_ANCHORS_FOR_VTABLE=2
MAX_CANDIDATE_TABLES=100000  # safety cap AFTER scanning, not 512 unfiltered refs
MIN_SPARSE_SOURCE_RUN=16
MIN_SPARSE_TARGET_COVERAGE=.92


def _hex(n):
    return '0x{:X}'.format(n)


def _int(value):
    if isinstance(value,bool):return None
    if isinstance(value,int):return value if 0<=value<=0xFFFFFFFFFFFFFFFF else None
    return int(value,16) if isinstance(value,str) and HEX.fullmatch(value) else None


def parse_template(path):
    path=Path(path).expanduser().resolve()
    with path.open('rb') as fp: content=tomllib.load(fp)
    if not content:raise ValueError('Интерфейсный TOML пуст')
    interfaces=[];all_methods=[];used_interface_ids=set()
    for name,section in content.items():
        if not re.fullmatch(r'IClient[A-Za-z0-9_]+',name) or not isinstance(section,dict):
            raise ValueError('Ожидалась таблица интерфейса [IClient...], получено: '+str(name))
        ident=section.get('interface_id');vtable=_int(section.get('vtable_rva'))
        if type(ident) is not int or ident<0 or ident in used_interface_ids or vtable is None:
            raise ValueError('Некорректный interface_id/vtable_rva: '+name)
        used_interface_ids.add(ident)
        methods=[];seen_index=set()
        for method,entry in section.items():
            if method in ('interface_id','vtable_rva'):continue
            if not re.fullmatch(r'[A-Za-z_][A-Za-z0-9_]*',method) or not isinstance(entry,dict):raise ValueError('Неверный метод '+name+'.'+method)
            index=entry.get('method_index');argc=entry.get('argc')
            if (type(index) is not int or not 0<=index<MAX_SLOTS or index in seen_index or
                type(argc) is not int or not 0<=argc<=128 or _int(entry.get('wrapper_rva')) is None or
                not isinstance(entry.get('funcHash'),str) or _int(entry.get('funcHash')) is None or
                not isinstance(entry.get('fencepost'),str) or _int(entry.get('fencepost')) is None or
                any(k not in ('method_index','funcHash','wrapper_rva','fencepost','argc') for k in entry)):
                raise ValueError('Неверное поле method_index/funcHash/wrapper_rva/fencepost/argc у '+name+'.'+method)
            seen_index.add(index)
            methods.append({'name':method,'section':name+'.'+method,'index':index,
                'old_rva':_int(entry['wrapper_rva']),'argc':argc,
                'funcHash':entry['funcHash'],'fencepost':entry['fencepost']})
        if not methods:raise ValueError('У интерфейса нет методов: '+name)
        interfaces.append({'name':name,'id':ident,'old_table_rva':vtable,'methods':methods})
        all_methods.extend(methods)
    if len(all_methods)!=len({x['section'] for x in all_methods}):
        raise ValueError('Метод повторяется')
    return interfaces


def _pe_sections(pe):
    b=pe.data;peoff=struct.unpack_from('<I',b,0x3C)[0]
    optional_size=struct.unpack_from('<H',b,peoff+20)[0]
    section_headers=peoff+24+optional_size
    parsed=[]
    for idx,(rva,virtual_size,rawptr,rawsize) in enumerate(pe.sections):
        pos=section_headers+idx*40
        name=b[pos:pos+8].split(b'\0')[0].decode('ascii','replace')
        characteristics=struct.unpack_from('<I',b,pos+36)[0]
        parsed.append({'name':name,'rva':rva,'size':virtual_size,'rawptr':rawptr,
            'rawsize':rawsize,'executable':bool(characteristics&0x20000000),
            'writable':bool(characteristics&0x80000000)})
    return parsed


def _ptr_size(pe):
    peoff=struct.unpack_from('<I',pe.data,0x3C)[0]
    magic=struct.unpack_from('<H',pe.data,peoff+24)[0]
    return 8 if magic==0x20B else 4


def _pointer(pe,slot,ptrsize):
    raw=pe.read_rva(slot,ptrsize)
    if raw is None:return None
    return int.from_bytes(raw,'little')


def _pointer_rva(pe,slot,ptrsize,exec_sections):
    raw=_pointer(pe,slot,ptrsize)
    if raw is None:return None
    val=raw-pe.image_base
    if val < 0 or not any(x['rva']<=val<x['rva']+x['size'] for x in exec_sections):return None
    return val


def _vt_exact_mappings(path,old_md5,target_md5):
    mappings=defaultdict(set);count=0;bad_md5=0
    if path is None or not Path(path).is_file():return {},{'status':'NO_VT_CSV','rows':0,'source_methods':0}
    with Path(path).open(encoding='utf-8-sig',newline='') as f:
        for row in csv.DictReader(f):
            if row.get('source_md5','').lower()!=old_md5 or row.get('target_md5','').lower()!=target_md5:
                bad_md5+=1;continue
            count+=1
            s=_int(row.get('source_rva'));t=_int(row.get('target_rva'))
            try: sim=float(row.get('similarity','0'))
            except ValueError:sim=0
            if s is None or t is None or sim<EXACT_TOLERANCE:continue
            if not row.get('correlator','').startswith('Exact Function'):continue
            mappings[s].add(t)
    if count==0:raise ValueError('VT CSV не относится к выбранной паре DLL (MD5 не совпадают)')
    # Unambiguous exact mappings only. Correlators may redundantly repeat one match.
    verified={s:next(iter(ts)) for s,ts in mappings.items() if len(ts)==1}
    return verified,{'status':'PAIRED_EXACT_ONLY','rows':count,'different_pair_rows':bad_md5,
        'source_methods':len(verified),'ambiguous_sources':sum(len(ts)>1 for ts in mappings.values())}


def _discover_vt(root,known,target,explicit=None):
    old_md5=hashlib.md5(Path(known).read_bytes()).hexdigest()
    new_md5=hashlib.md5(Path(target).read_bytes()).hexdigest()
    candidates=([Path(explicit)] if explicit else [])+sorted(report_root(root).glob('vt_*.csv'))
    selected=None
    for f in dict.fromkeys(candidates):
        # Only a hash-verified CSV can be used; unrelated VT files are skipped.
        try:
            mapped,stats=_vt_exact_mappings(f,old_md5,new_md5)
        except ValueError:
            if explicit and Path(f)==Path(explicit):
                raise ValueError('Указанная вручную VT CSV не подходит к выбранной паре DLL')
            continue
        if explicit and Path(f)==Path(explicit):
            return mapped,{**stats,'filename':f.name}
        if selected is None or (stats['source_methods'],stats['rows'])>(selected[1]['source_methods'],selected[1]['rows']):
            selected=(mapped,stats,f.name)
    if selected:
        return selected[0],{**selected[1],'filename':selected[2]}
    return {},{'status':'NO_VT_FOR_PAIR','rows':0,'source_methods':0}


def _candidate_table_bases(pe,index,target_rva,ptrsize,data_sections):
    """Find pointer sites, never truncate at 512 *unfiltered* occurrences.

    A frequent wrapper may be referenced thousands of times. The references
    are merely candidate slots; later code-pointer runs and VT checks decide
    which are plausible vtable starts. A very large input still stops safely.
    """
    target_va=pe.image_base+target_rva
    if target_va >= 1<<(8*ptrsize):return []
    value=target_va.to_bytes(ptrsize,'little')
    found=set()
    for sec in data_sections:
        data=pe.data[sec['rawptr']:sec['rawptr']+sec['rawsize']]
        off=data.find(value)
        while off>=0:
            slot=sec['rva']+off
            base=slot-index*ptrsize
            if base>=sec['rva'] and base%ptrsize==0:
                found.add(base)
                if len(found)>MAX_CANDIDATE_TABLES:
                    raise ValueError('Слишком много ссылок (>100000); поиск таблиц требует более узких опор')
            off=data.find(value,off+1)
    return sorted(found)


def _consecutive_code_slots(pe,base,ptrsize,exec_sections,maximum=MAX_SLOTS):
    """Size of the executable-pointer prefix, not a claim about RTTI/type."""
    total=0
    while total<maximum and _pointer_rva(pe,base+total*ptrsize,ptrsize,exec_sections) is not None:
        total+=1
    return total


def _structural_table_hints(root,pair,iface):
    """Pair-bound location proposals from previously exported pointer runs.

    The matching hash binds table_review/table_structures to the latest
    matching_review. These are hypotheses, never standalone proof of identity.
    """
    if root is None or pair is None:return {}
    root=report_root(root)
    files=[root/x for x in ('matching_review.json','table_review.json','table_structures.json')]
    if any(not f.is_file() for f in files):return {}
    try:
        from app.diagnostics.deep_quality import matching_hash
        matching,table,structure=[json.loads(x.read_text(encoding='utf8')) for x in files]
        if (matching.get('pair_identity')!=pair or
            table.get('matching_sha256')!=matching_hash(matching) or
            structure.get('source_table_review_matching_sha256')!=table.get('matching_sha256') or
            structure.get('schema')!='dll_analyzer_table_structures_v1'):
            return {}
        result={}
        for item in structure.get('items',[]):
            if _int(item.get('source_rva')) not in {m['old_rva'] for m in iface['methods']}:
                continue
            for candidate in item.get('candidates',[]):
                sf=candidate.get('source_table_family')
                tf=candidate.get('target_table_family')
                if not sf or not tf or not candidate.get('complete_table_pair'):continue
                source_parts=sf.rsplit(':',2);target_parts=tf.rsplit(':',2)
                if len(source_parts)!=3 or len(target_parts)!=3:continue
                old_start,old_end=_int(source_parts[1]),_int(source_parts[2])
                base,end=_int(target_parts[1]),_int(target_parts[2])
                if (old_start!=iface['old_table_rva'] or None in (old_end,base,end) or
                    old_end<=old_start or end<=base or
                    _int(candidate.get('source_slot'))!=iface['old_table_rva']+next(
                        m['index']*8 for m in iface['methods']
                        if m['old_rva']==_int(item['source_rva'])) or
                    _int(candidate.get('target_slot'))!=base+next(
                        m['index']*8 for m in iface['methods']
                        if m['old_rva']==_int(item['source_rva']))):continue
                if abs((end-base)-(old_end-old_start))>32:continue
                result.setdefault(base,{'span_bytes':end-base,'old_span_bytes':old_end-old_start,
                    'source':'PAIR_BOUND_POINTER_RUN','source_wrapper':item['source_rva'],
                    'target_wrapper':candidate.get('target_rva')})
        return result
    except (OSError,ValueError,KeyError,TypeError,StopIteration):
        return {}


def _read_source_slots(iface,old,ptrsize,old_exec):
    table=iface['old_table_rva'];mapped={};failures=[]
    for m in iface['methods']:
        slot=_pointer_rva(old,table+m['index']*ptrsize,ptrsize,old_exec)
        if slot!=m['old_rva']:
            failures.append({'method':m['section'],'expected':_hex(m['old_rva']),
                'found':_hex(slot) if slot is not None else None})
    if failures:return None,failures
    # Include all old neighboring vtable methods, not only the 7 requested
    # ones, to obtain independent VT anchors for sparse 1-method interfaces.
    # The old algorithm checked only max(method_index)+9 slots. With a
    # single method at index 0 this meant NINE slots of a 47-slot table.
    # Scan the *entire contiguous executable-pointer prefix* to obtain all
    # usable VT anchors, never fabricate entries past a non-pointer boundary.
    for index in range(MAX_SLOTS):
        f=_pointer_rva(old,table+index*ptrsize,ptrsize,old_exec)
        if f is None:break
        mapped[index]=f
    return mapped,[]


def _resolve_table(iface,known,target,exact,regular,old_exec,new_exec,data_sections,ptrsize,root=None,pair=None):
    src,old_errors=_read_source_slots(iface,known,ptrsize,old_exec)
    result={'name':iface['name'],'interface_id':iface['id'],
        'old_vtable_rva':_hex(iface['old_table_rva']), 'target_vtable_rva':None,
        'status':'NOT_PROVEN','source_slot_errors':old_errors,
        'candidate_tables':[],'method_rows':[],'warnings':[]}
    if old_errors:
        result['status']='REFERENCE_SLOTS_DO_NOT_MATCH_TEMPLATE'
        return result
    # Exact VT is corroboration, and a SHA-pair-bound regular result is a
    # provisional fallback. Two distinct slot indices are required for table
    # selection. We don't use the old vtable position as an address guess.
    anchors={};anchor_sources={}
    for idx,src_rva in src.items():
        if src_rva in exact:
            anchors[idx]=exact[src_rva];anchor_sources[idx]='EXACT_VT'
        elif src_rva in regular:
            anchors[idx]=regular[src_rva]['rva'];anchor_sources[idx]='REGULAR_RVA_PROVISIONAL'
    if not anchors:
        result['status']='NO_TARGET_WRAPPER_ANCHORS'
        return result
    # Strongest input is already-mapped wrapper RVAs; use those to reconstruct
    # table starts. A single common wrapper is a locator, NOT sufficient proof.
    # Repeated references are filtered by structural pointer-run checks.
    structural_hints=_structural_table_hints(root,pair,iface)
    votes=defaultdict(set)
    scan_count=0
    try:
        for idx,rv in anchors.items():
            matches=_candidate_table_bases(target,idx,rv,ptrsize,data_sections)
            scan_count+=len(matches)
            for base in matches:votes[base].add(idx)
    except ValueError as exc:
        result['status']='EXCESSIVE_POINTER_REFERENCES'
        result['warnings'].append(str(exc))
        return result
    result['pointer_refs_considered']=scan_count
    result['source_contiguous_slots']=len(src)
    result['structural_hints_available']=len(structural_hints)
    scored=[]
    independent_anchor_sources=len({src[index] for index in anchors})
    result['independent_anchor_functions']=independent_anchor_sources
    sparse=independent_anchor_sources==1
    for base,matched in votes.items():
        evidence={idx:anchors[idx] for idx in sorted(matched)}
        exact_hits=len({src[i] for i in matched if anchor_sources[i]=='EXACT_VT'})
        distinct_hits=len({src[i] for i in matched})
        if distinct_hits<MIN_ANCHORS_FOR_VTABLE and not sparse:continue
        start_slots=[_pointer_rva(target,base+i*ptrsize,ptrsize,new_exec) for i in range(4)]
        code_slots=sum(x is not None for x in start_slots)
        if code_slots<3:continue
        contiguous=_consecutive_code_slots(target,base,ptrsize,new_exec)
        # A one-method vtable can still be identified by a long, complete
        # pointer run and an already-matched wrapper. Require much more than
        # one pointer: 16+ known source slots and near-complete target span.
        if sparse:
            if len(src)<MIN_SPARSE_SOURCE_RUN:continue
            if contiguous<max(MIN_SPARSE_SOURCE_RUN,int(len(src)*MIN_SPARSE_TARGET_COVERAGE)):
                continue
            if abs(contiguous-len(src))>max(3,int(len(src)*.08)):
                continue
        hint=structural_hints.get(base)
        # A saved structural family only counts when its proposed wrapper
        # matches an actually checked anchor in THIS target DLL.
        hint_valid=bool(hint and any(_int(hint['target_wrapper'])==anchors[i]
             for i in matched if src.get(i)==_int(hint['source_wrapper'])))
        scored.append({'base':base,'matched':len(matched),'distinct_hits':distinct_hits,'exact':exact_hits,
            'code_start':code_slots,'matched_indices':sorted(matched),
            'anchor_values':evidence,'contiguous_slots':contiguous,
            'span_delta':abs(contiguous-len(src)),
            'structure_hint':hint_valid})
    scored.sort(key=lambda x:(-x['distinct_hits'],-x['exact'],-int(x['structure_hint']),-x['matched'],
                          x['span_delta'],-x['contiguous_slots'],-x['code_start'],x['base']))
    result['candidate_tables']=[{'vtable_rva':_hex(x['base']), 'anchors':x['matched'],
        'independent_anchor_functions':x['distinct_hits'],
        'exact_vt_anchors':x['exact'],'start_slots_executable':x['code_start'],
        'matched_method_indices':x['matched_indices'],
        'contiguous_executable_slots':x['contiguous_slots'],
        'matches_saved_structure':x['structure_hint']} for x in scored[:12]]
    if not scored:
        result['status']='NOT_ENOUGH_CONSISTENT_VTABLE_ANCHORS'
        result['warnings'].append('Нужны >=2 опорных слота либо одна обёртка + длинная уникальная таблица (16+ исполняемых слотов)')
        return result
    leader=scored[0]
    if len(scored)>1:
        rival=scored[1]
        if sparse:
            # Sparse case is accepted only when the winner has a distinct
            # long pointer-run advantage. A structural run hint can support
            # a leader, but it must not override a rival with equivalent
            # full-run evidence (e.g. cloned virtual tables).
            close=(leader['contiguous_slots']-rival['contiguous_slots'] <
                    max(3,int(len(src)*.1)))
            if close and (leader['structure_hint']==rival['structure_hint'] or
                         rival['contiguous_slots']>=len(src)-2):
                result['status']='AMBIGUOUS_SPARSE_VTABLE_BASE'
                result['warnings'].append('Есть несколько похожих длинных таблиц по одной обёртке')
                return result
        else:
            tolerated=max(1,int(leader['distinct_hits']*0.05))
            if (leader['distinct_hits']-rival['distinct_hits']<=tolerated and
                leader['exact']-rival['exact']<=tolerated):
                result['status']='AMBIGUOUS_VTABLE_BASE'
                result['warnings'].append('Несколько практически идентичных таблиц: нужен дополнительный признак идентичности')
                return result
    if sparse:
        result['warnings'].append('Таблица определена по одной функции и протяжённости массива: структурная гипотеза, не доказательство класса')
        if not leader['structure_hint']:
            result['warnings'].append('Совпадение со старым отчётом table_structures не подтверждено; решение основано на длине уникального массива')
    result['target_vtable_rva']=_hex(leader['base'])
    result['status']='TABLE_CONSENSUS_PROVISIONAL'
    for method in iface['methods']:
        index=method['index'];inferred=_pointer_rva(target,leader['base']+index*ptrsize,ptrsize,new_exec)
        checks=[]
        if inferred is None:checks.append('SLOT_TARGET_NOT_EXECUTABLE')
        if index in anchors and anchors[index]!=inferred:checks.append('KNOWN_METHOD_ANCHOR_DISAGREES_WITH_SLOT')
        if inferred is not None and inferred in exact.values() and method['old_rva'] in exact and inferred!=exact[method['old_rva']]:
            checks.append('VT_DISAGREES')
        result['method_rows'].append({'name':method['name'],'section':method['section'],
            'method_index':index,'old_wrapper_rva':_hex(method['old_rva']),
            'target_wrapper_rva':_hex(inferred) if inferred is not None else None,
            'wrapper_source':('EXACT_VT_AND_VTABLE_SLOT' if method['old_rva'] in exact and inferred==exact[method['old_rva']]
                 else 'REGULAR_AND_VTABLE_SLOT' if method['old_rva'] in regular and inferred==regular[method['old_rva']]['rva']
                 else 'INFERRED_VTABLE_SLOT'),
            'funcHash':method['funcHash'],'fencepost':method['fencepost'],'argc':method['argc'],
            'warnings':checks})
    if any(x['warnings'] for x in result['method_rows']):result['status']='METHOD_SLOT_CONFLICT'
    if any(x['wrapper_source']=='INFERRED_VTABLE_SLOT' for x in result['method_rows']):
        result['warnings'].append('Неизвестные по VT методы прочитаны из предполагаемой vtable, требуют проверки')
    result['warnings'].append('method_index/funcHash/fencepost/argc перенесены из шаблона без доказательства неизменности ABI')
    return result


def build_plan(known_dll,target_dll,regular_toml,template,folder,vt_csv=None):
    root=report_root(folder).expanduser().resolve()
    known=Path(known_dll).expanduser().resolve();target=Path(target_dll).expanduser().resolve()
    source=Path(regular_toml).expanduser().resolve()
    summary=json.loads((root/'analysis_summary.json').read_text(encoding='utf8'))
    pair={'known_sha256':sha256(known),'target_sha256':sha256(target)}
    if (summary.get('known',{}).get('sha256')!=pair['known_sha256'] or
        summary.get('target',{}).get('sha256')!=pair['target_sha256']):
        raise ValueError('Результаты анализа не относятся к выбранной паре DLL')
    if not template:raise ValueError('Для этой известной DLL нужен интерфейсный TOML-шаблон')
    templ=Path(template).expanduser().resolve()
    old=PEImage(known);new=PEImage(target)
    if _ptr_size(old)!=8 or _ptr_size(new)!=8:
        raise ValueError('Интерфейсный экспорт поддерживает только x64 PE32+')
    interfaces=parse_template(templ)
    src_sections=_pe_sections(old);dst_sections=_pe_sections(new)
    src_exec=[x for x in src_sections if x['executable']]
    dst_exec=[x for x in dst_sections if x['executable']]
    data_sections=[x for x in dst_sections if not x['executable'] and x['rawsize']>0]
    if not src_exec or not dst_exec or not data_sections:
        raise ValueError('В DLL нет необходимых исполняемых секций или секций таблиц')
    vt,vt_stats=_discover_vt(root,known,target,vt_csv)
    # May read the exact same underlying SHA-bound mapping that powers the
    # original 48-entry exporter, but never a different pair's report.
    regular,_=_mapping(root,pair)
    results=[_resolve_table(iface,old,new,vt,regular,src_exec,dst_exec,data_sections,8,root=root,pair=pair) for iface in interfaces]
    unresolved=[m['section'] for group in results for m in group['method_rows'] if not m['target_wrapper_rva'] or m['warnings']]
    unresolved.extend(g['name'] for g in results if g['status']!='TABLE_CONSENSUS_PROVISIONAL')
    expected=sum(len(i['methods']) for i in interfaces)
    selected=sum(sum(bool(m['target_wrapper_rva']) for m in g['method_rows']) for g in results)
    fingerprint={'schema':SCHEMA,'pair':pair,'regular_toml_sha256':sha256(source),
        'template_sha256':sha256(templ),'interfaces':[(g['name'],g['target_vtable_rva'],
              [(m['method_index'],m['target_wrapper_rva']) for m in g['method_rows']]) for g in results]}
    token=hashlib.sha256(json.dumps(fingerprint,sort_keys=True).encode()).hexdigest()
    return {'schema':SCHEMA,'pair_identity':pair,'known_dll_path':str(known),
        'target_dll_path':str(target),'regular_toml_path':str(source),
        'interface_template_path':str(templ),'interface_template_sha256':sha256(templ),
        'result_dir':str(root),'proposal_sha256':token,'vt':vt_stats,'vt_file_path':str(vt_csv) if vt_csv else None,
        'interfaces':results,'summary':{'interfaces':len(results),'methods':expected,
            'mapped_methods':selected,'resolved_tables':sum(g['target_vtable_rva'] is not None for g in results),
            'safe_to_write':not unresolved,'blocking_sections':unresolved,
            'provisional':True},
        'warning':'C++ vtable identification and index assumptions are provisional; funcHash/fencepost/argc copied from source.'}


def write_plan(plan):
    out=report_root(plan['result_dir']);atomic_json(out/'interface_v159_review.json',plan)
    file=out/'interface_v159_review.csv'
    with file.open('w',encoding='utf-8-sig',newline='') as f:
        cols=('interface','interface_id','source_vtable','target_vtable','table_status',
              'method','method_index','source_wrapper','target_wrapper','wrapper_source','warnings')
        w=csv.DictWriter(f,fieldnames=cols);w.writeheader()
        for group in plan['interfaces']:
            if not group['method_rows']:
                w.writerow(dict(interface=group['name'],interface_id=group['interface_id'],
                    source_vtable=group['old_vtable_rva'],target_vtable=group['target_vtable_rva'],
                    table_status=group['status'],method='',method_index='',
                    source_wrapper='',target_wrapper='',wrapper_source='',
                    warnings='; '.join(group['warnings']+[
                        'reference mismatch: '+str(x) for x in group['source_slot_errors']])))
            for r in group['method_rows']:
                w.writerow(dict(interface=group['name'],interface_id=group['interface_id'],
                    source_vtable=group['old_vtable_rva'],target_vtable=group['target_vtable_rva'],
                    table_status=group['status'],method=r['name'],method_index=r['method_index'],
                    source_wrapper=r['old_wrapper_rva'],target_wrapper=r['target_wrapper_rva'],
                    wrapper_source=r['wrapper_source'],warnings='; '.join(group['warnings']+r['warnings'])))
    return file


def _make_text(plan):
    lines=[]
    for g in plan['interfaces']:
        lines.extend(['[{}]'.format(g['name']),'interface_id = {}'.format(g['interface_id']),
          'vtable_rva = "{}"'.format(g['target_vtable_rva']),''])
        for m in g['method_rows']:
            lines.extend(['[{}]'.format(m['section']),'method_index = {}'.format(m['method_index']),
                'funcHash = "{}"'.format(m['funcHash']),
                'wrapper_rva = "{}"'.format(m['target_wrapper_rva']),
                'fencepost = "{}"'.format(m['fencepost']),
                'argc = {}'.format(m['argc']),''])
    txt='\n'.join(lines).rstrip()+'\n'
    parsed=tomllib.loads(txt)
    if set(parsed)!={g['name'] for g in plan['interfaces']}:
        raise ValueError('Не сохранились интерфейсы в TOML')
    return txt


def save_toml(plan,destination,approved=False):
    if approved is not True:raise ValueError('Нужно согласие на предварительный экспорт')
    if not plan['summary']['safe_to_write']:
        raise ValueError('Не все методы/таблицы найдены: '+', '.join(plan['summary']['blocking_sections']))
    dest=Path(destination).expanduser().resolve();template=Path(plan['interface_template_path'])
    if dest.suffix.lower()!='.toml' or dest.exists() or dest==template or dest==Path(plan['regular_toml_path']):
        raise ValueError('Укажи новый несуществующий TOML, отличный от шаблонов')
    audit=dest.with_suffix('.export.json')
    if audit.exists():raise ValueError('Журнал экспорта уже существует')
    new=build_plan(plan['known_dll_path'],plan['target_dll_path'],plan['regular_toml_path'],
                   template,plan['result_dir'],plan.get('vt_file_path'))
    if new['proposal_sha256']!=plan['proposal_sha256']:
        raise ValueError('DLL, TOML, шаблон или выбранные адреса изменились с момента проверки')
    txt=_make_text(new)
    dest.parent.mkdir(parents=True,exist_ok=True)
    partial=dest.with_name(dest.name+'.partial')
    if partial.exists():raise ValueError('Есть незавершённый файл: '+str(partial))
    with partial.open('xb') as fp:fp.write(txt.encode('utf8'))
    os.replace(partial,dest)
    atomic_json(audit,{'schema':SCHEMA,'pair_identity':new['pair_identity'],
        'proposal_sha256':new['proposal_sha256'],'export_sha256':sha256(dest),
        'provisional':True,'interface_template_sha256':new['interface_template_sha256'],
        'warnings':{g['name']:g['warnings'] for g in new['interfaces']}})
    return {'toml':str(dest),'audit':str(audit),'provisional':True,'sha256':sha256(dest)}
