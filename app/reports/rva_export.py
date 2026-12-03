"""v0.10.3: explicitly approved, provenance-checked RVA/TOML export.

Only proposal/review code, not a proof of semantic equivalence.  A target
signature is copied byte-for-byte from the selected target binary (retaining
wildcards at their original positions), so old signatures are not silently
used against new binary content.
"""
import csv
from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
from app.reports.report_layout import report_root
import re

from app.core.cache_engine import sha256, atomic_json
from app.core.pe_validation import PEImage
from app.core.reference_audit import parse_reference

SCHEMA = 1
_SECTION_LINE = re.compile(r'^\s*\[([^\]\r\n]+)\]\s*(?:[#;].*)?$', re.M)
_FIELD_LINE = re.compile(r'^(\s*)(rva|sig)(\s*=\s*)"([^"\r\n]*)"(\s*(?:[#;].*)?)$', re.M)


def _hx(rva):
    return '0x{:X}'.format(int(rva))


def _parse_rva(value):
    if isinstance(value, int) and not isinstance(value, bool):
        return value if 0 <= value <= 0xffffffff else None
    if not isinstance(value, str) or not re.fullmatch(r'0[xX][\da-fA-F]+', value):
        return None
    rv = int(value, 16)
    return rv if rv <= 0xffffffff else None


def _read_json(path):
    return json.loads(Path(path).read_text(encoding='utf-8-sig'))


def _exe_regions(pe):
    """Only on-disk bytes of IMAGE_SCN_MEM_EXECUTE sections, never headers/data."""
    b=pe.data
    peoff=int.from_bytes(b[0x3c:0x40], 'little')
    optional_size=int.from_bytes(b[peoff+20:peoff+22], 'little')
    header=peoff+24+optional_size
    result=[]
    for i,(vrva,_,rawptr,rawsz) in enumerate(pe.sections):
        off=header+i*40
        flags=int.from_bytes(b[off+36:off+40], 'little')
        if (flags & 0x20000000) and rawptr+rawsz<=len(b) and rawsz:
            result.append((vrva,rawptr,rawsz))
    return result


def _executable_read(pe, regions, rva, length):
    for vrva, ptr, size in regions:
        delta = rva-vrva
        if delta >= 0 and delta+length <= size:
            return pe.data[ptr+delta:ptr+delta+length]
    return None


def _mask_signature(template, raw):
    parts = template.split()
    if len(parts) != len(raw):
        raise ValueError('Signature length does not match target bytes')
    updated = ' '.join('??' if part == '??' else '{:02X}'.format(byte)
                       for part, byte in zip(parts, raw))
    changed = sum(part != '??' and int(part, 16) != raw[i]
                  for i, part in enumerate(parts))
    return updated, changed


def _signature_occurrences(pe, regions, signature, limit=2):
    """Truncated uniqueness test in executable *raw* sections only."""
    patt = [None if p == '??' else int(p, 16) for p in signature.split()]
    spans = []
    begin = None
    for i, p in enumerate(patt+[None]):
        if p is not None and begin is None:
            begin = i
        if p is None and begin is not None:
            spans.append((i-begin, begin))
            begin = None
    if not spans or max(spans)[0] < 4:
        return 'NOT_CHECKED_SHORT_ANCHOR', 0
    _, off = max(spans)
    length = max(n for n, o in spans if o == off)
    anchor = bytes(patt[off:off+length])
    hitcount = 0
    for _, ptr, sz in regions:
        block = pe.data[ptr:ptr+sz]
        pos = 0
        while True:
            found = block.find(anchor, pos)
            if found < 0:
                break
            start = found-off
            if 0 <= start and start+len(patt) <= len(block) and all(
                    expected is None or block[start+i] == expected
                    for i, expected in enumerate(patt)):
                hitcount += 1
                if hitcount >= limit:
                    return 'MULTIPLE', hitcount
            pos = found+1
    return ('UNIQUE' if hitcount == 1 else 'NO_MATCH'), hitcount


def _pick_proposals(refs, local, interior, adaptive=None):
    lmap = {x['section']: x for x in local.get('items', [])}
    imap = {x['section']: x for x in interior.get('items', [])}
    amap = {x['section']: x for x in (adaptive or {}).get('items', [])}
    proposals = {}
    for ref in refs:
        sid = ref['section']
        li, ii = lmap.get(sid, {}), imap.get(sid, {})
        if (li.get('interior_hint') or ii.get('manual_hint') or
                li.get('decision') == 'INTERIOR_NEEDS_INSTRUCTION_ALIGNMENT'):
            candidate = _parse_rva(ii.get('preferred_rva')) if ii.get('decision') in (
                'SHORT_CONTEXT_CANDIDATE_REVIEW','INSTRUCTION_MATCH_REVIEW') else None
            decision = ii.get('decision') or 'INTERIOR_NO_REVIEW'
            kind = 'INTERNAL_INSTRUCTION'
            if not ii.get('all_target_windows_complete', False):
                candidate = None
        else:
            pred = li.get('local_prediction') or {}
            candidate = _parse_rva(li.get('local_top_review')) if (
                pred.get('status') == 'TWO_SIDED_STABLE' and
                li.get('decision') == 'LOCAL_PREFERRED_REVIEW' and
                li.get('local_top_review') == pred.get('expected_rva')) else None
            decision = li.get('decision') or 'NO_LOCAL_REVIEW'
            kind = 'FUNCTION_ENTRY'
            # Fallback is explicitly provisional, allowed only after old
            # two-sided local path has declined a proposal.
            if candidate is None:
                ai = amap.get(sid, {})
                if ai.get('decision') in ('CROSS_METHOD_CANDIDATE_REVIEW',
                                          'BOUNDARY_OR_SPARSE_REVIEW'):
                    candidate = _parse_rva(ai.get('preferred_rva'))
                    decision = ai['decision'] if candidate is not None else decision
        proposals[sid] = (candidate, kind, decision, li)
    return proposals


def make_review(reference_toml, known_dll, target_dll, results_dir):
    out = report_root(results_dir).expanduser().resolve()
    summary = _read_json(out/'analysis_summary.json')
    local = _read_json(out/'local_alignment_review.json')
    interior_file = out/'interior_review.json'
    # An older run in the same output directory must not supply stale interior
    # choices after the current analysis skipped or failed instruction alignment.
    interior_current = (summary.get('interior_alignment') or {}).get('status') == 'ok'
    if interior_current and not interior_file.is_file():
        raise ValueError('Текущий отчёт внутренних RVA отсутствует')
    interior = _read_json(interior_file) if interior_current else {'items': []}
    matching = _read_json(out/'matching_review.json')
    adaptive_file = out/'adaptive_review.json'
    adaptive = None
    if (summary.get('adaptive_candidates') or {}).get('status') == 'ok':
        if not adaptive_file.is_file():
            raise ValueError('Отчёт adaptive RVA отсутствует, хотя отмечен успешным')
        adaptive = _read_json(adaptive_file)
    source = Path(reference_toml).expanduser().resolve()
    known = Path(known_dll).expanduser().resolve()
    target = Path(target_dll).expanduser().resolve()
    if not source.is_file() or not known.is_file() or not target.is_file():
        raise ValueError('Нужны исходный TOML и оба оригинальных DLL/EXE')
    kh, th, tsh = sha256(known), sha256(target), sha256(source)
    if kh == th:
        raise ValueError('Известная и исследуемая DLL одинаковы по SHA-256')
    if summary.get('known', {}).get('sha256') != kh or summary.get('target', {}).get('sha256') != th:
        raise ValueError('Выбранные DLL не соответствуют SHA-256 последнего анализа')
    if summary.get('toml_reference', {}).get('entries') is None:
        raise ValueError('Отчёт не содержит сведений о TOML')
    if (local.get('pair_identity', {}).get('known_sha256') != kh or
            local.get('pair_identity', {}).get('target_sha256') != th):
        raise ValueError('Локальный отчёт относится к другой паре DLL')
    if summary.get('local_alignment', {}).get('status') != 'ok':
        raise ValueError('В этом запуске не создан успешный локальный отчёт')
    if (matching.get('pair_identity',{}).get('known_sha256')!=kh or
            matching.get('pair_identity',{}).get('target_sha256')!=th):
        raise ValueError('Отчёт кандидатов относится к другой паре DLL')
    if adaptive is not None and (adaptive.get('pair_identity',{}).get('known_sha256')!=kh or
          adaptive.get('pair_identity',{}).get('target_sha256')!=th):
        raise ValueError('Adaptive RVA отчёт относится к другой паре DLL')
    # A suspected Ghidra split is a reason to *withhold* exporting an ordinary
    # function entry. It does not itself become an INSIDE_FUNCTION override.
    suspected=set()
    location_status=(summary.get('auto_location') or {}).get('status')
    if location_status == 'ok':
        path=out/'auto_location_review.json'
        if not path.is_file():
            raise ValueError('Отсутствует текущий auto_location_review.json')
        loc=_read_json(path)
        if loc.get('known_sha256') != kh:
            raise ValueError('Отчёт авто-границ относится к другой исходной DLL')
        suspected={x['section'] for x in loc.get('items', [])
                   if x.get('interpretation') == 'SUSPECTED_INTERIOR'}
    refs = parse_reference(source)
    if len(refs) != summary['toml_reference']['entries']:
        raise ValueError('Число секций исходного TOML изменилось после анализа')
    if {(r['section'],r['name'],r['old_rva']) for r in refs} != {
            (x['section'],x['name'],_parse_rva(x['reference_rva'])) for x in local['items']}:
        raise ValueError('Исходный TOML не соответствует записям локального отчёта')
    pi, pk = PEImage(target), PEImage(known)
    exec_regions = _exe_regions(pi)
    source_regions = _exe_regions(pk)
    if not exec_regions or not source_regions:
        raise ValueError('В PE не обнаружены исполняемые секции')
    proposals = _pick_proposals(refs, local, interior, adaptive)
    matches_by_section={x['section']:x for x in matching.get('items', [])}
    if set(matches_by_section)!={r['section'] for r in refs}:
        raise ValueError('Отчёт кандидатов не соответствует секциям TOML')
    rows=[]
    for ref in refs:
        sid=ref['section']
        candidate, kind, decision, li = proposals[sid]
        fixed=sum(part!='??' for part in ref['signature'].split())
        srcdata = _executable_read(pk, source_regions, ref['old_rva'], ref['signature_bytes'])
        src_ok = srcdata is not None and all(
            p == '??' or int(p,16) == srcdata[i]
            for i,p in enumerate(ref['signature'].split()))
        warnings=[]
        if not src_ok:
            warnings.append('SOURCE_SIGNATURE_MISMATCH')
        if sid in suspected:
            warnings.append('POSSIBLE_INTERIOR_UNVERIFIED')
        if candidate is None:
            warnings.append('NO_SAFE_PROPOSAL')
        elif kind=='FUNCTION_ENTRY' and _hx(candidate) not in {
                x.get('target_function_rva') for x in
                matches_by_section[sid].get('matching_candidates', [])}:
            warnings.append('PROPOSAL_NOT_IN_MATCHING_CANDIDATES')
        raw = _executable_read(pi, exec_regions, candidate, ref['signature_bytes']) if candidate is not None else None
        signature, changed, sig_uniqueness = None, None, 'NOT_TESTED'
        if candidate is not None and raw is None:
            warnings.append('TARGET_NOT_EXECUTABLE_OR_UNREADABLE')
        if raw is not None:
            signature, changed = _mask_signature(ref['signature'], raw)
            sig_uniqueness,_ = _signature_occurrences(pi, exec_regions, signature)
            if sig_uniqueness != 'UNIQUE':
                warnings.append('TARGET_SIGNATURE_'+sig_uniqueness)
            if changed:
                warnings.append('TARGET_SIGNATURE_REGENERATED')
            if fixed < 6:
                warnings.append('SHORT_FIXED_SIGNATURE')
        if kind == 'INTERNAL_INSTRUCTION':
            warnings.append('INTERIOR_PROVISIONAL_SHORT_WINDOW')
        if decision in ('CROSS_METHOD_CANDIDATE_REVIEW','BOUNDARY_OR_SPARSE_REVIEW'):
            warnings.append('ADAPTIVE_PROVISIONAL_REQUIRES_MANUAL_VERIFICATION')
        if li.get('candidate_count', 0) > 1:
            warnings.append('MULTIPLE_ALTERNATIVES')
        rows.append({'section':sid,'name':ref['name'], 'old_rva':ref['old_rva_text'],
                     'new_rva':_hx(candidate) if candidate is not None else '',
                     'kind':kind,'decision':decision,
                     'reference_signature':ref['signature'], 'target_signature':signature,
                     'signature_changed_fixed_bytes':changed,
                     'target_signature_uniqueness':sig_uniqueness,
                     'source_signature_valid':bool(src_ok),
                     'valid_target_bytes':raw is not None,
                     'eligible':bool(src_ok and raw is not None and
                                     'PROPOSAL_NOT_IN_MATCHING_CANDIDATES' not in warnings and
                                     'POSSIBLE_INTERIOR_UNVERIFIED' not in warnings),
                     'warnings':warnings,
                     'approval':'UNREVIEWED'})
    # Aliases of different source RVAs must not converge to one target RVA.
    mapping={}
    for row in rows:
        if row['new_rva']:
            mapping.setdefault(row['new_rva'],set()).add(row['old_rva'])
    for row in rows:
        if row['new_rva'] and len(mapping[row['new_rva']]) > 1:
            row['warnings'].append('TARGET_RVA_COLLISION')
            row['eligible']=False
    source_aliases={}
    for row in rows:
        source_aliases.setdefault(row['old_rva'],set()).add(row['new_rva'])
    for row in rows:
        if len(source_aliases[row['old_rva']])>1:
            row['warnings'].append('ALIAS_PROPOSAL_CONFLICT')
            row['eligible']=False
    digest_input={'schema':SCHEMA,'known_sha256':kh,'target_sha256':th,
                  'reference_toml_sha256':tsh,
                  'rows':[(r['section'],r['old_rva'],r['new_rva'],r['target_signature'],r['eligible']) for r in rows]}
    digest=hashlib.sha256(json.dumps(digest_input,sort_keys=True,ensure_ascii=False).encode('utf-8')).hexdigest()
    return {'schema':SCHEMA,'known_sha256':kh,'target_sha256':th,
            'reference_toml_sha256':tsh,'reference_toml_path':str(source),
            'target_path':str(target), 'report_dir':str(out),'proposal_sha256':digest,
            'rows':rows,'note':'Proposals are NOT independently verified; only manual selections may be exported.'}


def write_preview(preview, out_dir, approved_sections=()):
    out=report_root(out_dir)
    out.mkdir(parents=True,exist_ok=True)
    jsonpath=out/'rva_export_review.json'
    csvpath=out/'rva_export_review.csv'
    atomic_json(jsonpath,preview)
    approved=set(approved_sections)
    fields=['section','name','old_rva','new_rva','kind','decision','eligible',
            'reference_signature','target_signature',
            'source_signature_valid','valid_target_bytes','signature_changed_fixed_bytes',
            'target_signature_uniqueness','warnings','approval']
    tmp=csvpath.with_name(csvpath.name+'.partial')
    with tmp.open('w',encoding='utf-8-sig',newline='') as f:
        w=csv.DictWriter(f,fieldnames=fields)
        w.writeheader()
        for row in preview['rows']:
            rec={k:row.get(k) for k in fields}
            rec['warnings']='; '.join(row['warnings'])
            rec['approval']='APPROVED' if row['section'] in approved else 'UNREVIEWED'
            w.writerow(rec)
    os.replace(tmp,csvpath)
    return str(csvpath)


def approval_document(preview, sections):
    groups={r['old_rva']:set() for r in preview['rows']}
    valid = {r['section']:r for r in preview['rows']}
    approvals=set(sections)
    unknown=approvals-set(valid)
    if unknown:
        raise ValueError('Неизвестные секции подтверждения: '+', '.join(sorted(unknown)))
    for row in preview['rows']:
        groups[row['old_rva']].add(row['section'])
    for group in groups.values():
        if group & approvals and not group <= approvals:
            raise ValueError('Псевдонимы одного RVA должны подтверждаться вместе: '+', '.join(sorted(group)))
    for sid in approvals:
        if not valid[sid]['eligible']:
            raise ValueError('Нельзя подтвердить RVA без проверки PE/сигнатуры: '+sid)
    return {'schema':SCHEMA, 'known_sha256':preview['known_sha256'],
            'target_sha256':preview['target_sha256'],
            'reference_toml_sha256':preview['reference_toml_sha256'],
            'proposal_sha256':preview['proposal_sha256'],
            'approved_sections': sorted(approvals),
            'manual_review_required':True}


def save_approvals(preview, sections, path):
    doc=approval_document(preview,sections)
    atomic_json(path,doc)
    return doc


def _replace_toml_fields(source_text, new_values):
    """Keep unknown fields, comments, order and newline conventions untouched."""
    lines=source_text.splitlines(keepends=True)
    section=None
    seen=set()
    out=[]
    for original in lines:
        ending='\r\n' if original.endswith('\r\n') else '\n' if original.endswith('\n') else ''
        body=original[:-len(ending)] if ending else original
        m=_SECTION_LINE.fullmatch(body)
        if m:
            section=m.group(1)
        elif section in new_values:
            f=_FIELD_LINE.fullmatch(body)
            if f and f.group(2) in ('rva','sig'):
                key=f.group(2)
                value=new_values[section][key]
                body=f.group(1)+key+f.group(3)+'"'+value+'"'+f.group(5)
                seen.add((section,key))
        out.append(body+ending)
    expected={(sid,key) for sid in new_values for key in ('rva','sig')}
    if expected != seen:
        raise ValueError('Не найдены все поля RVA/sig в TOML: '+str(expected-seen))
    return ''.join(out)


def export_approved_toml(preview, approvals, source_toml, destination):
    source=Path(source_toml).expanduser().resolve()
    dest=Path(destination).expanduser().resolve()
    if dest == source:
        raise ValueError('Экспорт не должен заменять исходный TOML')
    if dest.suffix.lower() != '.toml':
        raise ValueError('Выходной файл должен иметь расширение .toml')
    if dest.exists():
        raise FileExistsError('Файл уже существует: '+str(dest))
    audit_path=dest.with_suffix('.export.json')
    if audit_path.exists():
        raise FileExistsError('Файл журнала экспорта уже существует: '+str(audit_path))
    # Recheck digest on disk even if the preview window was open for a long time.
    if sha256(source) != preview['reference_toml_sha256']:
        raise ValueError('TOML изменился после формирования предпросмотра')
    target=Path(preview['target_path'])
    if sha256(target)!=preview['target_sha256']:
        raise ValueError('Исследуемая DLL изменилась после формирования предпросмотра')
    pe=PEImage(target)
    executable=_exe_regions(pe)
    for row in preview['rows']:
        rva=_parse_rva(row['new_rva'])
        signature=row['target_signature']
        actual=_executable_read(pe,executable,rva,len(signature.split())) if rva is not None and signature else None
        if actual is None or any(part!='??' and int(part,16)!=actual[i]
                                 for i,part in enumerate(signature.split())):
            raise ValueError('RVA/сигнатура в целевой DLL изменились: '+row['section'])
    expected=approval_document(preview,approvals.get('approved_sections',[]))
    for key in ('schema','known_sha256','target_sha256','reference_toml_sha256','proposal_sha256','approved_sections'):
        if approvals.get(key)!=expected.get(key):
            raise ValueError('Подтверждения не соответствуют текущему отчёту: '+key)
    if len(expected['approved_sections']) != len(preview['rows']):
        raise ValueError('Для полного TOML необходимо вручную подтвердить все записи: {} из {}'.format(
            len(expected['approved_sections']),len(preview['rows'])))
    changes={row['section']:{'rva':row['new_rva'],'sig':row['target_signature']}
             for row in preview['rows']}
    raw=source.read_bytes()
    bom=b'\xef\xbb\xbf' if raw.startswith(b'\xef\xbb\xbf') else b''
    text=raw[len(bom):].decode('utf-8')
    updated=_replace_toml_fields(text,changes)
    dest.parent.mkdir(parents=True,exist_ok=True)
    tmp=dest.with_name(dest.name+'.partial')
    if tmp.exists():
        raise RuntimeError('Остался незавершённый экспорт: '+str(tmp))
    try:
        with tmp.open('xb') as f:
            f.write(bom+updated.encode('utf-8'))
        # Validate the final TOML using the application's own parser.
        import tomllib
        data=tomllib.loads(updated)
        if len(data)!=len(preview['rows']):
            raise ValueError('Экспорт изменил число TOML-секций')
        for row in preview['rows']:
            rec=data[row['section']]
            if (rec['name']!=row['name'] or rec['rva']!=row['new_rva'] or
                    rec['sig']!=row['target_signature']):
                raise ValueError('Экспорт нарушил запись '+row['section'])
        os.replace(tmp,dest)
    finally:
        if tmp.exists():
            tmp.unlink()
    audit={'schema':SCHEMA,'target_sha256':preview['target_sha256'],
           'known_sha256':preview['known_sha256'],
           'source_toml_sha256':preview['reference_toml_sha256'],
           'proposal_sha256':preview['proposal_sha256'],
           'approved_sections':expected['approved_sections'],
           'exported_toml':str(dest),'exported_toml_sha256':sha256(dest),
           'timestamp_utc':datetime.now(timezone.utc).isoformat(),
           'note':'Manual approval does not prove semantic equivalence.'}
    try:
        atomic_json(audit_path,audit)
    except Exception:
        # Never leave an exported TOML without its provenance audit file.
        dest.unlink(missing_ok=True)
        raise
    return {'toml':str(dest),'audit':str(audit_path),'entries':len(preview['rows'])}
