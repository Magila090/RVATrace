"""v0.10.11: independent SHA-256 cached targeted rescue of 128-slot-clipped runs.

The old ExportTableAlignment.java and its cache remain UNCHANGED. Only
incomplete target rows are re-exported by a new exporter with 512 slots per
side. Missing/partial runs never count as negative evidence by themselves.
"""
import hashlib
import json
import os
from pathlib import Path
from app.reports.report_layout import report_root

from app.core.cache_engine import (ExclusiveLock, PROJECT_NAME, atomic_json, execute,
    find_headless, ghidra_build_fingerprint, resource_dir, sha256)
from app.analysis.deep_cfg import normalized_rva

MAX_WIDE_OFFSET = 512
MAX_WIDE_SLOTS = 256


def _n(rva):return int(rva,16)


def reconstruct_wide_runs(entry, expected_rva):
    if not isinstance(entry,dict) or entry.get('status')!='OK' or \
            entry.get('address_kind')!='FUNCTION_START' or \
            entry.get('scan_complete') is not True:
        return [],['INCOMPLETE_EXPORT']
    pointer_size=entry.get('pointer_size')
    if pointer_size not in (4,8):return [],['INVALID_POINTER_SIZE']
    runs=[];errors=[]
    for s in entry.get('table_slots',[]):
        if s.get('kind')!='POINTER_ARRAY_CANDIDATE':continue
        if s.get('run_complete') is not True:
            errors.append('PARTIAL_RUN');continue
        if not isinstance(s.get('neighbors'),list):
            errors.append('INVALID_NEIGHBORS');continue
        start=normalized_rva(s.get('run_start_rva'))
        end=normalized_rva(s.get('run_end_rva'))
        slot=normalized_rva(s.get('slot_rva'))
        if not (start and end and slot):errors.append('BAD_RUN_BOUNDS');continue
        begin=_n(start);finish=_n(end);center=_n(slot)
        if not (begin<=center<=finish) or (finish-begin)%pointer_size:
            errors.append('BAD_RUN_BOUNDS');continue
        count=(finish-begin)//pointer_size+1
        if count>2*MAX_WIDE_OFFSET+1 or count!=s.get('run_slots'):
            errors.append('INVALID_RUN_LENGTH');continue
        pos=(center-begin)//pointer_size
        members=[None]*count
        for item in s['neighbors']:
            rel=item.get('offset')
            rva=normalized_rva(item.get('rva'))
            if type(rel)!=int or abs(rel)>MAX_WIDE_OFFSET or not rva or \
               not (0<=pos+rel<count) or members[pos+rel] is not None:
                errors.append('BAD_NEIGHBOR');break
            members[pos+rel]=rva
        if None in members or members[pos]!=normalized_rva(expected_rva):
            errors.append('INCOMPLETE_OR_WRONG_CENTER');continue
        runs.append({'start_rva':start,'end_rva':end,'slot_rva':slot,
                     'pointer_size':pointer_size,'center_index':pos,
                     'length':count,'members':members,'source_section':s.get('section'),
                     'run_complete':True})
    return runs,sorted(set(errors))


def validate_wide_jsonl(path,rvas):
    required=set(rvas);items={}
    with Path(path).open(encoding='utf-8') as stream:
        for number,line in enumerate(stream,1):
            if not line.strip():continue
            obj=json.loads(line)
            rva=normalized_rva(obj.get('rva'))
            if rva not in required or rva in items or obj.get('schema')!=2 or obj.get('status') not in (
                    'OK','TRUNCATED','NOT_FUNCTION','BAD_ADDRESS','ERROR'):
                raise ValueError('Invalid WIDE export line {}'.format(number))
            if obj['status'] in ('OK','TRUNCATED'):
                if obj.get('pointer_size') not in (4,8) or type(obj.get('scan_complete'))!=bool:
                    raise ValueError('Invalid pointer/scan properties at '+rva)
                slots=obj.get('table_slots')
                if not isinstance(slots,list) or len(slots)>MAX_WIDE_SLOTS:
                    raise ValueError('Too many wide slots at '+rva)
                if type(obj.get('table_slots_total'))!=int or obj['table_slots_total']<len(slots):
                    raise ValueError('Bad raw slot count at '+rva)
                positions=[]
                for slot in slots:
                    at=normalized_rva(slot.get('slot_rva'))
                    neighbors=slot.get('neighbors')
                    if not at or not isinstance(neighbors,list) or not 1<=len(neighbors)<=1025:
                        raise ValueError('Invalid wide slot at '+rva)
                    offsets=[x.get('offset') for x in neighbors]
                    if any(type(x)!=int or abs(x)>MAX_WIDE_OFFSET for x in offsets) or \
                        offsets!=list(range(offsets[0],offsets[-1]+1)) or 0 not in offsets:
                        raise ValueError('Malformed neighbor positions at '+rva)
                    if neighbors[offsets.index(0)].get('rva') != obj.get('function_entry_rva'):
                        raise ValueError('Wide run center does not match function at '+rva)
                    if slot.get('run_slots')!=len(neighbors) or \
                       slot.get('run_complete') != (slot.get('left_complete') and slot.get('right_complete')):
                        raise ValueError('Wide run incomplete/flags conflict at '+rva)
                    for neighbor in neighbors:
                        if not normalized_rva(neighbor.get('rva')):
                            raise ValueError('Invalid wide neighbor at '+rva)
                    positions.append(at)
                if positions!=sorted(set(positions),key=_n):
                    raise ValueError('Wide slots not ordered at '+rva)
            items[rva]=obj
    if set(items)!=required:
        raise ValueError('Missing wide export: '+str(required-set(items)))
    return items


def prepare_wide_export(ghidra,project,requested,out,progress=print):
    selected=sorted(set(requested),key=_n)
    if not selected:return {},{'status':'skipped','requested':0}
    if len(selected)>1000:raise ValueError('Too many clipped run candidates for targeted rescue')
    script=resource_dir()/'ExportTableAlignmentWide.java'
    if not script.is_file():raise FileNotFoundError(str(script))
    expected={'schema':2,'binary_sha256':project['sha256'],
              'program_name':project['program_name'],
              'ghidra_build_fingerprint':ghidra_build_fingerprint(ghidra),
              'exporter_sha256':sha256(script),'rvas':selected}
    ident=hashlib.sha256(json.dumps(expected,sort_keys=True).encode()).hexdigest()[:24]
    folder=Path(project['project_dir'])/'wide_table_exports';folder.mkdir(parents=True,exist_ok=True)
    path=folder/('selected_'+ident+'.jsonl')
    meta=folder/('selected_'+ident+'.meta.json')
    if path.exists() or meta.exists():
        if not path.is_file() or not meta.is_file():raise RuntimeError('Incomplete wide export cache')
        manifest=json.loads(meta.read_text(encoding='utf-8'))
        if any(manifest.get(k)!=v for k,v in expected.items()) or manifest.get('complete') is not True or \
                manifest.get('output_sha256')!=sha256(path):
            raise RuntimeError('Wide export cache SHA/provenance mismatch')
        return validate_wide_jsonl(path,selected),{'status':'ok','requested':len(selected),'cache_hit':True,
                                                   'path':str(path)}
    with ExclusiveLock(folder/'wide_export.lock'):
        req=folder/('selected_'+ident+'.txt')
        tmp=folder/('selected_'+ident+'.partial.jsonl')
        if req.exists() and req.read_text(encoding='ascii').splitlines()!=selected:
            raise RuntimeError('Wide exporter request mismatch')
        if tmp.exists():raise RuntimeError('Unfinished wide export remains at '+str(tmp))
        req.write_text('\n'.join(selected)+'\n',encoding='ascii')
        cmd=[str(find_headless(ghidra)),str(project['project_dir']),PROJECT_NAME,
             '-process',project['program_name'],'-scriptPath',str(resource_dir()),
             '-postScript',script.name,str(tmp),str(req),'-noanalysis','-readOnly','-max-cpu','4']
        progress('Wide table: targeted Ghidra export for {} clipped candidates'.format(len(selected)))
        execute(cmd,report_root(out)/'ghidra_table_wide_target.log',progress,
                required_marker='TABLE_ALIGNMENT_EXPORT_OK:')
        rows=validate_wide_jsonl(tmp,selected)
        os.replace(tmp,path)
        atomic_json(meta,{**expected,'complete':True,'output_sha256':sha256(path),
                          'row_count':len(rows)})
        return rows,{'status':'ok','requested':len(selected),'cache_hit':False,'path':str(path)}
