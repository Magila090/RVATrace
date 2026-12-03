"""v0.15.4 targeted Ghidra interface-owner evidence; strict SHA and bounded replay."""
from __future__ import annotations
import hashlib
import json
import os
from pathlib import Path
from app.reports.report_layout import report_root
import sys
from app.analysis.multi_method_recovery import hx,rva,load_snapshot
from app.ghidra.recovery_feature_export import atomic_json
from app.analysis.short_wrapper import _projects
from app.core.cache_engine import PROJECT_NAME,ExclusiveLock,execute,find_headless

SCHEMA='dll_analyzer_interface_owners_v154_v1'
SCRIPT='ExportInterfaceOwnerV154.java'
PREFIX='experimental_interface_v154_'
GROUPS={0x61F6F0,0x72C7A0,0x82C680}


from app.paths import ghidra_scripts_dir

def request_sets(folder):
    snapshot=load_snapshot(folder)
    relevant=[g for g in snapshot['groups'] if rva(g['source_rva']) in GROUPS]
    if len(relevant)!=3:raise ValueError('Expected FileExists plus both ticket groups in source results')
    old=sorted({rva(g['source_rva']) for g in relevant})
    new=sorted({rva(x['rva']) for g in relevant for x in g['candidates']})
    return snapshot['pair'],old,new


def _validate(rows,requested):
    desired=set(requested);seen=set()
    if len(rows)!=len(desired):raise ValueError('Missing v154 interface records')
    for row in rows:
        value=rva(row.get('rva'))
        if row.get('schema')!=SCHEMA or value not in desired or value in seen:
            raise ValueError('Wrong/duplicate v154 interface RVA')
        seen.add(value)
        if type(row.get('centers_truncated')) is not bool or type(row.get('nonfunction_refs')) is not int:
            raise ValueError('Invalid v154 function metadata')
        windows=row.get('pointer_slots')
        if not isinstance(windows,list) or len(windows)>8:raise ValueError('Invalid v154 pointer slots')
        for window in windows:
            if rva(window.get('slot_rva')) is None or window.get('scan_span')!=96:
                raise ValueError('Wrong v154 slot/spanning range')
            if type(window.get('owner_refs_truncated')) is not bool or type(window.get('owner_ref_count')) is not int:
                raise ValueError('Wrong owner reference metadata')
            refs=window.get('owner_code_refs');cells=window.get('neighbors')
            if not isinstance(refs,list) or not isinstance(cells,list) or len(refs)>512 or len(cells)>193:
                raise ValueError('Oversized v154 pointer data')
            if len(refs)>window['owner_ref_count'] or len(set(x.get('delta') for x in cells))!=len(cells):
                raise ValueError('Invalid v154 ref count or repeated delta')
            for ref in refs:
                if any(rva(ref.get(k)) is None for k in ('owner_rva','site_rva')) or type(ref.get('delta')) is not int or abs(ref['delta'])>96:
                    raise ValueError('Malformed owner reference')
            for cell in cells:
                if type(cell.get('delta')) is not int or abs(cell['delta'])>96 or rva(cell.get('target_rva')) is None:
                    raise ValueError('Malformed neighbor')
    return {rva(x['rva']):x for x in rows}


def script_file():
    return ghidra_scripts_dir()/SCRIPT


def load_saved(folder,pair):
    root=report_root(folder);found={'known':{},'target':{}}
    for side,sha in [('known',pair['known_sha256']),('target',pair['target_sha256'])]:
        path=root/(PREFIX+side+'.jsonl');meta=root/(PREFIX+side+'.meta.json')
        if not path.exists() and not meta.exists():continue
        if not path.is_file() or not meta.is_file():raise ValueError('Incomplete v154 interface export '+side)
        doc=json.loads(meta.read_text(encoding='utf-8'))
        if (doc.get('schema')!=SCHEMA or doc.get('binary_sha256')!=sha or doc.get('complete') is not True
            or doc.get('script_sha256')!=hashlib.sha256(script_file().read_bytes()).hexdigest()
            or doc.get('sha256')!=hashlib.sha256(path.read_bytes()).hexdigest()):
            raise ValueError('Wrong/altered v154 interface SHA256 '+side)
        rows=[json.loads(x) for x in path.read_text(encoding='utf-8').splitlines() if x.strip()]
        found[side]=_validate(rows,[rva(v) for v in doc.get('addresses',[])])
        if doc.get('count')!=len(found[side]):raise ValueError('Wrong v154 export count')
    return found


def _backup_existing(folder,files,progress):
    folder=report_root(folder)/'interrupted_or_outdated_v154';folder.mkdir(exist_ok=True)
    for source in files:
        if not source.is_file():continue
        target=folder/source.name;num=1
        while target.exists():
            target=folder/(source.name+'.'+str(num));num+=1
        os.replace(source,target)
        progress('v154 saved previous partial/stale export: '+str(target))


def _export(side,out,ghidra,cache,sha,addresses,progress):
    out=report_root(out);out.mkdir(parents=True,exist_ok=True)
    script=script_file()
    if not script.is_file():raise FileNotFoundError(str(script))
    project,project_meta,build=_projects(cache,sha,ghidra)
    tool=find_headless(ghidra)
    final=out/(PREFIX+side+'.jsonl');meta=out/(PREFIX+side+'.meta.json')
    desc={'schema':SCHEMA,'binary_sha256':sha,'addresses':[hx(x) for x in addresses],
          'script_sha256':hashlib.sha256(script.read_bytes()).hexdigest(),
          'ghidra_build':build,'project_sha256':project_meta.get('dll_sha256')}
    with ExclusiveLock(project/'experimental_v154_export.lock'):
        if final.exists() or meta.exists():
            try:
                doc=json.loads(meta.read_text(encoding='utf-8'))
                if any(doc.get(k)!=v for k,v in desc.items()) or doc.get('complete') is not True:
                    raise ValueError('Old version / partial export')
                if doc.get('binary_sha256')!=sha or doc.get('sha256')!=hashlib.sha256(final.read_bytes()).hexdigest():
                    raise ValueError('SHA256 mismatch')
                rows=[json.loads(x) for x in final.read_text(encoding='utf-8').splitlines() if x.strip()]
                data=_validate(rows,addresses)
                if set(data)!=set(addresses):raise ValueError('Incomplete candidate coverage')
                return {'mode':'SHA_VERIFIED_REUSE','count':len(data)}
            except (OSError,ValueError,KeyError,TypeError):
                _backup_existing(out,[final,meta],progress)
        req=out/(PREFIX+side+'.request.txt')
        req.write_text('\n'.join(hx(x) for x in addresses)+'\n',encoding='utf-8')
        partial=out/(PREFIX+side+'.partial.jsonl')
        if partial.exists():_backup_existing(out,[partial],progress)
        command=[str(tool),str(project),PROJECT_NAME,'-process',project_meta.get('dll_name') or 'steamclient64.dll',
                 '-scriptPath',str(script.parent),'-postScript',script.name,str(partial),str(req),
                 '-noanalysis','-readOnly','-max-cpu','4']
        progress('v154 interface owner export '+side+' ('+str(len(addresses))+')')
        execute(command,out/(PREFIX+side+'.log'),progress,
                required_marker='EXPERIMENTAL_INTERFACE_V154_OK:'+str(len(addresses)))
        if not partial.is_file():raise ValueError('No v154 Ghidra JSONL output')
        rows=[json.loads(x) for x in partial.read_text(encoding='utf-8').splitlines() if x.strip()]
        _validate(rows,addresses)
        os.replace(partial,final)
        atomic_json(meta,{**desc,'complete':True,'count':len(rows),
            'sha256':hashlib.sha256(final.read_bytes()).hexdigest()})
        return {'mode':'READONLY_GHIDRA_EXPORTED','count':len(rows)}


def run_export(folder,ghidra,cache,progress=print):
    pair,old,new=request_sets(folder)
    path=report_root(folder)/'experimental_v154_data'
    info={'known':_export('known',path,ghidra,cache,pair['known_sha256'],old,progress),
          'target':_export('target',path,ghidra,cache,pair['target_sha256'],new,progress)}
    data=load_saved(path,pair)
    if set(data['known'])!=set(old) or set(data['target'])!=set(new):
        raise ValueError('Missing v154 requested interface candidates')
    return {'folder':str(path),**info}
