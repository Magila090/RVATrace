"""v0.15.2 read-only additional targeted Ghidra export, separate from v0.15.0.

Uses v0.15.0 request sets and strict SHA256-based projects. Never writes to
v150_data, existing analysis_cache inventory files, or original TOML.
"""
import hashlib
import json
import os
import sys
from pathlib import Path
from app.reports.report_layout import report_root
from app.analysis.multi_method_recovery import rva,hx
from app.ghidra.recovery_feature_export import request_sets,atomic_json
from app.analysis.short_wrapper import _projects
from app.core.cache_engine import PROJECT_NAME, ExclusiveLock, execute, find_headless

SCHEMA='dll_analyzer_deep_v152_v1'
PREFIX='experimental_deep_v152_'
SCRIPT='ExportExperimentalDeepV152.java'


from app.paths import ghidra_scripts_dir

def script_file():
    return ghidra_scripts_dir()/SCRIPT


def validate(rows,requested):
    expected=set(requested);seen=set()
    if len(rows)!=len(expected):raise ValueError('v0.15.2 export has wrong number of function records')
    for row in rows:
        v=rva(row.get('rva'))
        if v not in expected or v in seen or row.get('schema')!=SCHEMA:
            raise ValueError('v0.15.2 malformed/duplicate source or target RVA')
        seen.add(v)
        if (type(row.get('truncated')) is not bool or type(row.get('dataflow_complete')) is not bool or
            type(row.get('instruction_count')) is not int or type(row.get('reachable_instruction_count')) is not int or
            row['reachable_instruction_count']>row['instruction_count'] or
            not isinstance(row.get('call_argument_sources'),list) or
            not isinstance(row.get('body_taint_sinks'),dict) or
            not isinstance(row.get('pointer_windows'),list) or
            row.get('pointer_span')!=48 or not isinstance(row.get('deep_flow'),dict) or
            type(row.get('nonfunction_ref_count')) is not int):
            raise ValueError('v0.15.2 incomplete provenance fields')
        if row['truncated'] and row['dataflow_complete']:
            raise ValueError('Truncated provenance cannot claim complete flow')
        sites=set()
        for c in row['call_argument_sources']:
            if not isinstance(c,dict) or rva(c.get('site_rva')) is None or type(c.get('offset')) is not int:
                raise ValueError('Bad v0.15.2 callsite')
            if c['site_rva'] in sites or not isinstance(c.get('args'),dict):raise ValueError('Duplicated/bad call argument map')
            sites.add(c['site_rva'])
            if c.get('callee_rva') is not None and rva(c['callee_rva']) is None:raise ValueError('Invalid target callee')
            if any(k not in ('RCX','RDX','R8','R9') or
                   not isinstance(a,list) or len(a)>260 or not all(isinstance(x,str) for x in a)
                   for k,a in c['args'].items()):raise ValueError('Bad provenance register tags')
        for key,values in row['body_taint_sinks'].items():
            if not isinstance(key,str) or not isinstance(values,list) or not all(isinstance(x,str) for x in values):
                raise ValueError('Bad whole-body sink record')
        deep=row['deep_flow']
        if (type(deep.get('total')) is not int or deep['total']<0 or
            type(deep.get('capped')) is not bool or
            not isinstance(deep.get('tokens'),dict) or not isinstance(deep.get('bigrams'),dict) or
            any(not isinstance(key,str) or type(v) is not int or v<=0
                for name in ('tokens','bigrams') for key,v in deep[name].items())):
            raise ValueError('Incomplete v0.15.2 detailed P-code export')
        for window in row['pointer_windows']:
            if not isinstance(window,dict) or rva(window.get('slot_rva')) is None or not isinstance(window.get('neighbors'),list):
                raise ValueError('Bad pointer window')
            deltas=set()
            for cell in window['neighbors']:
                delta=cell.get('delta')
                if type(delta) is not int or not -48<=delta<=48 or delta in deltas or rva(cell.get('target_rva')) is None:
                    raise ValueError('Bad pointer neighborhood entry')
                deltas.add(delta)
    return {rva(x['rva']):x for x in rows}


def load_saved(folder,pair):
    root=report_root(folder);result={'known':{},'target':{}}
    for side,sha in (('known',pair['known_sha256']),('target',pair['target_sha256'])):
        data=root/(PREFIX+side+'.jsonl');meta=root/(PREFIX+side+'.meta.json')
        if not data.exists() and not meta.exists():continue
        if not data.is_file() or not meta.is_file():raise ValueError('v0.15.2 export incomplete on '+side)
        doc=json.loads(meta.read_text(encoding='utf-8'))
        if doc.get('schema')!=SCHEMA or doc.get('binary_sha256')!=sha or doc.get('complete') is not True or doc.get('sha256')!=hashlib.sha256(data.read_bytes()).hexdigest():
            raise ValueError('v0.15.2 provenance SHA256 mismatch on '+side)
        result[side]=validate([json.loads(line) for line in data.read_text(encoding='utf-8').splitlines() if line.strip()],
                [rva(x) for x in doc.get('addresses',[])])
        if len(result[side])!=doc.get('count'):raise ValueError('v0.15.2 inconsistent export count')
    return result


def _archive_before_retry(out,paths,progress):
    """Preserve interrupted/old-script outputs; never discard user results."""
    backup=report_root(out)/'interrupted_or_old_v1520'
    backup.mkdir(exist_ok=True)
    for source in paths:
        source=Path(source)
        if not source.is_file():continue
        destination=backup/source.name
        attempt=1
        while destination.exists():
            destination=backup/(source.name+'.'+str(attempt))
            attempt+=1
        os.replace(source,destination)
        progress('Archived previous v0.15.2 evidence: '+str(destination))


def export_one(side,out,ghidra,cache,sha,addresses,progress=print):
    out=report_root(out);out.mkdir(parents=True,exist_ok=True)
    java=script_file()
    if not java.is_file():raise FileNotFoundError('Missing '+SCRIPT)
    target=out/(PREFIX+side+'.jsonl');meta=out/(PREFIX+side+'.meta.json')
    req=out/(PREFIX+side+'.request.txt')
    project,project_meta,ghidra_build=_projects(cache,sha,ghidra)
    exe=find_headless(ghidra)
    descriptor={'schema':SCHEMA,'binary_sha256':sha,'addresses':[hx(x) for x in addresses],
                'script_sha256':hashlib.sha256(java.read_bytes()).hexdigest(),
                'project_sha256':project_meta.get('dll_sha256'),'ghidra_build':ghidra_build}
    def checked_cache():
        if not target.is_file() or not meta.is_file():raise ValueError('Partial v0.15.2 export for '+side)
        doc=json.loads(meta.read_text(encoding='utf-8'))
        if any(doc.get(k)!=v for k,v in descriptor.items()) or doc.get('complete') is not True or doc.get('sha256')!=hashlib.sha256(target.read_bytes()).hexdigest():
            raise ValueError('Stale/mismatched v0.15.2 Ghidra export; use a fresh results COPY')
        rows=[json.loads(line) for line in target.read_text(encoding='utf-8').splitlines() if line.strip()]
        validate(rows,addresses)
        return {'mode':'SHA_VERIFIED_CACHE','count':len(rows)}
    def old_script_cache():
        # New Java has the same fields but fixes invalid-pointer handling.
        # Old complete data is only reused after a run using the patched
        # script; otherwise preserve it in a backup and reexport JUST these
        # selected functions, not the entire DLL inventory.
        if not target.is_file() or not meta.is_file():return False
        try:
            doc=json.loads(meta.read_text(encoding='utf-8'))
            if any(doc.get(k)!=v for k,v in descriptor.items() if k!='script_sha256'):
                return False
            if doc.get('script_sha256')==descriptor['script_sha256'] or doc.get('complete') is not True:
                return False
            if doc.get('sha256')!=hashlib.sha256(target.read_bytes()).hexdigest():
                return False
            validate([json.loads(line) for line in target.read_text(encoding='utf-8').splitlines() if line.strip()],addresses)
        except (ValueError,TypeError,OSError):
            return False
        return True
    with ExclusiveLock(project/'experimental_v152_export.lock'):
        if target.exists() or meta.exists():
            if old_script_cache():
                _archive_before_retry(out,(target,meta),progress)
            else:
                return checked_cache()
        req.write_text('\n'.join(hx(x) for x in addresses)+'\n',encoding='utf-8')
        temp=out/(PREFIX+side+'.partial.jsonl')
        if temp.exists():
            _archive_before_retry(out,(temp,),progress)
        cmd=[str(exe),str(project),PROJECT_NAME,'-process',project_meta.get('dll_name') or 'steamclient64.dll',
             '-scriptPath',str(java.parent),'-postScript',java.name,str(temp),str(req),
             '-noanalysis','-readOnly','-max-cpu','4']
        progress('v0.15.2 targeted provenance '+side+': '+str(len(addresses))+' functions')
        execute(cmd,out/(PREFIX+side+'.log'),progress,
                required_marker='EXPERIMENTAL_DEEP_V152_OK:'+str(len(addresses)))
        if not temp.is_file():raise ValueError('Ghidra completed without provenance JSONL')
        rows=[json.loads(line) for line in temp.read_text(encoding='utf-8').splitlines() if line.strip()]
        validate(rows,addresses)
        os.replace(temp,target)
        atomic_json(meta,{**descriptor,'complete':True,'count':len(rows),
             'sha256':hashlib.sha256(target.read_bytes()).hexdigest()})
        return {'mode':'READONLY_GHIDRA_EXPORTED','count':len(rows)}


def run_export(folder,ghidra,cache,progress=print):
    pair,old,new=request_sets(folder)
    out=report_root(folder)/'experimental_v152_data'
    info={'known':export_one('known',out,ghidra,cache,pair['known_sha256'],old,progress),
          'target':export_one('target',out,ghidra,cache,pair['target_sha256'],new,progress)}
    exported=load_saved(out,pair)
    if set(exported['known'])!=set(old) or set(exported['target'])!=set(new):
        raise ValueError('Incomplete v0.15.2 targeted Ghidra coverage')
    return {'folder':str(out),'exports':info}
