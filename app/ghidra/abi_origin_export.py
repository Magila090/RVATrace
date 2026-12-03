"""Targeted v0.15.7 Decompiler export from existing Ghidra projects.

SHA-bound, read-only, only requested functions; decomp failures are evidence,
not implicit exclusions. All experiment output lives in experimental_v157*.
"""
from __future__ import annotations
from collections import defaultdict
import hashlib, json, os, sys
from pathlib import Path
from app.reports.report_layout import report_root
from app.analysis.multi_method_recovery import hx, rva, load_snapshot
from app.diagnostics.independent_rva_audit_common import common_context, FILEEXISTS, TICKETS, FLUSH
from app.ghidra.recovery_feature_export import atomic_json
from app.core.cache_engine import PROJECT_NAME, ExclusiveLock, execute, find_headless
from app.analysis.short_wrapper import _projects

SCHEMA='dll_analyzer_abi_origin_v157_v1'
PREFIX='experimental_abi_origin_v157_'
SCRIPT='ExportAbiAndOriginV157.java'
MAX_FUNCTIONS=30
MAX_SITES=16
MAX_C_CHARS=24000


from app.paths import ghidra_scripts_dir

def script_file():
    return ghidra_scripts_dir()/SCRIPT


def request_sets(folder):
    """Exactly seven source functions + up to 12 selected target leads/rivals.

    The v156 request universe is the allow-list, so no guess/new arbitrary RVA.
    """
    from app.ghidra.targeted_decompiler_export import request_sets as v156_requests
    pair, known, target = v156_requests(folder)
    fixed=[0x61F6F0,0x72C7A0,0x82C680,0x5B9030,0x59C910,0x5E3740,0x9D84D0]
    old={x:[] for x in fixed}
    if not set(old).issubset(known):raise ValueError('Missing source function in v156 request')
    favorites=[0x63FED0,0xDDB60,0xDE930,0x74BFE0,0x867450,0x84D950,0x7DA400,
               0x5D7FC0,0x5D7200,0x5BCA50,0x6048B0,0x9F7470]
    # Include only concrete candidates requested in v156 (no unseen competitor has
    # a negative score). Defensive check catches wrong analyses / stale files.
    missing=set(favorites)-set(target)
    if missing:raise ValueError('v156 export does not include selected v157 RVA(s): '+str([hx(x) for x in sorted(missing)]))
    return pair, {x:[] for x in sorted(old)}, {x:[] for x in sorted(favorites)}


def _request_payload(rows):
    return ''.join(hx(r)+'\n' for r in rows)


def _validate(rows,requested):
    if len(rows)!=len(requested):raise ValueError('Missing ABI/origin records')
    found={}
    for record in rows:
        r=rva(record.get('rva'))
        if record.get('schema')!=SCHEMA or r not in requested or r in found:
            raise ValueError('Wrong/duplicate v157 ABI function')
        if record.get('status') not in ('OK','NO_FUNCTION_START','ERROR'):
            raise ValueError('Unknown v157 status')
        if record['status']=='OK':
            if (type(record.get('parameter_count')) is not int or record['parameter_count']<0
                or len(record.get('parameters') or [])!=record['parameter_count']
                or not isinstance(record.get('prototype'),str)
                or not isinstance(record.get('calling_convention'),str)
                or not isinstance(record.get('signature_source'),str)
                or not isinstance(record.get('entry_instructions'),list)
                or len(record['entry_instructions'])>32
                or not isinstance(record.get('caller_witnesses'),list)
                or len(record['caller_witnesses'])>6
                or not isinstance(record.get('incoming_references'),list)
                or len(record['incoming_references'])>192
                or type(record.get('references_truncated')) is not bool):
                raise ValueError('Malformed v157 ABI result')
            for witness in record['caller_witnesses']:
                if (rva(witness.get('site_rva')) is None or rva(witness.get('caller_rva')) is None
                    or type(witness.get('argument_count')) is not int
                    or type(witness.get('pcode_call_found')) is not bool):
                    raise ValueError('Malformed ABI witness')
        found[r]=record
    return found


def load_saved(folder,pair,requests=None):
    folder=report_root(folder);out={'known':{},'target':{}}
    script=script_file()
    if not script.is_file():raise FileNotFoundError(str(script))
    sh=hashlib.sha256(script.read_bytes()).hexdigest()
    for side,sha in (('known',pair['known_sha256']),('target',pair['target_sha256'])):
        fp=folder/(PREFIX+side+'.jsonl');mp=folder/(PREFIX+side+'.meta.json')
        if not fp.exists() and not mp.exists():continue
        if not fp.is_file() or not mp.is_file():raise ValueError('Partial v157 '+side+' export')
        meta=json.loads(mp.read_text(encoding='utf8'))
        if (meta.get('schema')!=SCHEMA or meta.get('binary_sha256')!=sha or meta.get('script_sha256')!=sh
            or meta.get('complete') is not True or meta.get('sha256')!=hashlib.sha256(fp.read_bytes()).hexdigest()):
            raise ValueError('Invalid/mismatched v157 SHA256 '+side)
        required={rva(k):[] for k in meta.get('addresses',[])}
        if None in required:raise ValueError('Invalid v157 request address')
        if requests and required!={k:[] for k in requests[side]}:raise ValueError('v157 request set changed '+side)
        out[side]=_validate([json.loads(x) for x in fp.read_text(encoding='utf8').splitlines() if x.strip()],required)
        if meta.get('count')!=len(out[side]):raise ValueError('Invalid export count')
    return out


def _archive_existing(dest,files,progress):
    old=dest/'interrupted_or_outdated_v157';old.mkdir(exist_ok=True)
    for f in files:
        if not f.exists():continue
        dst=old/f.name;count=1
        while dst.exists():dst=old/(f.name+'.'+str(count));count+=1
        os.replace(f,dst)
        progress('v157 preserved old/partial file: '+str(dst))


def _export(side,output,ghidra,cache,sha,requests,progress):
    project,proj_meta,build=_projects(cache,sha,ghidra)
    headless=find_headless(ghidra)
    output.mkdir(parents=True,exist_ok=True)
    fp=output/(PREFIX+side+'.jsonl');mp=output/(PREFIX+side+'.meta.json')
    script=script_file()
    desc={'schema':SCHEMA,'binary_sha256':sha,'script_sha256':hashlib.sha256(script.read_bytes()).hexdigest(),
          'addresses':[hx(k) for k in requests],
          'ghidra_build':build,'project_sha256':proj_meta.get('dll_sha256')}
    with ExclusiveLock(project/'experimental_v157_export.lock'):
        if fp.exists() or mp.exists():
            try:
                meta=json.loads(mp.read_text(encoding='utf8'))
                if any(meta.get(k)!=v for k,v in desc.items()) or meta.get('complete') is not True:
                    raise ValueError('Old Ghidra/cache version')
                if meta.get('sha256')!=hashlib.sha256(fp.read_bytes()).hexdigest():
                    raise ValueError('Export SHA mismatch')
                rows=_validate([json.loads(x) for x in fp.read_text(encoding='utf8').splitlines() if x.strip()],requests)
                if set(rows)!=set(requests):raise ValueError('Missing record')
                return {'mode':'SHA_VERIFIED_REUSE','count':len(rows)}
            except (OSError,ValueError,KeyError,TypeError):
                _archive_existing(output,[fp,mp],progress)
        req=output/(PREFIX+side+'.request.txt');req.write_text(_request_payload(requests),encoding='utf8')
        partial=output/(PREFIX+side+'.partial.jsonl')
        if partial.exists():_archive_existing(output,[partial],progress)
        command=[str(headless),str(project),PROJECT_NAME,'-process',proj_meta.get('dll_name') or 'steamclient64.dll',
                 '-scriptPath',str(script.parent),'-postScript',script.name,str(partial),str(req),
                 '-noanalysis','-readOnly','-max-cpu','4']
        progress(f'v157 targeted ABI/origin {side}: {len(requests)} functions')
        execute(command,output/(PREFIX+side+'.log'),progress,
                required_marker='ABI_ORIGIN_V157_OK:'+str(len(requests)))
        if not partial.exists():raise ValueError('Missing decompilation export')
        rows=_validate([json.loads(x) for x in partial.read_text(encoding='utf8').splitlines() if x.strip()],requests)
        os.replace(partial,fp)
        atomic_json(mp,{**desc,'complete':True,'count':len(rows),'sha256':hashlib.sha256(fp.read_bytes()).hexdigest()})
        return {'mode':'READ_ONLY_GHIDRA_ABI_EXPORTED','count':len(rows)}


def run_export(folder,ghidra,cache,progress=print):
    pair,old,new=request_sets(folder)
    dest=report_root(folder)/'experimental_v157_data'
    infos={'known':_export('known',dest,ghidra,cache,pair['known_sha256'],old,progress),
           'target':_export('target',dest,ghidra,cache,pair['target_sha256'],new,progress)}
    data=load_saved(dest,pair,{'known':old,'target':new})
    if set(data['known'])!=set(old) or set(data['target'])!=set(new):
        raise ValueError('Incomplete decompilation coverage')
    return {'folder':str(dest),'requested_old':len(old),'requested_new':len(new),**infos}
