"""v0.12.0 selective, read-only Ghidra evidence recovery.

Focused snapshots are cached by DLL SHA, Ghidra build, script SHA and request
list; they NEVER overwrite the original full inventory.  A missing/partial
snapshot is an explicit unresolved case, not an excluded alternative.
"""
import hashlib
import json
import os
from pathlib import Path
from app.reports.report_layout import report_root

from app.core.cache_engine import (PROJECT_NAME, ExclusiveLock, atomic_json, execute,
    find_headless, ghidra_build_fingerprint, load_inventory, resource_dir, sha256)
from app.analysis.structural_recovery import ri, hx

MAX_FOCUSED_FUNCTIONS = 256
HASH_FIELDS = ('byte_sha256','semantic_sha256','normalized_sha256','mnemonic_sha256')


def _verify_project(ghidra_home, cache_root, sha):
    if not cache_root:
        raise ValueError('For focused export select the original analysis_cache folder')
    from app.core.cache_engine import selected_project
    root,meta,_=selected_project(ghidra_home,sha,cache_root)
    return root,meta


def _request_id(binary_sha, ghidra_build, script_sha, addresses):
    data=json.dumps({'binary_sha':binary_sha,'ghidra_build':ghidra_build,
        'script_sha':script_sha,'addresses':list(addresses)},sort_keys=True)
    return hashlib.sha256(data.encode('utf-8')).hexdigest()[:24]


def merge_focused_inventory(original_rows, focused_rows, requested):
    """Non-destructive overlay; enforce exact immutable code identity.

    Focused exports may expand references/call target lists, but may NOT
    change a function's structural or hashed identity.
    """
    src={ri(x.get('rva')):x for x in original_rows}
    requests={ri(x) for x in requested}
    got={ri(x.get('rva')):x for x in focused_rows}
    if None in requests or len(got)!=len(focused_rows) or set(got)!=requests:
        raise ValueError('Focused export missing, duplicated or unexpected RVA')
    for r in requests:
        a=src.get(r);b=got[r]
        if not a:raise ValueError('Focused RVA missing from full inventory: '+hx(r))
        for field in HASH_FIELDS+('instruction_count','body_bytes','is_thunk','cfg_blocks','cfg_edges'):
            if a.get(field)!=b.get(field):
                raise ValueError('Focused row changed immutable {} at {}'.format(field,hx(r)))
        if b.get('inventory_schema')!=a.get('inventory_schema'):
            raise ValueError('Inventory schema mismatch for focused '+hx(r))
        if (b.get('reference_features_truncated') and not a.get('reference_features_truncated') or
            b.get('direct_call_targets_truncated') and not a.get('direct_call_targets_truncated')):
            raise ValueError('Focused capture degraded completeness at '+hx(r))
        for field in ('direct_call_targets','string_reference_tokens','data_reference_tokens'):
            if not set(a.get(field) or []).issubset(set(b.get(field) or [])):
                raise ValueError('Focused {} lost existing evidence at {}'.format(field,hx(r)))
        src[r]={**a,**b}
    return [src[ri(x['rva'])] for x in original_rows]


def export_focused(ghidra_home, cache_root, binary_sha, addresses, out_dir, role, progress=print):
    """Export only requested function starts, using a saved read-only project.

    The cache includes the exporter script and exact selected RVA digest.
    Missing functions/errors fail closed without mutating old inventory files.
    """
    addresses=sorted({ri(x) for x in addresses})
    if None in addresses or not addresses:return []
    if len(addresses)>MAX_FOCUSED_FUNCTIONS:
        raise ValueError('Focused request exceeds safe per-run limit: '+str(len(addresses)))
    script=resource_dir()/'ExportRvaFocusedEvidence.java'
    if not script.is_file():raise FileNotFoundError(str(script))
    root,meta=_verify_project(ghidra_home,cache_root,binary_sha)
    script_sha=sha256(script);build=ghidra_build_fingerprint(ghidra_home)
    requested=[hx(x) for x in addresses]
    identity=_request_id(binary_sha,build,script_sha,requested)
    folder=root/'focused_evidence_exports';folder.mkdir(exist_ok=True)
    path=folder/('focused_'+identity+'.jsonl')
    manifest=folder/('focused_'+identity+'.meta.json')
    req_path=folder/('focused_'+identity+'.requests.txt')
    if path.exists() or manifest.exists():
        if not path.is_file() or not manifest.is_file():
            raise RuntimeError('Incomplete focused export: '+str(path))
        m=json.loads(manifest.read_text(encoding='utf-8'))
        if any([m.get('complete') is not True,m.get('binary_sha256')!=binary_sha,
                m.get('script_sha256')!=script_sha,m.get('ghidra_build')!=build,
                m.get('addresses')!=requested,m.get('content_sha256')!=sha256(path)]):
            raise RuntimeError('Corrupted/mismatched focused export cache: '+str(path))
        rows=load_inventory(path)
        if {ri(r['rva']) for r in rows}!={ri(x) for x in requested} or len(rows)!=len(requested):
            raise RuntimeError('Incomplete focused export rows: '+str(path))
        progress('{}: cached focused evidence for {} RVAs'.format(role,len(rows)))
        return rows
    with ExclusiveLock(root/'focused_evidence.lock'):
        req_path.write_text('\n'.join(requested)+'\n',encoding='utf-8')
        temp=folder/('focused_'+identity+'.partial.jsonl')
        if temp.exists():raise RuntimeError('Unfinished focused export: '+str(temp))
        cmd=[str(find_headless(ghidra_home)),str(root),PROJECT_NAME,
             '-process',meta.get('dll_name') or '',
             '-scriptPath',str(resource_dir()),'-postScript',script.name,
             str(temp),str(req_path),'-noanalysis','-readOnly','-max-cpu','4']
        execute(cmd,report_root(out_dir)/('ghidra_focused_evidence_'+role+'.log'),progress,
                required_marker='FOCUSED_INVENTORY_OK:')
        rows=load_inventory(temp)
        if len(rows)!=len(requested) or {ri(row['rva']) for row in rows}!={ri(r) for r in requested}:
            raise RuntimeError('Ghidra focused result missing requested RVA: '+str(temp))
        os.replace(temp,path)
        atomic_json(manifest,{'complete':True,'binary_sha256':binary_sha,
            'ghidra_build':build,'script_sha256':script_sha,'addresses':requested,
            'content_sha256':sha256(path),'function_count':len(rows)})
        progress('{}: refreshed {} truncated function evidence records'.format(role,len(rows)))
    return rows
