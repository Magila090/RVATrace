"""v0.12.2 — immutable, SHA-verified union of targeted Ghidra evidence.

A rerun must not discard a validated focused export made in an earlier run.
Reports and decision statuses are not input evidence; only SHA-bound inventory
snapshots are. Original inventories, Ghidra projects and TOML are read-only.
"""
from pathlib import Path
from collections import defaultdict
import json

from app.core.cache_engine import sha256, load_inventory, resource_dir, PROJECT_NAME
from app.analysis.focused_evidence import _request_id, merge_focused_inventory
from app.analysis.structural_recovery import ri, hx

SCHEMA='dll_analyzer_evidence_union_v122_v1'
FIELDS=('direct_call_targets','string_reference_tokens','data_reference_tokens')


def _merge_overlap(previous, fresh):
    """Reject incompatible complete captures; do not make up missing references."""
    union=dict(previous)
    for field in FIELDS:
        before=set(previous.get(field) or ())
        after=set(fresh.get(field) or ())
        truncated_field=('direct_call_targets_truncated' if field=='direct_call_targets'
                         else 'reference_features_truncated')
        p_complete=(previous.get(truncated_field) is False)
        f_complete=(fresh.get(truncated_field) is False)
        if p_complete and not after.issubset(before):
            raise ValueError('Contradictory complete cached references for '+field)
        if f_complete and not before.issubset(after):
            raise ValueError('Contradictory complete focused export for '+field)
        union[field]=sorted(before|after)
        union[truncated_field]=not(p_complete or f_complete)
    # Favor full capture provenance where provided; do not allow status ERROR
    # to override a valid successful capture.
    for name in ('reference_features_status','cfg_status'):
        old=previous.get(name)
        new=fresh.get(name)
        if old!='ERROR' and new=='ERROR':
            union[name]=old
        elif old=='ERROR':
            union[name]=new
    return union


def _read_valid_snapshot(meta_path, script_sha, binary_sha, project_build):
    """Strict manifest, on-disk digest, exact request key and row inventory."""
    with meta_path.open(encoding='utf-8') as f:
        meta=json.load(f)
    if meta.get('script_sha256')!=script_sha:
        return None,'OLD_EXPORTER_SKIPPED'
    addresses=meta.get('addresses')
    if (meta.get('complete') is not True or meta.get('binary_sha256')!=binary_sha
        or meta.get('ghidra_build')!=project_build or not isinstance(addresses,list)
        or not addresses or any(ri(x) is None for x in addresses)
        or len(set(ri(x) for x in addresses))!=len(addresses)):
        raise RuntimeError('Invalid focused export metadata: '+str(meta_path))
    expected='focused_'+_request_id(binary_sha,project_build,script_sha,addresses)
    if meta_path.name!=expected+'.meta.json':
        raise RuntimeError('Focused export request digest does not match: '+str(meta_path))
    path=meta_path.with_name(expected+'.jsonl')
    if not path.is_file() or meta.get('content_sha256')!=sha256(path):
        raise RuntimeError('Missing or changed focused export content: '+str(path))
    rows=load_inventory(path)
    if (len(rows)!=len(addresses) or
        meta.get('function_count')!=len(rows) or
        len({ri(r.get('rva')) for r in rows})!=len(rows) or
        {ri(r.get('rva')) for r in rows}!={ri(r) for r in addresses}):
        raise RuntimeError('Partial or duplicate focused rows: '+str(path))
    return rows,'APPLIED'


def load_union(known_rows,target_rows,cache_root,pair_identity,project_paths=None):
    """Return (new_known, new_target, audit). No filesystem mutation.

    An absent old project is permitted; an existing corrupt cache fails closed.
    Only fully validated matching snapshots with the current exporter are used.
    """
    audit={'schema':SCHEMA,'roles':{},'source':'SHA_VERIFIED_FOCUSED_EXPORTS',
           'guarantee':'Code identity checked; semantic RVA identity NOT proven'}
    if known_rows is None or target_rows is None:
        return known_rows,target_rows,{**audit,'mode':'REPORT_ONLY_NO_INVENTORY'}
    if not cache_root:
        return known_rows,target_rows,{**audit,'mode':'NO_CACHE_ROOT'}
    script=resource_dir()/'ExportRvaFocusedEvidence.java'
    if not script.is_file():raise FileNotFoundError(str(script))
    script_hash=sha256(script)
    outputs=[];applied=0
    for role,rows in (('known',known_rows),('target',target_rows)):
        digest=pair_identity.get(role+'_sha256')
        if not isinstance(digest,str) or len(digest)!=64:
            raise ValueError('Missing SHA-256 identity for '+role)
        parent=Path(cache_root).expanduser().resolve()/digest
        projects=[]
        active = (project_paths or {}).get(role)
        if active:
            active = Path(active).resolve()
            if active.parent != parent.resolve():
                raise ValueError('Project path does not match cache identity for '+role)
        for project in ([active] if active else sorted(parent.glob('ghidra_*'))):
            marker=project/'analysis_ok.json'
            if not marker.is_file():continue
            meta=json.loads(marker.read_text(encoding='utf-8'))
            if (meta.get('dll_sha256')==digest and
                (project/(PROJECT_NAME+'.gpr')).is_file() and
                (project/(PROJECT_NAME+'.rep')).is_dir()):
                projects.append((project,meta))
        if len(projects)>1:
            raise RuntimeError('Ambiguous SHA-verified Ghidra project for '+role)
        stats={'snapshots':0,'unique_rvas':0,'old_exporter_skipped':0,
               'project':'NOT_FOUND' if not projects else 'SHA_VERIFIED'}
        overlays={}
        if projects:
            project,meta=projects[0]
            build=meta.get('ghidra_build_fingerprint')
            if not build:raise RuntimeError('Project build identity missing: '+str(project))
            for manifest in sorted((project/'focused_evidence_exports').glob('focused_*.meta.json')):
                snapshot,status=_read_valid_snapshot(manifest,script_hash,digest,build)
                if status!='APPLIED':
                    stats['old_exporter_skipped']+=1
                    continue
                # Always verify immutables against original complete inventory.
                merge_focused_inventory(rows,snapshot,[r['rva'] for r in snapshot])
                for row in snapshot:
                    r=ri(row['rva'])
                    overlays[r]=(_merge_overlap(overlays[r],row) if r in overlays else row)
                stats['snapshots']+=1
        # Apply once, avoiding repeated recalculation of ~60k rows.
        if overlays:
            merged=merge_focused_inventory(rows,list(overlays.values()),list(overlays))
            applied+=len(overlays)
            stats['unique_rvas']=len(overlays)
        else:merged=rows
        audit['roles'][role]=stats
        outputs.append(merged)
    audit['mode']='SHA_VERIFIED_UNION' if applied else 'NO_CACHED_FOCUSED_SNAPSHOTS'
    audit['total_unique_overlays']=applied
    return outputs[0],outputs[1],audit
