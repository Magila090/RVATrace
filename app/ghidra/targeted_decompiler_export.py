"""Targeted v0.15.6 Decompiler export from existing Ghidra projects.

SHA-bound, read-only, only requested functions; decomp failures are evidence,
not implicit exclusions. All experiment output lives in experimental_v156*.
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

SCHEMA='dll_analyzer_targeted_decomp_v156_v1'
PREFIX='experimental_decomp_v156_'
SCRIPT='ExportTargetedDecompilerV156.java'
MAX_FUNCTIONS=80
MAX_SITES=16
MAX_C_CHARS=24000


from app.paths import ghidra_scripts_dir

def script_file():
    return ghidra_scripts_dir()/SCRIPT


def _existing_candidates(ctx, source, values):
    allowed=ctx['candidates'][source]
    return [n for n in (rva(v) for v in values) if n in allowed]


def request_sets(folder):
    ctx=common_context(folder)
    if set(ctx['groups']) != {FILEEXISTS,*TICKETS,FLUSH,0x59C910,0x5E3740,0x9D84D0}:
        raise ValueError('Unexpected 7-group candidate snapshot')
    root=report_root(folder)/'experimental_v155'
    if not (root/'suite_review.json').is_file():
        raise FileNotFoundError('Run v0.15.5 suite first; full results required')
    doc=json.loads((root/'suite_review.json').read_text(encoding='utf-8-sig'))
    if doc.get('pair_identity')!=ctx['pair']:
        raise ValueError('v155 result belongs to a different DLL pair')
    old=defaultdict(set);new=defaultdict(set)
    for source in sorted(ctx['groups']):old[source] # Always include 7 source functions

    def include(source, vals):
        for val in _existing_candidates(ctx,source,vals):new[val]

    fe=json.loads((root/'fileexists.json').read_text(encoding='utf8'))
    fe_lead=fe['groups'][0].get('leader_rva')
    include(FILEEXISTS,[fe_lead,ctx['groups'][FILEEXISTS].get('best_rva'),0xDE930])
    # Two wrapper rivals by original 0.15.5 rank, only if distinct.
    rows=sorted(fe.get('details',[]),key=lambda x:(-int((x.get('evidence') or {}).get('exact_distinct_owners',0)),x.get('target_rva','')))
    include(FILEEXISTS,[x.get('target_rva') for x in rows[:5]])
    tic=json.loads((root/'tickets.json').read_text(encoding='utf8'))
    for group in tic['groups']:
        src=rva(group.get('source_rva'))
        if src not in TICKETS:continue
        include(src,[group.get('leader_rva'),group.get('previous_rva'),group.get('most_shifted_rival_rva')])
        if src==0x82C680:include(src,[0x7DA400])
        for section in tic['details']:
            if rva(section.get('source_rva'))==src:
                top=sorted(section.get('candidates',[]),key=lambda r:(-int((r.get('table_evidence') or {}).get('exact_slot_anchors',0)),r['target_rva']))
                include(src,[r['target_rva'] for r in top[:4]])
    # All 8 FlushToDisk competitors, because this is the main unresolved function.
    for target in sorted(ctx['candidates'][FLUSH]):new[target]
    strong=json.loads((root/'strong.json').read_text(encoding='utf8'))
    for group in strong['groups']:
        src=rva(group.get('source_rva'))
        if src not in ctx['groups']:continue
        include(src,[group.get('call_leader_rva'),group.get('pcode_leader_rva'),group.get('second_call_rva')])
        for section in strong['details']:
            if rva(section.get('source_rva'))==src:
                top=sorted(section.get('candidates',[]),key=lambda r:(-(r.get('call_score') if r.get('call_score') is not None else -1),r['target_rva']))
                include(src,[r['target_rva'] for r in top[:5]])
    # Select a few matching interface owner functions, independently of the
    # FileExists candidate's own decompiler output, to inspect table identity.
    if ctx['v154']['known'] and ctx['v154']['target']:
        v154=ctx['v154'];own=v154['known'][FILEEXISTS];tar=v154['target'].get(rva(fe_lead))
        if tar:
            src_refs=defaultdict(list);dst_refs=defaultdict(list)
            for w in own.get('pointer_slots',[]):
                for ref in w.get('owner_code_refs',[]):
                    src=rva(ref.get('owner_rva'))
                    if src in ctx['vt']:src_refs[(ctx['vt'][src],ref.get('delta'))].append((src,rva(ref.get('site_rva'))))
            for w in tar.get('pointer_slots',[]):
                for ref in w.get('owner_code_refs',[]):dst_refs[(rva(ref.get('owner_rva')),ref.get('delta'))].append(rva(ref.get('site_rva')))
            owners=0
            for key,oldsites in sorted(src_refs.items()):
                target_sites=dst_refs.get(key,[])
                if not target_sites:continue
                src,site=oldsites[0]; target=key[0]
                if site is None or src is None or target is None:continue
                # If an owner contains huge code, the Java per-function budget
                # still applies. Choose at most three matched owners.
                old[src].add(site)
                new[target].add(target_sites[0])
                owners+=1
                if owners>=3:break

    # Flush caller argument conflict sites (source+target). Keep a bounded
    # per-function request, and only for requested candidates.
    fl=json.loads((root/'flush.json').read_text(encoding='utf8'))
    for entry in fl.get('details',[]):
        target=rva(entry.get('target_rva'))
        if target not in new:continue
        for r in entry.get('conflict_sites',[]):
            a,b=rva(r.get('old_site_rva')),rva(r.get('new_site_rva'))
            if a is not None and len(old[FLUSH])<MAX_SITES:old[FLUSH].add(a)
            if b is not None and len(new[target])<MAX_SITES:new[target].add(b)
    if len(old)>MAX_FUNCTIONS or len(new)>MAX_FUNCTIONS:
        raise ValueError('Too many requested decompiler functions')
    # reject unrecognized RVA: optional owner functions are VT-verified pairs
    return ctx['pair'],{s:sorted(v)[:MAX_SITES] for s,v in sorted(old.items())},\
           {s:sorted(v)[:MAX_SITES] for s,v in sorted(new.items())}


def _request_payload(rows):
    return '\n'.join(hx(r)+'|'+','.join(hx(s) for s in sites) for r,sites in rows.items())+'\n'


def _validate(rows, requested):
    if len(rows)!=len(requested):raise ValueError('Missing targeted decompilation records')
    found={}
    for d in rows:
        val=rva(d.get('rva'))
        if d.get('schema')!=SCHEMA or val not in requested or val in found:
            raise ValueError('Wrong/duplicate function RVA in targeted decompilation')
        if d.get('status') not in ('OK','DECOMPILATION_FAILED','NO_FUNCTION_START','ERROR','TOO_MANY_PCODE_OPS','EXCESSIVE_INSTRUCTIONS'):
            raise ValueError('Bad decompilation status')
        if d.get('requested_sites')!=[hx(x) for x in requested[val]]:
            raise ValueError('Wrong decompilation site set for '+str(val))
        if d['status']=='OK':
            if (type(d.get('pcode_ops')) is not int or d['pcode_ops']<0 or not isinstance(d.get('opcodes'),dict)
                or not isinstance(d.get('call_sites'),list) or not isinstance(d.get('sites'),list)
                or not isinstance(d.get('small_constants'),dict) or not isinstance(d.get('field_offsets'),dict)
                or not isinstance(d.get('c_code'),str) or len(d['c_code'])>MAX_C_CHARS):
                raise ValueError('Bad successful decompiler result')
            if type(d.get('c_truncated')) is not bool or type(d.get('pcode_truncated')) is not bool:
                raise ValueError('Missing v156 truncation indicators')
        found[val]=d
    return found


def load_saved(folder,pair,requests=None):
    folder=report_root(folder);out={'known':{},'target':{}}
    script=script_file()
    if not script.is_file():raise FileNotFoundError(str(script))
    sh=hashlib.sha256(script.read_bytes()).hexdigest()
    for side,sha in (('known',pair['known_sha256']),('target',pair['target_sha256'])):
        fp=folder/(PREFIX+side+'.jsonl');mp=folder/(PREFIX+side+'.meta.json')
        if not fp.exists() and not mp.exists():continue
        if not fp.is_file() or not mp.is_file():raise ValueError('Partial v156 '+side+' export')
        meta=json.loads(mp.read_text(encoding='utf8'))
        if (meta.get('schema')!=SCHEMA or meta.get('binary_sha256')!=sha or meta.get('script_sha256')!=sh
            or meta.get('complete') is not True or meta.get('sha256')!=hashlib.sha256(fp.read_bytes()).hexdigest()):
            raise ValueError('Invalid/mismatched v156 SHA256 '+side)
        requested={rva(k):[rva(s) for s in v] for k,v in (meta.get('request_sites') or {}).items()}
        if None in requested or any(None in v for v in requested.values()):raise ValueError('Bad RVA request metadata')
        if requests and requested!={k:list(v) for k,v in requests[side].items()}:
            raise ValueError('Export request set no longer matches selected candidates '+side)
        out[side]=_validate([json.loads(x) for x in fp.read_text(encoding='utf8').splitlines() if x.strip()],requested)
        if meta.get('count')!=len(out[side]):raise ValueError('Incorrect export count')
    return out


def _archive_existing(dest,files,progress):
    old=dest/'interrupted_or_outdated_v156';old.mkdir(exist_ok=True)
    for f in files:
        if not f.exists():continue
        dst=old/f.name;count=1
        while dst.exists():dst=old/(f.name+'.'+str(count));count+=1
        os.replace(f,dst)
        progress('v156 preserved old/partial file: '+str(dst))


def _export(side,output,ghidra,cache,sha,requests,progress):
    project,proj_meta,build=_projects(cache,sha,ghidra)
    headless=find_headless(ghidra)
    output.mkdir(parents=True,exist_ok=True)
    fp=output/(PREFIX+side+'.jsonl');mp=output/(PREFIX+side+'.meta.json')
    script=script_file()
    desc={'schema':SCHEMA,'binary_sha256':sha,'script_sha256':hashlib.sha256(script.read_bytes()).hexdigest(),
          'request_sites':{hx(k):[hx(s) for s in v] for k,v in requests.items()},
          'ghidra_build':build,'project_sha256':proj_meta.get('dll_sha256')}
    with ExclusiveLock(project/'experimental_v156_export.lock'):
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
        progress(f'v156 targeted decompilation {side}: {len(requests)} functions')
        execute(command,output/(PREFIX+side+'.log'),progress,
                required_marker='TARGETED_DECOMP_V156_OK:'+str(len(requests)))
        if not partial.exists():raise ValueError('Missing decompilation export')
        rows=_validate([json.loads(x) for x in partial.read_text(encoding='utf8').splitlines() if x.strip()],requests)
        os.replace(partial,fp)
        atomic_json(mp,{**desc,'complete':True,'count':len(rows),'sha256':hashlib.sha256(fp.read_bytes()).hexdigest()})
        return {'mode':'READ_ONLY_GHIDRA_DECOMPILED','count':len(rows)}


def run_export(folder,ghidra,cache,progress=print):
    pair,old,new=request_sets(folder)
    dest=report_root(folder)/'experimental_v156_data'
    infos={'known':_export('known',dest,ghidra,cache,pair['known_sha256'],old,progress),
           'target':_export('target',dest,ghidra,cache,pair['target_sha256'],new,progress)}
    data=load_saved(dest,pair,{'known':old,'target':new})
    if set(data['known'])!=set(old) or set(data['target'])!=set(new):
        raise ValueError('Incomplete decompilation coverage')
    return {'folder':str(dest),'requested_old':len(old),'requested_new':len(new),**infos}
