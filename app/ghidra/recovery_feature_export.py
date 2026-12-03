"""Read-only SHA-bound Ghidra shared export for the five v0.15.0 analyzers."""
import hashlib
import json
import os
import sys
from pathlib import Path
from app.reports.report_layout import report_root
from app.analysis.multi_method_recovery import FEATURE_SCHEMA,load_snapshot,rva,hx,load_features
from app.analysis.short_wrapper import _projects
from app.core.cache_engine import PROJECT_NAME, ExclusiveLock, execute, find_headless


from app.paths import ghidra_scripts_dir

def atomic_json(path,doc):
    p=Path(path);tmp=p.with_suffix(p.suffix+'.partial')
    with open(tmp,'w',encoding='utf-8') as f:
        json.dump(doc,f,ensure_ascii=False,indent=2);f.flush();os.fsync(f.fileno())
    os.replace(tmp,p)


def script_dir():
    return ghidra_scripts_dir()



def request_sets(folder):
    snapshot=load_snapshot(folder)
    known=sorted({rva(g['source_rva']) for g in snapshot['groups']})
    target=sorted({rva(c['rva']) for g in snapshot['groups'] for c in g['candidates']})
    assert known and target and None not in known and None not in target
    return snapshot['pair'],known,target


def _validate(records,expected):
    found={};want=set(expected)
    if len(records)!=len(want):raise ValueError('Feature export count mismatch')
    for item in records:
        v=rva(item.get('rva'))
        if (v not in want or v in found or item.get('schema')!=FEATURE_SCHEMA or
            type(item.get('truncated')) is not bool or type(item.get('instruction_count')) is not int or
            not isinstance(item.get('calls'),list) or not isinstance(item.get('pcode_hist'),dict)):
            raise ValueError('Bad experimental Ghidra export entry')
        if (type(item.get('total_calls')) is not int or item['total_calls']<len(item['calls'])
            or type(item.get('incoming_nonfunction_data_ref_total')) is not int
            or not isinstance(item.get('incoming_nonfunction_data_refs'),list)
            or item['incoming_nonfunction_data_ref_total']<len(item['incoming_nonfunction_data_refs'])
            or any(rva(x) is None for x in item['incoming_nonfunction_data_refs'])
            or any(not isinstance(c,dict) or rva(c.get('site_rva')) is None or
                   (c.get('callee_rva') is not None and rva(c['callee_rva']) is None)
                   for c in item['calls'])):
            raise ValueError('Invalid experimental Ghidra feature details')
        found[v]=item
    return found


def export_side(side,source_folder,output_folder,ghidra,cache,sha,addresses,progress=print):
    if not addresses:return {'mode':'EMPTY','count':0}
    folder=report_root(output_folder);folder.mkdir(parents=True,exist_ok=True)
    target=folder/('experimental_features_'+side+'.jsonl')
    meta=folder/('experimental_features_'+side+'.meta.json')
    req=folder/('experimental_features_'+side+'.request.txt')
    java=script_dir()/'ExportExperimentalFeatures.java'
    if not java.is_file():raise FileNotFoundError('Experimental Ghidra script missing in installation')
    script_sha=hashlib.sha256(java.read_bytes()).hexdigest()
    # Reuse the same strict SHA-256 Ghidra-project validation as the rest of DLL Analyzer.
    project,project_meta,ghidra_build=_projects(cache,sha,ghidra)
    exe=find_headless(ghidra)
    descriptor={'schema':FEATURE_SCHEMA,'binary_sha256':sha,'addresses':[hx(x) for x in addresses],
                'script_sha256':script_sha,'ghidra_build':ghidra_build,
                'project_sha256':project_meta.get('dll_sha256')}
    if target.exists() or meta.exists():
        if not target.is_file() or not meta.is_file():raise ValueError('Partial experimental feature cache: '+side)
        stored=json.loads(meta.read_text(encoding='utf-8'))
        if not stored.get('complete') or any(stored.get(k)!=v for k,v in descriptor.items()) or stored.get('sha256')!=hashlib.sha256(target.read_bytes()).hexdigest():
            raise ValueError('Stale/incompatible experimental cache for '+side)
        _validate([json.loads(s) for s in target.read_text(encoding='utf-8').splitlines() if s.strip()],addresses)
        return {'mode':'SHA_VERIFIED_CACHE','count':len(addresses)}
    with ExclusiveLock(project/'experimental_v150_export.lock'):
        # A second export may have completed while waiting to take the lock.
        if target.exists() or meta.exists():
            raise RuntimeError('Experimental cache appeared during lock; run again to verify it')
        req.write_text('\n'.join(hx(x) for x in addresses)+'\n',encoding='utf-8')
        temp=folder/('experimental_features_'+side+'.partial.jsonl')
        if temp.exists():
            raise RuntimeError('Previous incomplete Ghidra export; examine before retry: '+str(temp))
        cmd=[str(exe),str(project),PROJECT_NAME,'-process',project_meta.get('dll_name') or 'steamclient64.dll',
             '-scriptPath',str(java.parent),'-postScript',java.name,str(temp),str(req),
             '-noanalysis','-readOnly','-max-cpu','4']
        progress('Experimental Ghidra '+side+': exporting '+str(len(addresses))+' functions')
        execute(cmd,folder/('experimental_features_'+side+'.log'),progress,
                required_marker='EXPERIMENTAL_FEATURES_OK:'+str(len(addresses)))
        if not temp.is_file():
            raise RuntimeError('Ghidra reported completion without creating feature export: '+str(temp))
        rows=[json.loads(s) for s in temp.read_text(encoding='utf-8').splitlines() if s.strip()]
        _validate(rows,addresses)
        os.replace(temp,target)
        atomic_json(meta,{**descriptor,'complete':True,'count':len(rows),
                          'sha256':hashlib.sha256(target.read_bytes()).hexdigest()})
    return {'mode':'GHIDRA_READONLY_EXPORTED','count':len(rows)}


def run_export(folder,ghidra,cache,progress=print):
    pair,old,new=request_sets(folder)
    out=report_root(folder)/'experimental_v150_data'
    info={}
    info['known']=export_side('known',folder,out,ghidra,cache,pair['known_sha256'],old,progress)
    info['target']=export_side('target',folder,out,ghidra,cache,pair['target_sha256'],new,progress)
    # Check SHA after exporting before expensive analysis.
    feats=load_features(out,pair)
    if set(feats['known'])!=set(old) or set(feats['target'])!=set(new):
        raise ValueError('Experimental feature export does not cover all seven source RVA groups')
    return {'data_dir':str(out),'exports':info}
