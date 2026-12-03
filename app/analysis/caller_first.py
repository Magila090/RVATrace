"""v0.13.0 caller-first RVA candidate recovery.

Exact caller-site correspondence is additional static evidence, not semantic
proof. No TOML writes; indirect dispatch excluded from this channel. All
binary and script cache entries are SHA256-bound, exports are read-only.
"""
from collections import defaultdict, Counter
from pathlib import Path
from app.reports.report_layout import report_root
import csv
import hashlib
import json
import os
from app.core.cache_engine import PROJECT_NAME, ExclusiveLock, atomic_json, execute, find_headless, resource_dir, sha256
from app.analysis.short_wrapper import _projects
from app.analysis.structural_recovery import ri, hx

SCHEMA='dll_analyzer_caller_first_v130_v1'
AUDIT_SCHEMA='dll_analyzer_caller_first_review_v130_v1'
MAX_REQUESTS=8192
MAX_SITES=4096
MIN_SUPPORT=3
MAX_TARGET_CALLERS=20000
TARGET_BATCH=256


def vt_unique_pairs(path):
    """Unique, reciprocal, 1.0 exact instruction VT anchors (no duplicate votes)."""
    by_source=defaultdict(set);by_target=defaultdict(set);methods=defaultdict(set)
    with open(path,'r',encoding='utf-8-sig',newline='') as f:
        for row in csv.DictReader(f):
            a=ri(row.get('source_rva'));b=ri(row.get('target_rva'))
            if a is None or b is None:continue
            if row.get('correlator') not in ('Exact Function Instructions Match','Exact Function Bytes Match'):
                continue
            try:sim=float(row.get('similarity') or 0)
            except ValueError:continue
            if sim < .999999:continue
            by_source[a].add(b);by_target[b].add(a)
            methods[(a,b)].add(row['correlator'])
    return {a:next(iter(bs)) for a,bs in by_source.items() if len(bs)==1
            and len(by_target[next(iter(bs))])==1},methods


def verify_records(records,role,request,inventory):
    wanted=set(request);indexed={ri(x.get('rva')):x for x in inventory or []}
    if len(records)!=len(wanted) or None in wanted:raise ValueError('Caller-first record count mismatch')
    found={}
    for rec in records:
        if not isinstance(rec,dict) or rec.get('schema')!=SCHEMA or rec.get('mode')!=role or rec.get('complete') is not True:
            raise ValueError('Invalid caller-first export schema or mode')
        r=ri(rec.get('rva'))
        if r not in wanted or r in found or r not in indexed:raise ValueError('Unexpected/duplicate RVA in caller-first export')
        obs=rec.get('observations');
        if not isinstance(obs,dict) or type(obs.get('direct_calls_total')) is not int or obs['direct_calls_total']<0:
            raise ValueError('Invalid callsite totals')
        items=obs.get('calls');total=obs['direct_calls_total']
        if not isinstance(items,list) or len(items)!=min(total,MAX_SITES) or obs.get('truncated') is not (total>MAX_SITES):
            raise ValueError('Invalid callsite count/truncation')
        sites=set()
        for call in items:
            if not isinstance(call,dict):raise ValueError('Invalid callsite')
            address=ri(call.get('site_rva'));offset=call.get('offset')
            if address is None or type(offset) is not int or offset<0 or address in sites:
                raise ValueError('Invalid site RVA or offset')
            sites.add(address)
            if role=='source':
                caller=ri(call.get('caller_rva'))
                if caller is None or caller not in indexed or address-caller!=offset:raise ValueError('Invalid incoming caller offset')
            else:
                if address-r!=offset:raise ValueError('Invalid outgoing caller offset')
                callee=call.get('callee_rva')
                if callee is not None and ri(callee) not in indexed:raise ValueError('Invalid direct callee function entry')
        found[r]=rec
    if set(found)!=wanted:raise ValueError('Missing caller-first export entries')
    return found


def _read_records(path):
    return [json.loads(s) for s in Path(path).read_text(encoding='utf-8').splitlines() if s.strip()]


def export_or_load(ghidra_home,cache_root,binary_sha,addresses,inventory,out,role,progress=print):
    wanted=sorted(set(addresses))
    if not wanted:return {},{'mode':'EMPTY_REQUEST','count':0}
    if role not in ('source','target') or len(wanted)>MAX_REQUESTS:
        raise ValueError('Caller-first request exceeds safety limit')
    if not cache_root:raise ValueError('Caller-first requires old SHA256 analysis_cache')
    project,metadata,build=_projects(cache_root,binary_sha,ghidra_home)
    script=resource_dir()/'ExportCallerFirstEvidence.java'
    payload={'schema':SCHEMA,'role':role,'binary_sha256':binary_sha,'ghidra_build':build,
             'script_sha256':sha256(script),'addresses':[hx(v) for v in wanted]}
    token=hashlib.sha256(json.dumps(payload,sort_keys=True).encode()).hexdigest()[:24]
    folder=project/'caller_first_exports';path=folder/('caller_'+token+'.jsonl');meta=folder/('caller_'+token+'.meta.json')
    req=folder/('caller_'+token+'.requests.txt')
    if path.exists() or meta.exists():
        if not path.is_file() or not meta.is_file():raise RuntimeError('Partial caller-first cache')
        stored=json.loads(meta.read_text(encoding='utf-8'))
        if stored.get('complete') is not True or stored.get('content_sha256')!=sha256(path) or any(stored.get(k)!=v for k,v in payload.items()):
            raise RuntimeError('Corrupted/foreign caller-first cache')
        return verify_records(_read_records(path),role,wanted,inventory),{'mode':'SHA_VERIFIED_CACHE','count':len(wanted)}
    if ghidra_home is None:return {},{'mode':'GHIDRA_NOT_REQUESTED','count':0,'requested':len(wanted)}
    folder.mkdir(parents=True,exist_ok=True)
    with ExclusiveLock(project/'caller_first.lock'):
        if path.exists() or meta.exists():raise RuntimeError('Caller-first cache appeared during export')
        req.write_text('\n'.join(hx(v) for v in wanted)+'\n',encoding='utf-8')
        temp=folder/('caller_'+token+'.partial.jsonl')
        if temp.exists():raise RuntimeError('Interrupted earlier caller-first export; inspect partial data')
        cmd=[str(find_headless(ghidra_home)),str(project),PROJECT_NAME,'-process',metadata.get('dll_name') or '',
             '-scriptPath',str(resource_dir()),'-postScript',script.name,str(temp),str(req),role,
             '-noanalysis','-readOnly','-max-cpu','4']
        execute(cmd,report_root(out)/('ghidra_caller_first_'+role+'.log'),progress,required_marker='CALLER_FIRST_OK:')
        data=verify_records(_read_records(temp),role,wanted,inventory)
        os.replace(temp,path)
        atomic_json(meta,{**payload,'complete':True,'content_sha256':sha256(path),'count':len(wanted)})
        return data,{'mode':'GHIDRA_READONLY_EXPORTED','count':len(wanted)}


def source_requests(auto):
    """Include 17 pending and baseline holdouts, exclude Dispatch by existing 46-group report."""
    items=auto.get('items') or []
    return sorted({r for item in items if (r:=ri(item.get('source_rva'))) is not None})


def target_caller_requests(source_records,vt_pairs):
    needed=set()
    for record in source_records.values():
        if record['observations']['truncated']:continue
        for call in record['observations']['calls']:
            v=vt_pairs.get(ri(call['caller_rva']))
            if v is not None:needed.add(v)
    if len(needed)>MAX_TARGET_CALLERS:
        raise RuntimeError('Too many target callers for read-only batch; requires smaller verified cohort')
    return sorted(needed)


def caller_matches(source_record,vt_pairs,target_records):
    """A caller counts once regardless of VT correlator/number of CALL instructions."""
    by_callee=defaultdict(lambda:defaultdict(list));valid=0;missing=0;unknown=0;collisions=[]
    all_pair_callers=set();observed=[]
    if not source_record or source_record['observations']['truncated']:
        return {'coverage':'INCOMPLETE_SOURCE_CALLS','total':source_record['observations']['direct_calls_total'] if source_record else 0,
                'unique_matched_callers':0,'matches':[],'missing':0,'unknown':0}
    for old in source_record['observations']['calls']:
        original=ri(old['caller_rva']);target=vt_pairs.get(original)
        if target is None:continue
        t=target_records.get(target)
        if t is None or t['observations']['truncated']:
            unknown+=1;continue
        all_pair_callers.add(original)
        lookup={i['offset']:i for i in t['observations']['calls']}
        site=lookup.get(old['offset'])
        if site is None:
            missing+=1;continue
        callee=ri(site.get('callee_rva'))
        if callee is None:
            unknown+=1;continue
        valid+=1
        by_callee[callee][original].append({'source_caller':hx(original),'target_caller':hx(target),
            'source_site':old['site_rva'],'target_site':site['site_rva'],'offset':old['offset']})
        observed.append((original,callee))
    matches=[]
    for callee,callers in by_callee.items():
        sites=[row for series in callers.values() for row in series]
        matches.append({'rva':hx(callee),'caller_count':len(callers),'site_count':len(sites),
            'distinct_offsets':len(set(x['offset'] for x in sites)),
            'supporting_callers':sorted(hx(c) for c in callers),'callsite_pairs':sites[:100]})
    matches.sort(key=lambda x:(-x['caller_count'],-x['site_count'],ri(x['rva'])))
    return {'coverage':'COMPLETE_SOURCE_CALLS','total':source_record['observations']['direct_calls_total'],
        'unique_matched_callers':len(all_pair_callers),'matched_sites':valid,'missing_offset':missing,
        'unknown_callee':unknown,'matches':matches}


def _table_lead(table_review,source):
    for item in (table_review or {}).get('items',[]):
        if ri(item.get('source_rva'))!=source:continue
        matched=[]
        for c in item.get('candidates',[]):
            bp=c.get('best_pair') or {}
            hold=bp.get('heldout') or {}
            if bp.get('same_center_index') and hold.get('mapped',0)>=2 and hold.get('conflict',0)==0:
                matched.append({'rva':hx(ri(c['target_rva'])),'heldout_mapped':hold.get('mapped'),
                                'training_mapped':(bp.get('training') or {}).get('mapped',0)})
        return sorted(matched,key=lambda x:(-x['heldout_mapped'],ri(x['rva'])))
    return []


def audit(pair,auto,source_records,target_records,vt_pairs,table_review=None,export_info=None):
    items=[]; controls=[]
    baseline={ri(x['source_rva']):ri(x['best_rva']) for x in auto.get('items',[])
             if x.get('decision')=='BASELINE_PRESERVED_PROVISIONAL' and ri(x.get('best_rva')) is not None}
    for item in auto.get('items',[]):
        source=ri(item.get('source_rva'))
        if source is None:continue
        result=caller_matches(source_records.get(source),vt_pairs,target_records)
        matches=result['matches'];top=matches[0] if matches else None
        runner=matches[1] if len(matches)>1 else None
        first=top['caller_count'] if top else 0
        second=runner['caller_count'] if runner else 0
        existing=ri(item.get('best_rva'))
        status='NO_MAPPED_CALLERS'
        if result['coverage']=='INCOMPLETE_SOURCE_CALLS':status='INCOMPLETE_SOURCE_CALLS'
        elif top:
            status='CALLER_CANDIDATE_REVIEW'
            if first>=MIN_SUPPORT and not runner and result['unknown_callee']==0 and result['missing_offset']==0:
                status='CALLER_DISTINGUISHED_HYPOTHESIS'
                # Keep a separate stronger status only when an independently existing candidate agrees.
                if existing==ri(top['rva']) and item.get('decision')!='BASELINE_PRESERVED_PROVISIONAL':
                    status='CALLER_GUARDED_HYPOTHESIS'
            elif runner and first==second:status='CALLER_AMBIGUOUS'
        table=_table_lead(table_review,source)
        if not matches and table:status='TABLE_POSITION_SUPPORT_REVIEW'
        items.append({'source_rva':hx(source),'names':item.get('names',[]),
          'previous_best_rva':item.get('best_rva'),'previous_decision':item.get('decision'),
          'best_caller_rva':top['rva'] if top else None,'status':status,
          'candidate_count':len(matches),'callers':result,'table_leads':table,
          'independent_ground_truth':False,'toml_updated':False})
        if source in baseline and top:
            controls.append({'source_rva':hx(source),'expected_provisional':hx(baseline[source]),
              'caller_best':top['rva'],'same':ri(top['rva'])==baseline[source],
              'supporting_callers':top['caller_count'],'not_independent_truth':True})
    # A target used by two unrelated source functions is not a unique mapping.
    proposed=defaultdict(list)
    for x in items:
        if x['status']=='CALLER_GUARDED_HYPOTHESIS':
            proposed[x['best_caller_rva']].append(x)
    for target,owners in proposed.items():
        if len(owners)>1:
            for x in owners:
                x['status']='GLOBAL_CALLEE_COLLISION_REVIEW'
                x['collision_sources']=[a['source_rva'] for a in owners]
    # Negative controls are other, distinct *source groups* for a proposed
    # target. They exercise false support; they are NOT independently true RVAs.
    hard_negatives=[]
    for item in items:
        if item['status']!='CALLER_GUARDED_HYPOTHESIS':continue
        wrong_support=[]
        for other in items:
            if other is item:continue
            for cand in other['callers']['matches']:
                if cand['rva']==item['best_caller_rva']:
                    wrong_support.append({'source_rva':other['source_rva'],
                           'distinct_callers':cand['caller_count']})
        hard_negatives.append({'source_rva':item['source_rva'],
             'target_rva':item['best_caller_rva'],'competing_sources':wrong_support,
             'false_threshold_hits':sum(x['distinct_callers']>=MIN_SUPPORT for x in wrong_support)})
    for case in hard_negatives:
        if case['false_threshold_hits']:
            for x in items:
                if x['source_rva']==case['source_rva']:
                    x['status']='HARD_NEGATIVE_COLLISION_REVIEW'
    guarded=[x for x in items if x['status']=='CALLER_GUARDED_HYPOTHESIS']
    total_pending=sum(x.get('previous_decision')!='BASELINE_PRESERVED_PROVISIONAL' for x in items)
    return {'schema':AUDIT_SCHEMA,'pair_identity':pair,'exports':export_info or {},
      'summary':{'source_groups':len(items),'pending_groups':total_pending,
        'vt_unique_caller_pairs':len(vt_pairs),'new_guarded_caller_hypotheses':len(guarded),
        'baseline_control_compared':len(controls),
        'baseline_control_agreements':sum(c['same'] for c in controls),
        'hard_negative_controls':len(hard_negatives),
        'hard_negative_alerts':sum(x['false_threshold_hits']>0 for x in hard_negatives),
        'ground_truth_verified':0},'items':items,'provisional_baseline_controls':controls,
      'hard_negative_controls':hard_negatives,
      'warning':'STATIC DIRECT CALL evidence only. VT correspondences and provisional baselines are NOT independent ground truth. Exact site offsets can differ under compiler changes; missing offsets are not negative proof. No TOML edits or definitive functional equivalence.'}


def write_reports(out,doc):
    out=report_root(out);out.mkdir(parents=True,exist_ok=True)
    atomic_json(out/'caller_first_review.json',doc)
    cols=['source_rva','names','previous_best_rva','best_caller_rva','status','candidate_count',
          'matched_callers','matched_sites','unmapped_or_unknown','table_leads']
    with (out/'caller_first_summary.csv').open('w',encoding='utf-8-sig',newline='') as f:
        w=csv.DictWriter(f,fieldnames=cols);w.writeheader()
        for item in doc['items']:
            c=item['callers'];best=c['matches'][0] if c['matches'] else {}
            w.writerow({'source_rva':item['source_rva'],'names':';'.join(item['names']),
                'previous_best_rva':item['previous_best_rva'],'best_caller_rva':item['best_caller_rva'],
                'status':item['status'],'candidate_count':item['candidate_count'],
                'matched_callers':best.get('caller_count',0),'matched_sites':best.get('site_count',0),
                'unmapped_or_unknown':c.get('unknown_callee',0)+c.get('missing_offset',0),
                'table_leads':';'.join(v['rva'] for v in item['table_leads'])})
    cols=['source_rva','target_rva','rank','matched_callers','matched_sites','distinct_offsets','paired_caller_rvas']
    with (out/'caller_first_candidates.csv').open('w',encoding='utf-8-sig',newline='') as f:
        w=csv.DictWriter(f,fieldnames=cols);w.writeheader()
        for item in doc['items']:
            for n,c in enumerate(item['callers']['matches'],1):
                w.writerow({'source_rva':item['source_rva'],'target_rva':c['rva'],'rank':n,
                    'matched_callers':c['caller_count'],'matched_sites':c['site_count'],
                    'distinct_offsets':c['distinct_offsets'],
                    'paired_caller_rvas':';'.join(c['supporting_callers'])})
    cols=['source_rva','expected_provisional','caller_best','same','supporting_callers','not_independent_truth']
    with (out/'caller_first_baseline_controls.csv').open('w',encoding='utf-8-sig',newline='') as f:
        w=csv.DictWriter(f,fieldnames=cols);w.writeheader();w.writerows(doc['provisional_baseline_controls'])
    with (out/'caller_first_hard_negatives.csv').open('w',encoding='utf-8-sig',newline='') as f:
        cols=['source_rva','target_rva','competing_sources','false_threshold_hits']
        w=csv.DictWriter(f,fieldnames=cols);w.writeheader()
        for row in doc['hard_negative_controls']:
            w.writerow({**row,'competing_sources':';'.join(v['source_rva'] for v in row['competing_sources'])})
    if 'external_validation' in doc:
        with (out/'caller_first_external_validation.csv').open('w',encoding='utf-8-sig',newline='') as f:
            cols=['source_rva','verified_target_rva','caller_best_rva','agrees']
            w=csv.DictWriter(f,fieldnames=cols);w.writeheader();w.writerows(doc['external_validation'])
    return ['caller_first_review.json','caller_first_summary.csv','caller_first_candidates.csv','caller_first_baseline_controls.csv','caller_first_hard_negatives.csv']


def _source_report(folder):
    from app.analysis.automatic_recovery import _read
    auto=_read(folder,'automatic_recovery_review.json',required=True)
    table=_read(folder,'table_crossvalidation_review.json')
    return auto,table


def _discover_vt(folder,pair,provided=None):
    if provided:
        path=Path(provided)
        if not path.is_file():raise FileNotFoundError(str(path))
        return path
    candidates=sorted(report_root(folder).glob('vt_*.csv'))
    if not candidates:raise FileNotFoundError('Version Tracking CSV vt_*.csv not found in output folder')
    stem='vt_'+pair['known_sha256'][:12]+'__'+pair['target_sha256'][:12]+'__'
    filtered=[p for p in candidates if p.name.startswith(stem)]
    if len(filtered)!=1:raise ValueError('Expected one matching Version Tracking CSV, found '+str(len(filtered)))
    return filtered[0]


def run_caller_first(out,cache_root=None,ghidra_home=None,vt_file=None,
                     known_inventory=None,target_inventory=None,ground_truth_file=None,progress=print):
    from app.analysis.automatic_recovery import load_reports,resolve_inventories
    folder=report_root(out)
    reports=load_reports(folder)
    pair=reports['matching_review.json']['pair_identity']
    old_inventory,new_inventory,status=resolve_inventories(folder,reports,
          known_inventory,target_inventory,cache_root=cache_root)
    auto,table=_source_report(folder)
    vt_path=_discover_vt(folder,pair,vt_file)
    pair_map,_=vt_unique_pairs(vt_path)
    req=source_requests(auto)
    if len(req)>MAX_REQUESTS:raise ValueError('Too many source RVAs')
    src={};dest={}
    info={'inventory_mode':status['mode'],'source':'NOT_EXPORTED','target':'NOT_EXPORTED'}
    if old_inventory is not None and new_inventory is not None:
        if not cache_root:raise ValueError('Specify SHA256 analysis_cache to read verified Ghidra projects')
        src,sinfo=export_or_load(ghidra_home,cache_root,pair['known_sha256'],req,
                                 old_inventory,folder,'source',progress)
        info['source']=sinfo
        requests=target_caller_requests(src,pair_map)
        batches=[]
        for start in range(0,len(requests),TARGET_BATCH):
            batch=requests[start:start+TARGET_BATCH]
            records,tinfo=export_or_load(ghidra_home,cache_root,pair['target_sha256'],batch,
                                  new_inventory,folder,'target',progress)
            if set(dest).intersection(records):raise RuntimeError('Duplicate target caller across batches')
            dest.update(records);batches.append(tinfo)
        info['target']={'mode':'BATCHED_VERIFIED_EXPORT' if batches else 'EMPTY_REQUEST',
                        'count':len(dest),'batches':batches}
        info['requested_target_callers']=len(requests)
    doc=audit(pair,auto,src,dest,pair_map,table,info)
    if ground_truth_file:
        ext=json.loads(Path(ground_truth_file).read_text(encoding='utf-8-sig'))
        if ext.get('pair_identity')!=pair or not isinstance(ext.get('verified_rvas'),dict):
            raise ValueError('External RVA ground truth must be explicitly SHA-pair-bound')
        verified={ri(k):ri(v) for k,v in ext['verified_rvas'].items()}
        if None in verified or None in verified.values():
            raise ValueError('Invalid external RVA ground truth')
        doc['external_validation']=[{'source_rva':x['source_rva'],
            'verified_target_rva':hx(verified[ri(x['source_rva'])]),
            'caller_best_rva':x['best_caller_rva'],
            'agrees':ri(x.get('best_caller_rva'))==verified[ri(x['source_rva'])]}
            for x in doc['items'] if ri(x['source_rva']) in verified]
        doc['summary']['ground_truth_verified']=len(doc['external_validation'])
        doc['summary']['ground_truth_agreements']=sum(x['agrees'] for x in doc['external_validation'])
    write_reports(folder,doc)
    return {'mode':status['mode'],**doc['summary'],'source_export':info['source'],
            'target_export':info['target'],'reports':str(folder/'caller_first_review.json')}
