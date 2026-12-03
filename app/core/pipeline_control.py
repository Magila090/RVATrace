"""Run isolation, option dependencies and transparent completion reporting."""
from pathlib import Path
from datetime import datetime
from uuid import uuid4
import re

# GUI names are also the report names, except for the external correlators.
OPTIONS = {
    'auto_vt':'auto_vt', 'auto_bsim':'auto_bsim', 'auto_location':'auto_location_enabled',
    'deep_cfg':'deep_cfg_enabled', 'call_xrefs':'xref_enabled', 'data_xrefs':'data_xrefs_enabled',
    'table_alignment':'table_alignment_enabled', 'local_alignment':'local_alignment_enabled',
    'interior_alignment':'interior_enabled', 'adaptive_candidates':'adaptive_enabled',
    'structural_recovery':'structural_recovery_enabled', 'joint_graph':'joint_graph_enabled',
    'global_consistency':'global_consistency_enabled', 'usage_context':'usage_enabled',
    'table_identity':'identity_enabled', 'table_family':'family_enabled',
    'positional_alignment':'positional_enabled', 'crossvalidation':'crossvalidation_enabled',
    'deep_context':'deep_context_enabled', 'table_usage':'table_usage_enabled',
    'owner_recovery':'owner_recovery_enabled', 'owner_flow':'owner_flow_enabled',
    'automatic_recovery':'automatic_recovery_enabled', 'late_pipeline':'late_pipeline_enabled',
    'dispatch':'dispatch_enabled',
}
DEPENDENCIES = {
    'local_alignment':('vt',), 'adaptive_candidates':('local_alignment',),
    'structural_recovery':('adaptive_candidates',), 'joint_graph':('adaptive_candidates',),
    'global_consistency':('joint_graph',), 'usage_context':('joint_graph',),
    'table_identity':('usage_context',), 'table_family':('table_identity',),
    'positional_alignment':('table_family',), 'crossvalidation':('table_identity','joint_graph'),
    'deep_context':('crossvalidation',), 'table_usage':('crossvalidation',),
    'owner_recovery':('crossvalidation',), 'owner_flow':('crossvalidation',),
    'automatic_recovery':('adaptive_candidates','joint_graph'),
    'late_pipeline':('automatic_recovery','crossvalidation','vt'),
}
REPORT_KEYS = {k:k for k in OPTIONS if k not in ('auto_vt','auto_bsim','late_pipeline','dispatch')}
REPORT_KEYS.update(crossvalidation='table_crossvalidation',dispatch='dispatch_v158')
NO_WORK = {'no_ambiguous_entries','No ambiguous sources','No ambiguous or non-start locations',
           'No ambiguous/nonstart/hinted source entries','No interior locations or candidate instruction windows'}
LATE_STAGES = ('v0.15.0','v0.15.1','v0.15.2','v0.15.3','v0.15.4')

def missing_dependencies(selected, manual_vt=False):
    available = dict(selected, vt=bool(manual_vt or selected.get('auto_vt')))
    return {name:[d for d in deps if not available.get(d)] for name,deps in DEPENDENCIES.items()
            if available.get(name) and any(not available.get(d) for d in deps)}

def reserve_results(path):
    """Never overwrite an earlier run; the separate SHA cache is still reusable."""
    path=Path(path).expanduser().resolve()
    path.mkdir(parents=True,exist_ok=True)
    if not any(path.iterdir()):
        return path
    stamp=datetime.now().strftime('%Y%m%d-%H%M%S')
    base=re.sub(r'_\d{8}-\d{6}_[0-9a-f]{6}$','',path.name)
    fresh=path.with_name(base+'_'+stamp+'_'+uuid4().hex[:6])
    fresh.mkdir()
    return fresh

def successful(status):
    return isinstance(status,dict) and str(status.get('status','')).upper()=='OK'

def stage_record(enabled, raw, missing=()):
    if not enabled:return {'status':'DISABLED'}
    if raw is None:return {'status':'BLOCKED','reason':'Missing or unsuccessful prerequisites', 'dependencies':list(missing)}
    state=str(raw.get('status','')).upper()
    reason=raw.get('reason') or raw.get('message') or raw.get('error')
    if state=='OK':return {'status':'OK'}
    if state=='NO_WORK' or (state=='SKIPPED' and reason in NO_WORK):return {'status':'NO_WORK','reason':reason}
    if state.startswith('SKIPPED') or state=='BLOCKED':return {'status':'BLOCKED','reason':reason or state,'dependencies':list(missing)}
    return {'status':'FAILED','reason':reason or state or 'Unrecognized stage result'}

def completion(summary, selected, manual_vt=False, manual_bsim=False):
    records={'base_analysis':{'status':'OK'}, 'candidate_matching':stage_record(True,summary.get('candidate_matching'))}
    records['auto_vt']=stage_record(selected['auto_vt'] or manual_vt,
        {'status':'failed','message':summary['vt_error']} if summary.get('vt_error') else
        {'status':'ok'} if summary.get('vt_file') else None)
    records['auto_vt']['mode']='manual' if manual_vt else 'automatic'
    records['auto_bsim']=stage_record(selected['auto_bsim'] or manual_bsim,summary.get('bsim'))
    records['auto_bsim']['mode']='manual' if manual_bsim else 'automatic'
    for option,key in REPORT_KEYS.items():
        if option=='dispatch':
            raw=summary.get(key)
            if raw and raw.get('status')=='GHIDRA_EXPORT_FAILED':
                raw={'status':'FAILED','error':raw.get('error')}
            elif raw and raw.get('status') not in ('FAILED','DISABLED'):
                raw={'status':'NO_WORK' if raw.get('status')=='NO_DISPATCH_IN_REFERENCE' else 'OK'}
        else:raw=summary.get(key)
        records[option]=stage_record(selected[option],raw,DEPENDENCIES.get(option,()))
    for key in ('caller_first_v158','strategy_fusion_v158'):
        records[key]=stage_record(selected['late_pipeline'],summary.get(key))
    late=summary.get('targeted_rva_v158',{})
    for label in LATE_STAGES:
        records[label]=stage_record(selected['late_pipeline'],late.get('stages',{}).get(label))
    for key in ('final_rva_v158','interface_toml_v159'):
        raw=summary.get(key,{})
        if raw.get('status')=='NEEDS_SOURCE_INTERFACE_TEMPLATE':records[key]={'status':'NO_WORK','reason':'No source interface template'}
        elif raw.get('status')=='FAILED' or not raw:records[key]=stage_record(True,raw or None)
        elif raw.get('safe_to_write'):records[key]={'status':'OK'}
        else:records[key]={'status':'BLOCKED','reason':'Unresolved export entries','blocking_sections':raw.get('blocking_sections',[])}
    counts={s:sum(r['status']==s for r in records.values()) for s in ('OK','NO_WORK','DISABLED','BLOCKED','FAILED')}
    return {'status':'PARTIAL' if counts['FAILED'] or counts['BLOCKED'] else 'OK','counts':counts,'stages':records,
            'selected_options':dict(selected),'missing_dependencies':missing_dependencies(selected,manual_vt),
            'manual_only':['v0.15.5','v0.15.6','v0.15.7']}
