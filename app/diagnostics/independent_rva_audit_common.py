"""Shared immutable input snapshot for five separately evaluated v0.15.5 modules.

No method consumes another method's predictions; all evidence is read-only and
bound to the same binary pair. Missing data is exposed, never scored as wrong.
"""
from __future__ import annotations
from collections import defaultdict
from pathlib import Path
from app.reports.report_layout import report_root
from app.analysis.multi_method_recovery import hx, rva, csv_rows, load_snapshot, verified_vt, read_json
from app.ghidra.deep_dataflow_export import load_saved as load_v152
from app.ghidra.extended_owner_export import load_saved as load_v154

FILEEXISTS=0x61F6F0
TICKETS=(0x72C7A0,0x82C680)
FLUSH=0x5B9030
STATUSES={'VERIFIED','STRONG_CANDIDATE','AMBIGUOUS','INSUFFICIENT_DATA'}


def common_context(folder):
    folder=report_root(folder)
    snapshot=load_snapshot(folder)
    pair=snapshot['pair']
    groups={rva(g['source_rva']):g for g in snapshot['groups']}
    sources=set(groups)
    candidate_sets={s:{rva(c['rva']) for c in group['candidates']} for s,group in groups.items()}
    if any(None in x or not x for x in candidate_sets.values()):
        raise ValueError('Missing/invalid candidate RVAs')
    ctx={'root':folder,'pair':pair,'snapshot':snapshot,'groups':groups,
         'candidates':candidate_sets,'vt':verified_vt(snapshot['vt_path']),
         'feature_errors':{},'v152':{'known':{},'target':{}},
         'v154':{'known':{},'target':{}}}
    for label, loader, subfolder in (('v152',load_v152,'experimental_v152_data'),
                                     ('v154',load_v154,'experimental_v154_data')):
        try:
            values=loader(folder/subfolder,pair)
            if bool(values['known']) != bool(values['target']):
                raise ValueError('Only one binary side exported')
            if label=='v152' and values['known']:
                if set(values['known'])!=sources or set(values['target'])!=set.union(*candidate_sets.values()):
                    raise ValueError('Old v152 export is missing one or more of the 201 pairs')
            if label=='v154' and values['known']:
                needed={FILEEXISTS,*TICKETS}&sources
                expected={t for s in needed for t in candidate_sets[s]}
                if set(values['known'])!=needed or set(values['target'])!=expected:
                    raise ValueError('Old v154 export missing interface candidates')
            ctx[label]=values
        except Exception as ex:
            ctx['feature_errors'][label]=f'{type(ex).__name__}: {ex}'
    return ctx


def group_name(group):
    return '; '.join(group['names'])


def response(module,status,groups=None,details=None,warnings=None):
    assert status in STATUSES
    return {'schema':'dll_analyzer_v155_module_v1','module':module,
            'status':status,'groups':groups or [],'details':details or [],
            'warnings':warnings or [],'auto_approved':False,'toml_modified':False}


def export_present(ctx,name):
    return bool(ctx[name]['known'] and ctx[name]['target'])


def ordered_rivals(group):
    return sorted({rva(c['rva']) for c in group['candidates']})
