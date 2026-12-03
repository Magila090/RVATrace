"""Shared diagnostic input snapshots."""
from pathlib import Path
from app.ui.shared.ui_catalog import diagnostic_tip
from app.ui.shared.saved_results import detect_run, pair_description
from app.reports.result_storage import SLOTS, historical_inputs, result_state, read_object
from app.reports.report_layout import report_root
from types import SimpleNamespace
from app.diagnostics.diagnostic_launch import combine_actions, mode_availability


def diagnostic_values(folder, configured, current=False, digest=None):
    """Snapshot paths; never mutate main-page inputs. Historical files are checked
    before they can be passed to legacy tools that read the original binaries."""
    values=dict(configured)
    if folder is None:
        values['out']=''
        return values
    folder=Path(folder).resolve()
    if current:
        values['out']=str(folder)
    else:
        values=historical_inputs(folder,values)
        values.update(json='',db='',hints='')
    _,summary=result_state(folder)
    summary=summary or {}
    if digest is not None:
        for key in ('known','target'):
            expected=(summary.get(key) or {}).get('sha256')
            try:
                if not expected or digest(values[key])!=expected: values[key]=''
            except (OSError,ValueError,TypeError,KeyError):values[key]=''
        plan=read_object(report_root(folder)/'rva_final_v158_review.json') or {}
        expected=plan.get('source_toml_sha256')
        try:
            if not expected or digest(values['toml'])!=expected:values['toml']=''
        except (OSError,ValueError,TypeError,KeyError):values['toml']=''
    if not current:
        hints=summary.get('location_hints_file')
        if hints and Path(hints).is_file():values['hints']=hints
    return values


def frozen_context(values):
    return {k:SimpleNamespace(get=lambda value=v:value) for k,v in values.items()}
