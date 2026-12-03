"""Remaining native report types and their pure presentation snapshots."""
from app.ui.qt_report_capture import capture
import app.ui.qt_report_formatters as f
from app.reports.report_layout import report_root
from app.reports.result_storage import read_object
from pathlib import Path

ADAPTIVE=('auto_location_review.json','adaptive_review.json','structural_recovery_review.json')
LOCAL='local_alignment_review.json'
TABLE='table_review.json'
VIEWS={
 ADAPTIVE:f.adaptive_project, LOCAL:f.local_alignment_project, TABLE:f.table_project,
 'deep_context_review.json':f.deep_context_project,'owner_flow_review.json':f.owner_flow_project,'owner_recovery_review.json':f.owner_recovery_project,
 'automatic_recovery_review.json':f.project_automatic_window,'short_wrapper_review.json':f.project_wrapper_window,'short_call_review.json':f.project_call_window,'short_transfer_review.json':f.project_transfer_window,'entry_argument_review.json':f.project_argument_window,'argument_flow_review.json':f.project_argument_flow_window,
 'caller_first_review.json':f.caller_first_project,'strategy_fusion_review.json':f.strategy_fusion_project,
 **{f'experimental_v{n}/experimental_v{n}_review.json':getattr(f,'experimental_v'+('15' if n=='150' else n)+'_project') for n in ('150','151','152','153','154')},
 **{f'experimental_v{n}/suite_review.json':getattr(f,'experimental_v'+n+'_project') for n in ('155','156','157')},
}
EXTRA=frozenset(VIEWS)

def project_extra(name,folder):
    root=report_root(folder)
    if name=='owner_flow_recheck_review.json':
        return capture(lambda parent, path:f.owner_flow_project(parent,path,recheck=True),folder)
    # Module identifiers are file names, not arbitrary paths. Never read outside the suite.
    if isinstance(name,str) and name.endswith('/suite_review.json'):
        doc=read_object(root/name) or {};rows=doc.get('module_summary',doc.get('modules',[]))
        for row in rows:
            key=row['module']
            if not isinstance(key,str) or not key or not all(c.isascii() and (c.isalnum() or c in '_-') for c in key):raise ValueError('Некорректный идентификатор модуля')
    return capture(VIEWS[name],root/name if name in (LOCAL,TABLE) else folder,partial_modules=isinstance(name,str) and name.endswith('/suite_review.json'))


def manual_boundary(folder,record_key):
    """Return original explicit-override arguments; never write without confirmation."""
    from app.analysis.auto_location import registry_path
    root=report_root(folder);loc=read_object(root/ADAPTIVE[0]) or {};summary=read_object(root/'analysis_summary.json') or {}
    if (summary.get('auto_location') or {}).get('status')!='ok':raise ValueError('Нет завершённого отчёта границ')
    sha=loc.get('known_sha256');expected=(summary.get('known') or {}).get('sha256')
    if not isinstance(sha,str) or len(sha)!=64 or any(c not in '0123456789abcdefABCDEF' for c in sha) or sha!=expected:raise ValueError('Не удалось проверить SHA-256 исходной DLL')
    items=loc.get('items') or [];row=items[int(record_key)]
    refs=[{'section':r['section'],'old_rva':int(r['source_rva'],16)} for r in items]
    return registry_path(None,sha),sha,refs,row
