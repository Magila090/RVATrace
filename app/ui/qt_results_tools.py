"""Read-only Qt results snapshots. The legacy report rules remain the authority."""
from dataclasses import dataclass
from pathlib import Path
from app.ui.shared.saved_results import ReportSpec, detect_run, pair_description, report_availability
from app.reports.report_layout import report_root
from app.reports.result_storage import read_object
from app.ui.shared.ui_catalog import report_name, report_tip

# Exact ReportSpec arguments from the legacy analyzer_app.py, in catalog order.
REPORT_GROUPS = (
    ('Итоговые результаты', (
        ReportSpec('rva_final_v158_review.json', 'final_rva_v158', '', None, False),
        ReportSpec('interface_v159_review.json', 'interface_toml_v159', '', None, False),
        ReportSpec('evidence_report.json', 'base_analysis', '', None, False),
    )),
    ('Основное сопоставление', (
        ReportSpec('matching_review.json', 'candidate_matching', '', None, False),
        ReportSpec(('auto_location_review.json', 'adaptive_review.json', 'structural_recovery_review.json'), 'adaptive_candidates', '', None, False),
        ReportSpec('joint_graph_review.json', 'joint_graph', 'joint_graph', None, False),
        ReportSpec('global_consistency_review.json', 'global_consistency', 'global_consistency', None, False),
    )),
    ('Анализ функций', (
        ReportSpec('deep_review.json', 'deep_cfg', '', None, False),
        ReportSpec('xref_review.json', 'call_xrefs', 'call_xrefs', None, False),
        ReportSpec('data_review.json', 'data_xrefs', 'data_xrefs', None, False),
        ReportSpec('local_alignment_review.json', 'local_alignment', '', None, False),
        ReportSpec('interior_review.json', 'interior_alignment', '', None, False),
        ReportSpec('usage_context_review.json', 'usage_context', 'usage_context', None, False),
        ReportSpec('deep_context_review.json', 'deep_context', 'deep_context', 1, False),
    )),
    ('Анализ интерфейсов', (
        ReportSpec('table_review.json', 'table_alignment', 'table_alignment', None, False),
        ReportSpec('table_identity_review.json', 'table_identity', 'table_identity', 2, False),
        ReportSpec('table_family_review.json', 'table_family', 'table_family', 1, False),
        ReportSpec('positional_review.json', 'positional_alignment', '', None, False),
        ReportSpec('table_crossvalidation_review.json', 'crossvalidation', 'table_crossvalidation', 1, False),
        ReportSpec('table_usage_review.json', 'table_usage', 'table_usage', 1, False),
        ReportSpec('owner_recovery_review.json', 'owner_recovery', 'owner_recovery', 1, False),
        ReportSpec('owner_flow_review.json', 'owner_flow', 'owner_flow', 1, False),
    )),
    ('Дополнительные проверки', (
        ReportSpec('automatic_recovery_review.json', 'automatic_recovery', '', None, False),
        ReportSpec('argument_flow_review.json', 'automatic_recovery', '', None, False),
        ReportSpec('entry_argument_review.json', 'automatic_recovery', '', None, False),
        ReportSpec('short_transfer_review.json', 'automatic_recovery', '', None, False),
        ReportSpec('short_wrapper_review.json', 'automatic_recovery', '', None, False),
        ReportSpec('short_call_review.json', 'automatic_recovery', '', None, False),
        ReportSpec('caller_first_review.json', 'caller_first_v158', '', None, False),
        ReportSpec('strategy_fusion_review.json', 'strategy_fusion_v158', '', None, False),
        ReportSpec('experimental_v150/experimental_v150_review.json', 'v0.15.0', '', None, False),
        ReportSpec('experimental_v151/experimental_v151_review.json', 'v0.15.1', '', None, False),
        ReportSpec('experimental_v152/experimental_v152_review.json', 'v0.15.2', '', None, False),
        ReportSpec('experimental_v153/experimental_v153_review.json', 'v0.15.3', '', None, False),
        ReportSpec('experimental_v154/experimental_v154_review.json', 'v0.15.4', '', None, False),
        ReportSpec('experimental_v155/suite_review.json', '', '', None, True),
        ReportSpec('experimental_v156/suite_review.json', '', '', None, True),
        ReportSpec('experimental_v157/suite_review.json', '', '', None, True),
    )),
    ('Технические отчёты', (
        ReportSpec('analysis_summary.json', '', '', None, False),
        ReportSpec('pipeline_status.json', '', '', None, False),
    )),
)

SPECS = tuple(spec for _, specs in REPORT_GROUPS for spec in specs)

EMPTY_PAIR_TITLE = 'Одна пара DLL'
EMPTY_PAIR_SUMMARY = 'Папка отчётов не выбрана.'

def page_status(double, count, *, diagnostics=False):
    """Consistent presentation only; count is supplied by each page's own rules."""
    mode = 'Две пары DLL' if double else EMPTY_PAIR_TITLE
    unit = 'действий' if diagnostics else 'отчётов'
    return f'{mode} · Доступно {unit}: {count}'


@dataclass(frozen=True)
class PairSnapshot:
    slot: str
    path: Path
    title: str
    summary: str
    exists: bool
    availability: tuple

@dataclass(frozen=True)
class RunSnapshot:
    folder: Path
    pairs: tuple

    @property
    def double(self):
        return len(self.pairs) == 2

def snapshot(folder, double=None, *, allocated=False):
    # Only the application itself may select a freshly allocated empty pair.
    if allocated and double is False:
        root = Path(folder).resolve()
        if not root.is_dir(): raise ValueError('Папка результатов не найдена')
        pairs, batch = [('single', root)], {}
    else:
        root, pairs, batch = detect_run(folder, double)
    items = []
    for slot, path in pairs:
        title, summary = pair_description(slot, path, batch)
        meta = read_object(report_root(path)/'analysis_summary.json') or {}
        pipeline = read_object(report_root(path)/'pipeline_status.json') or meta.get('pipeline') or {}
        flags = []
        for spec in SPECS:
            try: flags.append(report_availability(path, spec, meta, pipeline))
            except OSError: flags.append((False, 'Не удалось проверить файлы отчёта.'))
        items.append(PairSnapshot(slot, path, title, summary, path.is_dir(), tuple(flags)))
    return RunSnapshot(root, tuple(items))
