"""Versioned report layout. Only explicitly marked result roots are routed.

Ordinary paths (including cache, user inputs and legacy flat runs) stay ordinary
pathlib paths. No files are moved and no global pathlib monkeypatch is used.
"""
import json
from pathlib import Path

MANIFEST = 'results_manifest.json'
LAYOUT_VERSION = 1
ROOT_NAMES = {'analysis_summary.json', 'pipeline_status.json', 'pipeline_failure.json',
              'batch_summary.json', MANIFEST, 'pattern', 'steamclient', 'steamui'}
# Most specific prefixes first, so e.g. table_identity is not table_alignment.
RULES = (
    ('01_basic_analysis', ('reference_validation', 'comparison_summary', 'candidate_comparison', 'evidence_report', 'review_summary', 'function_overview')),
    ('02_version_tracking', ('vt_',)),
    ('03_bsim', ('bsim_', 'toml_audit')),
    ('04_matching', ('matching_',)),
    ('05_auto_location', ('auto_location_',)),
    ('06_deep_cfg', ('deep_',)),
    ('07_call_xref', ('xref_',)),
    ('08_data_xref', ('data_',)),
    ('10_local_alignment', ('local_alignment_',)),
    ('11_interior_alignment', ('interior_',)),
    ('12_adaptive_candidates', ('adaptive_',)),
    ('13_structural_recovery', ('structural_recovery_',)),
    ('14_joint_graph', ('joint_graph_',)),
    ('15_global_consistency', ('global_consistency_',)),
    ('16_usage_context', ('usage_context_',)),
    ('17_table_identity', ('table_identity_',)),
    ('18_table_family', ('table_family_',)),
    ('19_positional_alignment', ('positional_',)),
    ('20_crossvalidation', ('table_crossvalidation_',)),
    ('21_deep_context', ('deep_context_',)),
    ('22_table_usage', ('table_usage_',)),
    ('23_owner_recovery', ('owner_recovery_',)),
    ('24_owner_flow', ('owner_flow_',)),
    ('25_automatic_recovery', ('automatic_recovery_', 'rva_challenge_')),
    ('26_evidence_resolution', ('evidence_resolution_', 'evidence_union_')),
    ('27_short_wrapper', ('short_wrapper_',)),
    ('28_short_calls', ('short_call_',)),
    ('29_short_transfers', ('short_transfer_',)),
    ('30_entry_arguments', ('entry_argument_',)),
    ('31_argument_flow', ('argument_flow_',)),
    ('32_caller_first', ('caller_first_',)),
    ('33_strategy_fusion', ('strategy_fusion_',)),
    ('34_experimental', ('experimental_', 'targeted_ghidra_refs_', 'interrupted_or_old_v', 'interrupted_or_outdated_v')),
    ('35_dispatch', ('dispatch_v158_',)),
    ('final', ('rva_final_', 'interface_v159_', 'rva_export_', 'rva_candidates_', 'rva_top_')),
    ('09_table_alignment', ('table_',)),
    ('diagnostics', ('quality_', 'decision_ledger', 'selected_')),
)
GROUPS = tuple(sorted({g for g, _ in RULES} | {'logs', 'other'}))
_PREFIXES = sorted(((p,g) for g,ps in RULES for p in ps), key=lambda x:-len(x[0]))


def group_for(name):
    if name in ROOT_NAMES or name in GROUPS:
        return None
    if name.endswith('.log') or name.startswith('ghidra_'):
        return 'logs'
    for prefix, group in _PREFIXES:
        if name.startswith(prefix):
            return group
    if name.endswith(('.json','.jsonl','.csv','.txt','.tsv','.md')):
        return 'other'
    return None


def initialize_layout(folder, *, batch=False):
    root = Path(folder)
    if not root.is_dir() or any(root.iterdir()):
        raise ValueError('Для новой структуры нужна пустая папка результатов: '+str(root))
    groups = ('logs',) if batch else GROUPS
    for group in groups:
        (root/group).mkdir()
    (root/MANIFEST).write_text(json.dumps({'layout_version':LAYOUT_VERSION,
        'kind':'batch' if batch else 'pair', 'groups':list(groups),
        'root_files':sorted(ROOT_NAMES), 'rules':{g:list(ps) for g,ps in RULES},
        'fallback':'other'},ensure_ascii=False,indent=2)+'\n', encoding='utf-8')
    return report_root(root)


class _ReportRoot(type(Path())):
    """A marked root with a virtual, backward-compatible top-level namespace.

    Child paths are ordinary native paths: nested report directories, cache
    paths, log paths, and paths passed to Java are always physical paths.
    """
    def __truediv__(self, key):
        base = Path(str(self))
        part = Path(key)
        if not (base/MANIFEST).is_file() or part.is_absolute() or not part.parts or '..' in part.parts or part.drive:
            return base / part
        first = part.parts[0]
        group = group_for(first)
        # Prefer an existing flat artifact for mixed/legacy folders rather
        # than silently split a logical report into two locations.
        direct = base / first
        if group and not direct.exists() and (base/group).is_dir():
            return (base/group).joinpath(*part.parts)
        return base / part

    def joinpath(self, *parts):
        if not parts:return self
        result = self / parts[0]
        return result.joinpath(*parts[1:])

    def glob(self, pattern, *args, **kwargs):
        base=Path(str(self))
        # Legacy root globs enumerate the virtual top-level files only.
        # Explicit nested/recursive globs retain normal physical semantics.
        if not (base/MANIFEST).is_file() or len(Path(pattern).parts)!=1 or pattern=='**':
            yield from base.glob(pattern,*args,**kwargs);return
        seen=set()
        for p in base.glob(pattern,*args,**kwargs):
            seen.add(p.name);yield p
        for group in GROUPS:
            folder=base/group
            if not folder.is_dir():continue
            for p in folder.glob(pattern,*args,**kwargs):
                if p.name not in seen and group_for(p.name)==group:
                    seen.add(p.name);yield p


def report_root(path):
    """Return a routed root only for a supported explicit manifest."""
    native=Path(path)
    marker=native/MANIFEST
    if not marker.is_file():return native
    try:
        data=json.loads(marker.read_text(encoding='utf-8'))
    except (OSError,ValueError,UnicodeError):return native
    if not isinstance(data,dict) or data.get('layout_version')!=LAYOUT_VERSION:return native
    return _ReportRoot(native)
