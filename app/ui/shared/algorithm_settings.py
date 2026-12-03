"""Presentation metadata and conservative previews of configured dependencies."""
from app.core.pipeline_control import OPTIONS, DEPENDENCIES

from app.ui.shared.ui_catalog import ALGORITHMS, ALGORITHM_GROUPS
GROUPS = tuple((title, tuple((key, ALGORITHMS[key][0], ALGORITHMS[key][1]+' — '+ALGORITHMS[key][2]) for key in keys)) for title,keys in ALGORITHM_GROUPS)
NAMES = {key: name for _, group in GROUPS for key, name, _ in group}
NAMES['vt'] = 'Version Tracking (авто или готовый CSV)'
assert set(NAMES) - {'vt'} == set(OPTIONS)


def blocked_options(selected, manual_vt=False):
    """Predict missing configured prerequisites, not runtime success or data quality."""
    available = {key: bool(selected.get(key)) for key in OPTIONS}
    available['vt'] = bool(manual_vt or available['auto_vt'])
    blocked = {}
    while True:
        new = {key: tuple(dep for dep in deps if not available.get(dep) or dep in blocked)
               for key, deps in DEPENDENCIES.items() if available.get(key)}
        new = {key: deps for key, deps in new.items() if deps}
        if new == blocked:
            return new
        blocked = new


def reliability_warning(pipeline):
    """Report actual omitted checks; don't infer a numerical accuracy score."""
    stages = (pipeline or {}).get('stages') or {}
    missing = [key for key, value in stages.items()
               if value.get('status') in ('DISABLED','BLOCKED','FAILED')]
    if not missing:
        return ''
    if missing == ['interior_alignment']:
        return 'Не выполнялась проверка внутренних RVA (Interior Alignment); может не требоваться.'
    return 'Внимание: часть этапов не выполнена. Надёжность результатов может быть снижена.'
