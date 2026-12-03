"""Run-directory allocation and read-only selection of historical reports."""
import json
from datetime import datetime
from pathlib import Path
from app.reports.report_layout import report_root
from app.core.cache_engine import sha256

SLOTS = ('steamclient', 'steamui')


def allocate_run(base, pairs):
    """Reserve a fresh empty child atomically; never reuse even an empty run."""
    pairs = list(pairs)
    if len(pairs) not in (1, 2):
        raise ValueError('Нужна одна или две пары DLL')
    hashes = [sha256(Path(p).expanduser()) for pair in pairs for p in pair]
    name = ('result_' if len(pairs) == 1 else 'batch_') + '_'.join(h[:8] for h in hashes)
    root = Path(base).expanduser().resolve()
    root.mkdir(parents=True, exist_ok=True)
    name += '_' + datetime.now().strftime('%Y%m%d-%H%M%S')
    n = 1
    while True:
        path = root / (name if n == 1 else f'{name}_{n}')
        try:
            path.mkdir()
            return path
        except FileExistsError:
            n += 1


def read_object(path):
    try:
        obj = json.loads(Path(path).read_text(encoding='utf-8-sig'))
        return obj if isinstance(obj, dict) else None
    except (OSError, ValueError, UnicodeError):
        return None


def result_state(folder):
    root = report_root(folder)
    if (root/'pipeline_failure.json').exists():
        return 'FAILED', read_object(root/'analysis_summary.json')
    status_path=root/'pipeline_status.json'
    status = read_object(status_path)
    summary = read_object(root/'analysis_summary.json')
    if status_path.exists() and status is None:return 'FAILED',summary
    if (root/'analysis_summary.json').exists() and summary is None:return 'FAILED',None
    state = (status or {}).get('status') or ((summary or {}).get('pipeline') or {}).get('status')
    if not state and summary:
        try: modern=tuple(int(x) for x in summary.get('version','0').split('.')) >= (0,15,9,2)
        except (ValueError,AttributeError):modern=True
        state='RUNNING' if modern else 'UNKNOWN'
    return state or 'NOT_STARTED', summary


def select_run(folder, double=False):
    """Do not trust absolute result_dir values in moved manifests."""
    root = report_root(folder).expanduser().resolve()
    if not root.is_dir():
        raise ValueError('Папка результатов не найдена')
    batch = read_object(root/'batch_summary.json')
    has_slots = any((root/s).is_dir() for s in SLOTS)
    if double:
        if not batch and not has_slots:
            raise ValueError('Выбери корневую папку двойного анализа')
        return {s: str(root/s) for s in SLOTS}, batch or {}
    if batch or has_slots:
        raise ValueError('Это двойной анализ. Выбери режим «Две DLL» или отдельную папку пары.')
    return {'single': str(root)}, {}


def historical_inputs(folder, configured):
    """Prefer recorded files; explicit current fields are replacement paths if missing.
    Do not copy these paths into persistent preferences. Actual byte checks run before export.
    """
    root = report_root(folder)
    state, summary = result_state(root)
    summary = summary or {}
    normal = read_object(root/'rva_final_v158_review.json') or {}
    interfaces = read_object(root/'interface_v159_review.json') or {}
    values = dict(configured)
    def choose(key, recorded):
        if recorded and Path(recorded).is_file():
            values[key] = str(recorded)
        else:
            values[key] = configured.get(key, '') or str(recorded or '')
    for key in ('known','target'):
        choose(key, (summary.get(key) or {}).get('path'))
    choose('toml', normal.get('source_toml_path') or interfaces.get('regular_toml_path') or (summary.get('toml_reference') or {}).get('path'))
    choose('interface_toml', interfaces.get('interface_template_path'))
    # VT copy next to the reports is portable; the original exporter verifies MD5.
    saved_vt = summary.get('vt_results_copy') or summary.get('vt_file') or interfaces.get('vt_file_path')
    local = root/Path(saved_vt).name if saved_vt else None
    values['vt'] = str(local) if local and local.is_file() else str(saved_vt) if saved_vt and Path(saved_vt).is_file() else ''
    values['out'] = str(root)
    return values


def history_availability(folder, fmt, values):
    state, summary = result_state(folder)
    if state in ('CANCELLED','FAILED','RUNNING','NOT_STARTED'):
        return False, {'CANCELLED':'Анализ остановлен','FAILED':'Ошибка анализа','RUNNING':'Анализ не завершён','NOT_STARTED':'Нет отчёта анализа'}[state]
    # A summary is written incrementally; without final pipeline status, do not export
    # an interrupted run from modern versions. Older completed reports may lack status.
    if not summary:
        return False, 'Нет корректного analysis_summary.json'
    if not all((summary.get(k) or {}).get('sha256') for k in ('known','target')):
        return False, 'Нет идентификаторов DLL в отчёте'
    from app.ui.shared.result_summary import export_availability
    ok, reason = export_availability(summary, fmt)
    if not ok: return ok,reason
    if not (summary.get('final_rva_v158' if fmt=='functions' else 'interface_toml_v159') or {}).get('safe_to_write'):
        return False, 'Нет завершённого предпросмотра этого формата'
    for key,label in [('known','известная DLL'),('target','новая DLL'),('toml','эталонный TOML')]+([('interface_toml','интерфейсный шаблон')] if fmt=='interfaces' else []):
        if not values.get(key) or not Path(values[key]).is_file():
            return False, 'Не найден файл: '+label
    plan = read_object(report_root(folder)/('rva_final_v158_review.json' if fmt=='functions' else 'interface_v159_review.json'))
    if not plan:
        return False, 'Нет сохранённого плана экспорта'
    return True, 'Доступен после проверки SHA-256'


def verify_history(folder, fmt, values):
    ok, reason = history_availability(folder,fmt,values)
    if not ok: raise ValueError(reason)
    root=report_root(folder)
    _,summary=result_state(root)
    for key in ('known','target'):
        if sha256(values[key]) != summary[key]['sha256']:
            raise ValueError('SHA-256 не совпадает: '+key)
    regular=read_object(root/'rva_final_v158_review.json') or {}
    interface=read_object(root/'interface_v159_review.json') or {}
    expected=regular.get('source_toml_sha256')
    if not expected and fmt=='functions':
        raise ValueError('В старом отчёте нет SHA-256 эталонного TOML')
    # For interface-only reports the regenerated proposal token includes the
    # regular TOML hash, even when the ordinary export failed.
    if expected and sha256(values['toml'])!=expected:
        raise ValueError('SHA-256 эталонного TOML не совпадает с отчётом')
    if fmt=='interfaces' and sha256(values['interface_toml'])!=interface.get('interface_template_sha256'):
        raise ValueError('SHA-256 шаблона интерфейсов не совпадает с отчётом')


def verify_proposal(folder, fmt, plan):
    saved=read_object(report_root(folder)/('rva_final_v158_review.json' if fmt=='functions' else 'interface_v159_review.json')) or {}
    if not saved.get('proposal_sha256') or saved['proposal_sha256']!=plan.get('proposal_sha256'):
        raise ValueError('Повторно сформированный план отличается от сохранённого. Проверь исходные данные или повтори анализ.')
