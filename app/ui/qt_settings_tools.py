"""Toolkit-independent settings, dependency preview and protected cache paths."""
from pathlib import Path
from app.local_setup import gui_defaults
from app.ui.qt_backend import DEFAULTS, PATH_KEYS, SLOTS
from app.ui.shared.path_validation import resolve_path
from app.ui.shared.algorithm_settings import blocked_options, NAMES
from app.ui.shared.window_geometry import fit_window, parse_geometry, format_geometry
from app.core.pipeline_control import OPTIONS, DEPENDENCIES
from app.ui.shared.ui_catalog import algorithm_reports, ALGORITHMS


def reset_values(current):
    return {**gui_defaults(DEFAULTS), **{k:current.get(k, DEFAULTS[k]) for k in ('window_geometry','window_maximized')}}


def preview(settings, double, base):
    selected={k:bool(settings[k]) for k in OPTIONS}
    slots=SLOTS if double else ('single',)
    missing={slot:blocked_options(selected, bool(resolve_path(settings.get('vt' if slot=='single' else slot+'.vt',''),base))) for slot in slots}
    lines=[f'Включено: {sum(selected.values())}/{len(OPTIONS)}. Прогноз для режима на главной.']
    for slot, issues in missing.items():
        if issues:lines.append((slot+': ' if double else '')+f'Без необходимых предпосылок: {len(issues)}.')
    if not all(selected.values()):lines.append('Отключение проверок может снизить надёжность результатов.')
    if any(missing.values()):lines.append('Галочки не меняются автоматически. Готовый VT учитывается по указанному пути; успешность этапов проверяется при анализе.')
    return missing,'\n'.join(lines)


def algorithm_tip(key, missing):
    _,english,description=ALGORITHMS[key]
    lines=[english+' — '+description]
    if DEPENDENCIES.get(key):lines.append('Требуются: '+', '.join(NAMES[d] for d in DEPENDENCIES[key]))
    reports=algorithm_reports(key)
    if reports:lines.append('Результаты: '+'; '.join(reports)+'.')
    for slot,issues in missing.items():
        if key in issues:lines.append(('' if slot=='single' else slot+': ')+'Не готовы: '+', '.join(NAMES[d] for d in issues[key]))
    return '\n'.join(lines)


def protected_cache_paths(settings, main, folders, base, settings_file):
    raw=[settings.get(k,'') for k in PATH_KEYS if k!='cache']+list(main.values())+list(folders)
    return tuple(dict.fromkeys([resolve_path(v,base) for v in raw if v]+[str(Path(settings_file).resolve()),str(Path(base)/'settings.json')]))


def restored_rect(value, areas):
    return fit_window(parse_geometry(value),areas)
