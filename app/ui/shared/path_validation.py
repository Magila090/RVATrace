"""Shared path resolution and validation, independent of GUI."""
import os
import ntpath
from pathlib import Path


def clean_path(value):
    value = str(value).strip()
    if len(value) >= 2 and value[0] == value[-1] and value[0] in ('"', "'"):
        value = value[1:-1].strip()
    return value


def resolve_path(value, base):
    value = clean_path(value)
    if not value:
        return ''
    value = os.path.expanduser(ntpath.expandvars(os.path.expandvars(value)))
    return os.path.abspath(os.path.join(os.fspath(base), value))


FILTERS = {
    'dll': [('DLL / EXE', '*.dll *.exe')],
    'toml': [('TOML', '*.toml')],
    'db': [('H2 BSim (*.mv.db)', '*.mv.db')],
    'json': [('JSON', '*.json')],
    'csv': [('CSV', '*.csv')],
}
SUFFIXES = {'dll': ('.dll', '.exe'), 'toml': ('.toml',), 'db': ('.mv.db',), 'json': ('.json',), 'csv': ('.csv',)}


def validate_drop(paths, kind):
    if len(paths) != 1:
        raise ValueError('Перетащи только один файл или папку.')
    path = Path(paths[0])
    if kind == 'dir':
        if not path.is_dir():
            raise ValueError('В это поле нужно перетащить папку.')
    elif not path.is_file() or not path.name.lower().endswith(SUFFIXES[kind]):
        raise ValueError('Нужен существующий файл: ' + ', '.join(SUFFIXES[kind]))
    return str(path)
