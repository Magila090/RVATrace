"""Versioned, allow-listed GUI preferences, separate from analysis results."""
import json
import os
from pathlib import Path
import tempfile

SCHEMA = 1

def preferences_path(app_directory):
    return Path(app_directory) / 'settings.json'

def load_preferences(path, defaults):
    """Return valid values and a warning; never restore unknown/runtime fields."""
    path = Path(path)
    if not path.exists():
        return dict(defaults), ''
    try:
        doc = json.loads(path.read_text(encoding='utf-8-sig'))
        if not isinstance(doc, dict) or doc.get('schema') != SCHEMA or not isinstance(doc.get('settings'), dict):
            raise ValueError('неподдерживаемый формат settings.json')
        values = doc['settings']
        result = dict(defaults)
        for key, default in defaults.items():
            value = values.get(key, default)
            if type(value) is type(default):
                result[key] = value
        return result, ''
    except (OSError, ValueError, UnicodeError) as exc:
        return dict(defaults), str(exc)

def save_preferences(path, values):
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, name = tempfile.mkstemp(prefix='.settings-', suffix='.tmp', dir=path.parent)
    try:
        with os.fdopen(fd, 'w', encoding='utf-8') as fp:
            json.dump({'schema': SCHEMA, 'settings': values}, fp, ensure_ascii=False, indent=2)
            fp.write('\n')
            fp.flush()
            os.fsync(fp.fileno())
        os.replace(name, path)
    finally:
        if os.path.exists(name):
            os.unlink(name)
