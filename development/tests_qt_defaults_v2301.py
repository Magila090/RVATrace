"""Startup defaults and persisted theme, without requiring a display."""
from pathlib import Path
import ast
import pytest
from app.ui.qt_backend import DEFAULTS
from app.ui.qt_theme_data import DEFAULT_THEME, normalize_mode
from app.ui.shared.preferences import load_preferences, save_preferences
from app.ui.qt_settings_tools import reset_values


def test_new_and_reset_defaults(tmp_path):
    assert DEFAULT_THEME == DEFAULTS['theme'] == 'dark'
    assert normalize_mode(None) == 'dark'
    assert load_preferences(tmp_path/'missing.json',DEFAULTS)[0]['theme']=='dark'
    assert reset_values({'theme':'light','window_geometry':'800x600+10+20'})['theme']=='dark'
    assert reset_values({'window_geometry':'800x600+10+20'})['window_geometry']=='800x600+10+20'


@pytest.mark.parametrize('mode',['light','dark','system'])
def test_explicit_saved_theme_and_paths(tmp_path,mode):
    p=tmp_path/'qt_settings.json'
    settings={**DEFAULTS,'theme':mode,'single_results_base':'./one','batch_results_base':'./two'}
    save_preferences(p,settings)
    assert load_preferences(p,DEFAULTS)==(settings,'')


def test_main_startup_configuration():
    source=Path(__file__).parent.parent.joinpath('app/ui/qt_main.py').read_text(encoding='utf8')
    tree=ast.parse(source)
    cls=next(n for n in tree.body if isinstance(n,ast.ClassDef) and n.name=='MainWindow')
    init=next(n for n in cls.body if isinstance(n,ast.FunctionDef) and n.name=='__init__')
    build=next(n for n in cls.body if isinstance(n,ast.FunctionDef) and n.name=='build_main')
    init_text=ast.unparse(init);build_text=ast.unparse(build)
    assert 'self.current_mode = 1' in init_text
    assert 'self.main_group.button(1).setChecked(True)' in init_text
    assert 'self.set_mode(1)' in init_text
    assert 'self.full_log = False' in build_text
    assert "button('Обычный журнал', self.toggle_log_mode)" in build_text


def test_batch_directory_default_and_existing_choice(tmp_path):
    assert DEFAULTS['single_results_base']=='./results'
    assert DEFAULTS['batch_results_base']=='./results_batch'
    assert reset_values({})['batch_results_base']=='./results_batch'
    path=tmp_path/'qt_settings.json'
    save_preferences(path,{**DEFAULTS,'batch_results_base':'./results'})
    assert load_preferences(path,DEFAULTS)[0]['batch_results_base']=='./results'
