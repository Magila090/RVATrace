import os
from pathlib import Path
import pytest
from app.ui.shared.path_validation import resolve_path, validate_drop
from app.ui.shared.display_text import display_text

def test_relative_and_absolute(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    base=tmp_path/'new'/'dist'
    assert resolve_path('./results',base)==str(base/'results')
    assert resolve_path('../shared',base)==str(base.parent/'shared')
    assert resolve_path(str(tmp_path/'old'),base)==str(tmp_path/'old')
    assert resolve_path('   ',base)==''
    assert resolve_path('"./a b"',base)==str(base/'a b')
    monkeypatch.setenv('TEST_ANALYZER_PATH',str(tmp_path/'common'))
    assert resolve_path('%TEST_ANALYZER_PATH%/data',base)==str(tmp_path/'common'/'data')


@pytest.mark.parametrize('kind,suffix',[('dll','.dll'),('dll','.EXE'),('toml','.toml'),('json','.json'),('csv','.csv'),('db','.mv.db')])
def test_drop_types(tmp_path,kind,suffix):
    good=tmp_path/('test name'+suffix);good.touch()
    bad=tmp_path/'bad.txt';bad.touch()
    assert validate_drop([str(good)],kind)==str(good)
    with pytest.raises(ValueError):validate_drop([str(bad)],kind)
    with pytest.raises(ValueError):validate_drop([str(good),str(bad)],kind)
    with pytest.raises(ValueError):validate_drop([str(tmp_path)],kind)
    assert validate_drop([str(tmp_path)],'dir')==str(tmp_path)


def test_display_only():
    raw='[12:00:00] v0.9.5: test C:/foo/v0.15.1/experimental_v151.json'
    shown=display_text(raw)
    assert 'Deep CFG: test' in shown and 'C:/foo/v0.15.1/experimental_v151.json' in shown
    assert display_text('Локальные смещения (v0.10.0, без Ghidra)')=='Локальные смещения (без Ghidra)'
    assert display_text('v0.15.7 — результаты')=='результаты'
    assert 'v0.9.5' in raw
