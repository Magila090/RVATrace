"""Pure theme checks run even without PySide6."""
from pathlib import Path
import re
from xml.etree import ElementTree
import pytest
from app.ui.qt_theme_data import (BASE, MODES, PALETTES, DARK_COLORS, GRAPH_COLORS,
    stylesheet, icon_dir, dark_svg, graph_color, effective_mode, normalize_mode)
from app.ui.qt_backend import DEFAULTS, PATH_KEYS, import_settings
from app.ui.shared.preferences import load_preferences, save_preferences
from app.ui.qt_settings_tools import reset_values, protected_cache_paths

@pytest.mark.parametrize('mode,dark,expected',[(m,d,('dark' if d else 'light') if m=='system' else m) for m in MODES for d in (False,True)])
def test_modes(mode,dark,expected):
    assert effective_mode(mode,dark)==expected
    assert normalize_mode('bad')=='dark'
    assert normalize_mode(None)=='dark'


def test_saved_settings_migration_and_paths(tmp_path):
    old={k:v for k,v in DEFAULTS.items() if k!='theme'}
    old.update(single_results_base='./one',batch_results_base='./two')
    path=tmp_path/'settings.json';save_preferences(path,old)
    loaded,warn=load_preferences(path,DEFAULTS);assert not warn and loaded['theme']=='dark'
    for mode in MODES:
        loaded['theme']=mode;save_preferences(path,loaded)
        actual,_=load_preferences(path,DEFAULTS);assert actual==loaded
        imported=import_settings(path);assert imported['theme']==mode
        assert imported['single_results_base']==str(tmp_path/'one')
        assert imported['batch_results_base']==str(tmp_path/'two')
        assert str(tmp_path/mode) not in protected_cache_paths(actual,{},[],tmp_path,path)
    assert 'theme' not in PATH_KEYS
    assert reset_values(loaded)['theme']==DEFAULTS['theme']


def test_style_template_complete_and_light_unchanged():
    source=(BASE/'style.qss').read_text(encoding='utf8')
    assert stylesheet('light')==source.replace('@ICONS@',icon_dir('light').as_posix())
    assert set(re.findall(r'#[0-9a-fA-F]{6}\b',source))<=DARK_COLORS.keys()
    dark=stylesheet('dark');assert '@ICONS@' not in dark
    assert '#181c24' in dark and '#191d25' in dark and '#e2e8f0' in dark
    assert 'color: #ffffff; background: #3568d2' in dark
    for theme in ('light','dark'):
        for path in re.findall(r'url\("([^"]+)"\)',stylesheet(theme)):
            assert Path(path).is_file()
    # The original sizing and spacing declarations are unchanged.
    geometry=r'(?:min-height|max-height|min-width|max-width|padding|margin|border-radius|font-size|font-weight):\s*[^;}]+'
    assert re.findall(geometry,dark)==re.findall(geometry,source)


def test_svg_assets_match_template():
    light=icon_dir('light');dark=icon_dir('dark')
    assert {p.name for p in light.glob('*.svg')}=={p.name for p in dark.glob('*.svg')}
    for p in light.glob('*.svg'):
        text=p.read_text(encoding='utf8');actual=(dark/p.name).read_text(encoding='utf8')
        assert actual==dark_svg(text,p.name)
        assert ElementTree.fromstring(actual).attrib['viewBox']==ElementTree.fromstring(text).attrib['viewBox']
    assert 'stroke="#ffffff"' in (dark/'play.svg').read_text()
    assert 'fill="#191d25"' in (dark/'radio_off.svg').read_text()


def test_graph_color_coverage():
    code=(BASE.parent/'shared/local_alignment_chart.py').read_text(encoding='utf8')
    original=set(re.findall(r'#[0-9a-fA-F]{6}\b',code))
    assert original<=GRAPH_COLORS.keys()
    for c in original:
        assert graph_color(c,'light')==c
        assert graph_color(c,'dark')==GRAPH_COLORS[c]


def test_dark_contrast():
    def luminance(color):
        a=[int(color[i:i+2],16)/255 for i in (1,3,5)]
        return sum(w*(x/12.92 if x<=.04045 else ((x+.055)/1.055)**2.4) for w,x in zip((.2126,.7152,.0722),a))
    def ratio(a,b):
        a,b=sorted((luminance(a),luminance(b)));return (b+.05)/(a+.05)
    p=PALETTES['dark']
    for fg,bg in (('text','window'),('text','surface'),('text','field'),('muted','surface'),('selected_text','selection'),('link','surface')):
        assert ratio(p[fg],p[bg])>=4.5
    assert ratio('#ffffff','#3568d2')>=4.5
