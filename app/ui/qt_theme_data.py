"""Shared presentation palette. Does not import Qt or any analysis modules."""
import re
from pathlib import Path
from app.paths import qt_resource_dir

BASE = qt_resource_dir()
MODES = ('light', 'dark', 'system')
DEFAULT_THEME = 'dark'
# One geometry/style template; these replacements affect only its color tokens.
# White surfaces and white text on blue intentionally have different roles.
DARK_COLORS = {
    '#15335d':'#e2e8f0', '#192638':'#e2e8f0', '#1945b8':'#2857b6',
    '#1a4fae':'#9bbdff', '#1c355f':'#e2e8f0', '#1d4ed8':'#3568d2',
    '#202a3b':'#e2e8f0', '#234d94':'#b9d2ff', '#24334a':'#e2e8f0',
    '#2454aa':'#b9d2ff', '#245fca':'#8db4ff', '#2563eb':'#5085f5',
    '#263348':'#e2e8f0', '#26344b':'#e2e8f0', '#384960':'#c9d4e3',
    '#58677d':'#aebbcf', '#65738a':'#9caabc', '#6d9aee':'#5085f5',
    '#8a96a8':'#8290a2', '#8faee7':'#668dd6', '#91a3bc':'#8193ad',
    '#929cab':'#8290a2', '#a0aabd':'#8290a2', '#b42331':'#f58b97',
    '#b9cbee':'#5875a6', '#bac6d7':'#536176', '#d6dfeb':'#353f4e',
    '#d9e1ed':'#353f4e', '#dbe3ef':'#3e495a', '#dce3ed':'#353f4e',
    '#dce9ff':'#30476e', '#df9da5':'#a55561', '#e0e5ed':'#303846',
    '#e0e6ef':'#353f4e', '#e0eafa':'#30476e', '#e1e6ef':'#353f4e',
    '#e3e8ef':'#353f4e', '#e3ebf7':'#374459', '#e4e9f0':'#353f4e',
    '#e7edf5':'#303948', '#e8effc':'#2c405f', '#e8f0ff':'#30476e',
    '#edf2f8':'#2b3340', '#edf3fe':'#2b3a50', '#eef1f6':'#292f3a',
    '#eef4ff':'#2b3a50', '#efd3d7':'#633b44', '#f2f5f9':'#181c24',
    '#f3f7ff':'#2b3a50', '#f4f6fa':'#181c24', '#f8fafd':'#1e232c',
    '#fee7e9':'#56313b', '#fff7f8':'#35252e', '#ffffff':'#222731',
}
PALETTES = {
    'light': dict(window='#f4f6fa',surface='#ffffff',field='#ffffff',alternate='#f8fafd',text='#202a3b',muted='#65738a',protected='#718096',disabled='#8a96a8',disabled_bg='#eef1f6',border='#d6dfeb',accent='#2563eb',selection='#dce9ff',selected_text='#1c355f',tooltip='#ffffff',link='#245fca',visited='#7652a6'),
    'dark': dict(window='#181c24',surface='#222731',field='#191d25',alternate='#1e232c',text='#e2e8f0',muted='#9caabc',protected='#9caabc',disabled='#8290a2',disabled_bg='#292f3a',border='#353f4e',accent='#5085f5',selection='#30476e',selected_text='#e2e8f0',tooltip='#222731',link='#8db4ff',visited='#c4a5ff'),
}
ICON_COLORS = {'#52627a':'#b2bfd1','#58677d':'#b2bfd1','#b42331':'#f58b97',
               '#eef1f5':'#292f3a','#a8b4c6':'#68788d','#8895a5':'#8290a2',
               '#2563eb':'#5085f5'}
GRAPH_COLORS = {'#f8fafc':'#191d25','#cbd5e1':'#48566a','#e2e8f0':'#303a49',
                '#334155':'#cbd5e1','#64748b':'#9caabc','#d97706':'#ffb45b',
                '#2563eb':'#72a2ff','#111827':'#e2e8f0','#7c3aed':'#c4a5ff'}


def normalize_mode(mode):
    return mode if mode in MODES else DEFAULT_THEME


def effective_mode(mode, system_dark=False):
    mode = normalize_mode(mode)
    return ('dark' if system_dark else 'light') if mode == 'system' else mode


def icon_dir(theme):
    return BASE / ('icons_dark' if theme == 'dark' else 'icons')


def stylesheet(theme):
    template = (BASE / 'style.qss').read_text(encoding='utf-8')
    if theme == 'dark':
        template = re.sub(r'#[0-9a-fA-F]{6}\b', lambda m: DARK_COLORS[m.group(0).lower()], template)
        # The primary button is a dark enough blue for white foreground at small sizes.
        # Keep the same geometry and the same semantic selectors as the light template.
        template = template.replace('color: #222731; background: #5085f5; border-color: #5085f5;',
                                    'color: #ffffff; background: #3568d2; border-color: #3568d2;')
        template = template.replace('background: #3568d2; border-color: #3568d2; }',
                                    'background: #2857b6; border-color: #2857b6; }')
        # Input surfaces should be distinct from the enclosing card.
        template += '''\nQLineEdit, QComboBox, QFrame#card QLineEdit, QFrame#card QComboBox, QPlainTextEdit#readOnlyText, QPlainTextEdit#log, QTableView, QFrame#card QTableView { background: #191d25; }
QLineEdit:disabled, QComboBox:disabled, QFrame#card QLineEdit:disabled, QFrame#card QComboBox:disabled { background: #292f3a; color: #8290a2; }
QTableCornerButton::section { background: #2b3340; border: 1px solid #353f4e; }
QComboBox QAbstractItemView, QListView#comboPopup { background: #222731; }
QSplitter::handle { background: #353f4e; }
QWidget:disabled { color: #8290a2; }
'''
    return template.replace('@ICONS@', icon_dir(theme).as_posix())


def dark_svg(text, name):
    # White is the check mark / play symbol, or the surface of an empty indicator.
    if name in ('check_off.svg','radio_off.svg','radio_on.svg'):
        text = text.replace('fill="#ffffff"','fill="#191d25"')
    return re.sub(r'#[0-9a-fA-F]{6}\b', lambda m: ICON_COLORS.get(m.group(0).lower(),m.group(0)), text)


def graph_color(color, theme):
    return GRAPH_COLORS.get(color, color) if theme == 'dark' else color
