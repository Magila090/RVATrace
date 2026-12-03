"""Application-wide live theme, including already open independent windows."""
import sys
from PySide6.QtCore import QObject, QEvent, QTimer, Qt
from PySide6.QtGui import QColor, QPalette, QIcon
from PySide6.QtWidgets import QApplication, QWidget, QPushButton, QAbstractItemView
from app.ui.qt_theme_data import (PALETTES, DEFAULT_THEME, normalize_mode, effective_mode,
                           icon_dir, stylesheet)


def current_theme():
    app = QApplication.instance()
    return getattr(app, '_dll_effective_theme', 'light')


def color(name):
    return PALETTES[current_theme()][name]


def refresh_button_icon(button):
    name = button.property('themeIcon')
    if name:
        button.setIcon(QIcon(str(icon_dir(current_theme()) / (name + '.svg'))))


def system_is_dark(app):
    # Qt's system hint is not equally reliable on all Windows 10 builds.
    # AppsUseLightTheme is the per-user application preference, not the taskbar theme.
    if sys.platform == 'win32':
        try:
            import winreg
            with winreg.OpenKey(winreg.HKEY_CURRENT_USER, r'Software\Microsoft\Windows\CurrentVersion\Themes\Personalize') as key:
                value, _ = winreg.QueryValueEx(key, 'AppsUseLightTheme')
                if value in (0, 1):return value == 0
        except (OSError, ImportError):pass
    try:
        return app.styleHints().colorScheme() == Qt.ColorScheme.Dark
    except (AttributeError, RuntimeError):
        return False


def make_palette(theme):
    p = PALETTES[theme]
    palette = QPalette()
    roles = {'Window':'window','WindowText':'text','Base':'field','AlternateBase':'alternate',
             'Text':'text','Button':'surface','ButtonText':'text','ToolTipBase':'tooltip','ToolTipText':'text',
             'Highlight':'selection','HighlightedText':'selected_text','Link':'link','LinkVisited':'visited',
             'PlaceholderText':'muted','Light':'border','Midlight':'border','Mid':'border','Dark':'border','Shadow':'window',
             'BrightText':'text','Accent':'accent'}
    for role, token in roles.items():
        enum = getattr(QPalette.ColorRole, role, None)
        if enum is not None:palette.setColor(enum, QColor(p[token]))
    for role in ('WindowText','Text','ButtonText','PlaceholderText','HighlightedText'):
        palette.setColor(QPalette.ColorGroup.Disabled, getattr(QPalette.ColorRole,role),QColor(p['disabled']))
    for role in ('Base','Button'):
        palette.setColor(QPalette.ColorGroup.Disabled,getattr(QPalette.ColorRole,role),QColor(p['disabled_bg']))
    return palette


def native_titlebar(widget, dark):
    """Best effort on supported Windows builds; do not replace native chrome."""
    if sys.platform != 'win32' or not widget.isWindow() or not widget.isVisible():return
    if widget.windowType() not in (Qt.WindowType.Window,Qt.WindowType.Dialog,Qt.WindowType.Tool):return
    try:
        import ctypes
        from ctypes import wintypes
        dwm = ctypes.windll.dwmapi.DwmSetWindowAttribute
        dwm.argtypes = (wintypes.HWND,wintypes.DWORD,ctypes.c_void_p,wintypes.DWORD)
        dwm.restype = ctypes.c_long
        value = ctypes.c_int(int(dark));hwnd = int(widget.winId())
        if dwm(hwnd,20,ctypes.byref(value),ctypes.sizeof(value)) != 0:
            dwm(hwnd,19,ctypes.byref(value),ctypes.sizeof(value))
    except (AttributeError,OSError,RuntimeError,TypeError,ValueError):pass


class ThemeManager(QObject):
    def __init__(self, app):
        super().__init__(app);self.app=app;self.mode=DEFAULT_THEME;self.effective=None
        self.timer=QTimer(self);self.timer.setInterval(1200);self.timer.timeout.connect(self.refresh_system)
        app.installEventFilter(self)
        hint=getattr(app.styleHints(),'colorSchemeChanged',None)
        if hint is not None:hint.connect(self.refresh_system)

    def set_mode(self, mode):
        self.mode=normalize_mode(mode)
        if self.mode=='system':self.timer.start()
        else:self.timer.stop()
        self.refresh_system()

    def refresh_system(self,*_):
        selected=effective_mode(self.mode,system_is_dark(self.app) if self.mode=='system' else False)
        if selected==self.effective:return
        self.effective=selected;self.app._dll_effective_theme=selected
        self.app.setPalette(make_palette(selected))
        self.app.setStyleSheet(stylesheet(selected))
        for widget in QApplication.allWidgets():
            if isinstance(widget,QPushButton):refresh_button_icon(widget)
            if isinstance(widget,QAbstractItemView):widget.viewport().update()
            if widget.property('themeCanvas'):widget.update()
        for window in QApplication.topLevelWidgets():native_titlebar(window,selected=='dark')

    def eventFilter(self,obj,event):
        if event.type()==QEvent.Type.Show and isinstance(obj,QWidget) and obj.isWindow():
            native_titlebar(obj,current_theme()=='dark')
        return False


def manager(app=None):
    app=app or QApplication.instance()
    existing=getattr(app,'_dll_theme_manager',None)
    if existing is None:
        existing=ThemeManager(app);app._dll_theme_manager=existing
    return existing
