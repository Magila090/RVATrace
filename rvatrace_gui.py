"""Windowed entry point for the Windows portable build."""
import os
import sys
import traceback
from app.paths import application_root


def packaging_smoke():
    """Check real Qt initialization and external assets without writing settings."""
    from PySide6.QtWidgets import QApplication
    from PySide6.QtGui import QIcon
    from app.ui.qt_branding import configure_application
    from app.ui.qt_theme_data import stylesheet, icon_dir
    from app.ui.qt_ui.components import CATALOG
    app = QApplication(['RVATrace'])
    if configure_application(app).pixmap(32, 32).isNull() or not CATALOG:
        raise RuntimeError('Missing branding or catalog')
    for theme in ('light', 'dark'):
        app.setStyleSheet(stylesheet(theme))
        if QIcon(str(icon_dir(theme) / 'copy.svg')).pixmap(24, 24).isNull():
            raise RuntimeError('Cannot render SVG icon: ' + theme)
    return 0


def main():
    # A windowed PyInstaller program has no standard console handles.
    # Keep existing code that prints safe, without opening a console window.
    for name in ('stdout', 'stderr'):
        if getattr(sys, name) is None:
            setattr(sys, name, open(os.devnull, 'w', encoding='utf-8'))
    smoke = sys.argv[1:] == ['--packaging-smoke-test']
    try:
        from app.ui.qt_main import main as gui_main
        return packaging_smoke() if smoke else gui_main()
    except Exception:
        message = traceback.format_exc()
        try:
            (application_root() / 'startup_error.log').write_text(message, encoding='utf-8')
        except OSError:
            pass
        if sys.platform == 'win32' and not smoke:
            import ctypes
            ctypes.windll.user32.MessageBoxW(None, message[-3500:], 'RVATrace — startup error', 0x10)
        else:
            print(message, file=sys.stderr)
        return 1


if __name__ == '__main__':
    raise SystemExit(main())
