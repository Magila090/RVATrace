"""Application icon and Windows taskbar identity; no analysis dependencies."""
import sys
from pathlib import Path
from app.paths import qt_resource_dir
from app.version import APP_NAME, APP_VERSION, WINDOWS_APP_ID

BRANDING_DIR = qt_resource_dir() / 'branding'
ICON_PATH = BRANDING_DIR / 'rvatrace.ico'

def prepare_windows_identity():
    # Set before QApplication creates any windows. Best-effort on Windows.
    if sys.platform == 'win32':
        try:
            import ctypes
            ctypes.windll.shell32.SetCurrentProcessExplicitAppUserModelID(WINDOWS_APP_ID)
        except (AttributeError, OSError):
            pass

def configure_application(app):
    from PySide6.QtGui import QIcon
    app.setApplicationName(APP_NAME)
    app.setApplicationDisplayName(APP_NAME)
    app.setApplicationVersion(APP_VERSION)
    icon = QIcon(str(ICON_PATH))
    if not icon.isNull():
        app.setWindowIcon(icon)
    return icon
