"""Location of user data and editable resources, independent of cwd."""
from pathlib import Path
import sys


def application_root():
    return Path(sys.executable).resolve().parent if getattr(sys, 'frozen', False) else Path(__file__).resolve().parent.parent


def ghidra_scripts_dir():
    # Deliberately external: Ghidra sees ordinary, editable files in both modes.
    return application_root() / 'ghidra_scripts'


def qt_resource_dir():
    root = application_root()
    return root / 'resources' / 'qt_ui' if getattr(sys, 'frozen', False) else root / 'app' / 'ui' / 'qt_ui'
