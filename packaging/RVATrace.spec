# -*- mode: python ; coding: utf-8 -*-
# Two independent bootloaders, one shared onedir COLLECT. No MERGE dependencies.
from pathlib import Path
import shutil
import sys
from zipfile import ZipFile, ZIP_DEFLATED
from PyInstaller.utils.hooks import collect_submodules

root = Path(SPECPATH).resolve().parent
sys.path.insert(0, str(root))
icon = str(root / 'app/ui/qt_ui/branding/rvatrace.ico')
# Dynamic algorithms and diagnostic suites are not all visible to static analysis.
shared = sorted(set(sum((collect_submodules('app.' + p) for p in
    ('analysis', 'core', 'ghidra', 'diagnostics', 'reports')), [])))
# QtSvg is used by external SVG resources; collect its Qt plugin dependencies.
gui = Analysis([str(root / 'rvatrace_gui.py')], pathex=[str(root)],
    binaries=[], datas=[], hiddenimports=shared + ['PySide6.QtSvg'],
    hookspath=[], runtime_hooks=[], excludes=[], noarchive=False)
# Analysis writes base_library.zip in the same workpath each time. Preserve
# the first copy and combine it with the second, so both bootloaders can use it.
base_name = 'base_library.zip'
gui_base = next((Path(src) for dst, src, kind in gui.datas if dst == base_name), None)
if gui_base is not None:
    gui_saved = Path(workpath) / 'gui-base-library.zip'
    shutil.copy2(gui_base, gui_saved)
cli = Analysis([str(root / 'rvatrace_cli.py')], pathex=[str(root)],
    binaries=[], datas=[], hiddenimports=shared,
    hookspath=[], runtime_hooks=[], excludes=['PySide6', 'PyQt5', 'PyQt6'], noarchive=False)
cli_base = next((Path(src) for dst, src, kind in cli.datas if dst == base_name), None)
if gui_base is not None and cli_base is not None:
    shared_base = Path(workpath) / 'shared-base-library.zip'
    with ZipFile(shared_base, 'w', compression=ZIP_DEFLATED) as combined:
        seen = set()
        for source in (gui_saved, cli_base):
            with ZipFile(source) as archive:
                for name in archive.namelist():
                    if name not in seen:
                        combined.writestr(name, archive.read(name)); seen.add(name)
    for analysis in (gui, cli):
        analysis.datas = [(dst, str(shared_base) if dst == base_name else src, kind)
                          for dst, src, kind in analysis.datas]
# Different PYZ names are important: both EXEs must embed their own module archive.
gui_pyz = PYZ(gui.pure, name=str(Path(workpath) / 'gui.pyz'))
cli_pyz = PYZ(cli.pure, name=str(Path(workpath) / 'cli.pyz'))
gui_exe = EXE(gui_pyz, gui.scripts, [], exclude_binaries=True, name='RVATrace',
    debug=False, strip=False, upx=False, console=False, icon=icon,
    contents_directory='_internal')
cli_exe = EXE(cli_pyz, cli.scripts, [], exclude_binaries=True, name='RVATrace-CLI',
    debug=False, strip=False, upx=False, console=True, icon=icon,
    contents_directory='_internal')
# User-editable data are copied beside EXEs by build_windows.py, not into _internal.
coll = COLLECT(gui_exe, cli_exe, gui.binaries, gui.datas, cli.binaries, cli.datas,
    strip=False, upx=False, name='RVATrace')
