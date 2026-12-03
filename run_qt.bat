@echo off
setlocal
cd /d "%~dp0"
if not exist ".venv\Scripts\python.exe" (
    where py >nul 2>nul
    if errorlevel 1 (python -m venv .venv) else (py -3 -m venv .venv)
    if errorlevel 1 goto failed
)
".venv\Scripts\python.exe" -c "import PySide6.QtWidgets, PySide6.QtSvg" >nul 2>nul
if errorlevel 1 (
    ".venv\Scripts\python.exe" -m pip install -r app\ui\qt_ui\requirements.txt
    if errorlevel 1 goto failed
)
".venv\Scripts\python.exe" -m app.ui.qt_main
if errorlevel 1 goto failed
exit /b 0
:failed
echo Startup failed. Copy the error above.
pause
exit /b 1
