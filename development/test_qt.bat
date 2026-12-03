@echo off
setlocal
cd /d "%~dp0.."
if not exist ".venv\Scripts\python.exe" (
    echo Run run_qt.bat first to install Qt.
    pause
    exit /b 1
)
".venv\Scripts\python.exe" -m development.qt_smoke_test
if errorlevel 1 goto failed
".venv\Scripts\python.exe" -m development.qt_layout_test
if errorlevel 1 goto failed
".venv\Scripts\python.exe" -m development.qt_results_test
if errorlevel 1 goto failed
".venv\Scripts\python.exe" -m development.qt_report_test
if errorlevel 1 goto failed
".venv\Scripts\python.exe" -m development.qt_diagnostics_test
if errorlevel 1 goto failed
".venv\Scripts\python.exe" -m development.qt_dialog_test
if errorlevel 1 goto failed
".venv\Scripts\python.exe" -m development.qt_theme_test
if errorlevel 1 goto failed
pause
exit /b 0
:failed
echo Qt test failed. Copy the error above.
pause
exit /b 1
