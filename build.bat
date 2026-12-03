@echo off
setlocal
cd /d "%~dp0"
set "PYTHONUTF8=1"
if exist ".venv-build\Scripts\python.exe" goto install
where py >nul 2>nul
if errorlevel 1 goto use_python
py -3 -m venv .venv-build
if errorlevel 1 goto failed
goto install
:use_python
python -m venv .venv-build
if errorlevel 1 goto failed
:install
".venv-build\Scripts\python.exe" -c "import sys,struct; assert sys.platform=='win32' and sys.version_info >= (3,11) and struct.calcsize('P')==8, '64-bit Windows Python 3.11+ required'"
if errorlevel 1 goto failed
".venv-build\Scripts\python.exe" -m pip install -r packaging\requirements-build.txt
if errorlevel 1 goto failed
".venv-build\Scripts\python.exe" packaging\build_windows.py
if errorlevel 1 goto failed
echo Build succeeded. See dist\RVATrace.
exit /b 0
:failed
echo Build failed. Copy the full output above.
exit /b 1
