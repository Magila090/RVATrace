@echo off
setlocal
rem Keep the caller's cwd for all relative command-line paths.
set "PYTHONUTF8=1"
if exist "%~dp0.venv\Scripts\python.exe" goto use_venv
where py >nul 2>nul
if not errorlevel 1 goto use_py
python "%~dp0rvatrace_cli.py" %*
exit /b %errorlevel%
:use_py
py -3 "%~dp0rvatrace_cli.py" %*
exit /b %errorlevel%
:use_venv
"%~dp0.venv\Scripts\python.exe" "%~dp0rvatrace_cli.py" %*
exit /b %errorlevel%
