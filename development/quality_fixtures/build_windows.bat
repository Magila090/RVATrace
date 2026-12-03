@echo off
setlocal
cd /d "%~dp0"
where cl >nul 2>&1
if not errorlevel 1 (
  cl /nologo /LD /Od /Fe:known_debug.dll known.c
  if errorlevel 1 exit /b 1
  cl /nologo /LD /O2 /Fe:target_release.dll target.c
  if errorlevel 1 exit /b 1
  echo Built known_debug.dll and target_release.dll
  exit /b 0
)
where gcc >nul 2>&1
if not errorlevel 1 (
  gcc -shared -O0 -o known_debug.dll known.c
  if errorlevel 1 exit /b 1
  gcc -shared -O2 -o target_release.dll target.c
  if errorlevel 1 exit /b 1
  echo Built known_debug.dll and target_release.dll
  exit /b 0
)
echo Need Visual Studio Developer Command Prompt (cl) or MinGW-w64 (gcc).
exit /b 1
