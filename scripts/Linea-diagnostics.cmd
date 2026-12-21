@echo off
setlocal
cd /d "%~dp0"
if not exist "Pereklik.exe" (
  echo Pereklik.exe was not found. Extract the entire ZIP first.
  pause
  exit /b 1
)
set QT_DEBUG_PLUGINS=1
set QT_FORCE_STDERR_LOGGING=1
set QT_LOGGING_TO_CONSOLE=1
"%~dp0Pereklik.exe" > "%~dp0Linea-startup.log" 2>&1
set "LINEA_EXIT=%ERRORLEVEL%"
echo Exit code: %LINEA_EXIT%>> "%~dp0Linea-startup.log"
echo Log: "%~dp0Linea-startup.log"
echo Exit code: %LINEA_EXIT%
pause
exit /b %LINEA_EXIT%
