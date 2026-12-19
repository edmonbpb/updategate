@echo off
setlocal
call "%~dp0vs_env.bat"
if errorlevel 1 exit /b 1
cd /d "%~dp0"
if not exist UpdateGate.exe (
  call build.bat
  if errorlevel 1 exit /b 1
)
rem /W4 /WX is the warning gate. The /wd codes below suppress pre-existing
rem warnings in the legacy UI code (unused parameters/locals/functions and
rem int->float conversions); drop a suppression once its warning is fixed.
set "WARN=/W4 /WX /wd4100 /wd4189 /wd4244 /wd4505"
rc /nologo /fo setup.res setup.rc
if errorlevel 1 exit /b 1
cl /nologo /O2 %WARN% /std:c++17 /utf-8 /EHsc /DUNICODE /D_UNICODE setup.cpp setup.res ^
   /link /SUBSYSTEM:WINDOWS /ENTRY:wWinMainCRTStartup /OUT:UpdateGateSetup.exe ^
   user32.lib advapi32.lib shell32.lib shlwapi.lib ole32.lib gdiplus.lib dwmapi.lib uuid.lib
if errorlevel 1 exit /b 1
echo built UpdateGateSetup.exe
