@echo off
setlocal
call "C:\Program Files (x86)\Microsoft Visual Studio\18\BuildTools\VC\Auxiliary\Build\vcvars64.bat" >nul
cd /d "%~dp0"
if not exist UpdateGate.exe (
  call build.bat
  if errorlevel 1 exit /b 1
)
rc /nologo /fo setup.res setup.rc
if errorlevel 1 exit /b 1
cl /nologo /O2 /W3 /std:c++17 /utf-8 /EHsc /DUNICODE /D_UNICODE setup.cpp setup.res ^
   /link /SUBSYSTEM:WINDOWS /ENTRY:wWinMainCRTStartup /OUT:UpdateGateSetup.exe ^
   user32.lib advapi32.lib shell32.lib shlwapi.lib ole32.lib gdiplus.lib dwmapi.lib uuid.lib
if errorlevel 1 exit /b 1
echo built UpdateGateSetup.exe
