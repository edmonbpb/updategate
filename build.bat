@echo off
setlocal
call "C:\Program Files (x86)\Microsoft Visual Studio\18\BuildTools\VC\Auxiliary\Build\vcvars64.bat" >nul
cd /d "%~dp0"
rc /nologo /fo res.res resource.rc
if errorlevel 1 exit /b 1
cl /nologo /O2 /W3 /std:c++17 /utf-8 /EHsc /DUNICODE /D_UNICODE updategate.cpp res.res ^
   /link /SUBSYSTEM:WINDOWS /ENTRY:wWinMainCRTStartup /OUT:UpdateGate.exe user32.lib advapi32.lib shell32.lib
if errorlevel 1 exit /b 1
echo built UpdateGate.exe

