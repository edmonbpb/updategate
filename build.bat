@echo off
setlocal
call "%~dp0vs_env.bat"
if errorlevel 1 exit /b 1
cd /d "%~dp0"
rem /W4 /WX is the warning gate. No /wd suppressions: the tree compiles clean
rem without them, so a new warning must be fixed rather than silenced.
set "WARN=/W4 /WX"
rc /nologo /fo res.res resource.rc
if errorlevel 1 exit /b 1
cl /nologo /O2 %WARN% /std:c++17 /utf-8 /EHsc /DUNICODE /D_UNICODE updategate.cpp res.res ^
   /link /SUBSYSTEM:WINDOWS /ENTRY:wWinMainCRTStartup /OUT:UpdateGate.exe user32.lib advapi32.lib shell32.lib
if errorlevel 1 exit /b 1
echo built UpdateGate.exe
