@echo off
rem Builds and runs the UX harness: ARP values, the confirmation state machine and
rem the installer flow rules. It writes only a temporary HKCU key and temp files.
setlocal
call "%~dp0..\vs_env.bat"
if errorlevel 1 exit /b 1
cd /d "%~dp0"
set "WARN=/W4 /WX"
cl /nologo /O2 %WARN% /std:c++17 /utf-8 /EHsc /DUNICODE /D_UNICODE ux_harness.cpp ^
   /link /SUBSYSTEM:CONSOLE /OUT:ux_harness.exe advapi32.lib
if errorlevel 1 exit /b 1
ux_harness.exe %*
if errorlevel 1 exit /b 1
echo ux harness passed
