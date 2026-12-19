@echo off
rem Builds and runs the header-level harnesses:
rem   ux_harness.cpp     - ARP values, the confirmation state machine and the
rem                        installer flow rules; writes only a temporary HKCU key.
rem   tray_log_harness.cpp - the tray notification decoder in every form the shell
rem                        sends, and the in-app log viewer's tail read and state.
rem   restore_harness.cpp  - the retry/convergence policy of --allow on scripted
rem                        service and task doubles in temporary folders.
rem None of them touches a real service, task, C:\ProgramData\UpdateGate or the log.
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
cl /nologo /O2 %WARN% /std:c++17 /utf-8 /EHsc /DUNICODE /D_UNICODE tray_log_harness.cpp ^
   /link /SUBSYSTEM:CONSOLE /OUT:tray_log_harness.exe
if errorlevel 1 exit /b 1
tray_log_harness.exe %*
if errorlevel 1 exit /b 1
cl /nologo /O2 %WARN% /std:c++17 /utf-8 /EHsc /DUNICODE /D_UNICODE restore_harness.cpp ^
   /link /SUBSYSTEM:CONSOLE /OUT:restore_harness.exe ^
   user32.lib advapi32.lib shell32.lib gdiplus.lib dwmapi.lib comctl32.lib
if errorlevel 1 exit /b 1
restore_harness.exe %*
if errorlevel 1 exit /b 1
echo harnesses passed
