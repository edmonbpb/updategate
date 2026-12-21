@echo off
rem Builds and runs every harness in this folder against the product modules.
rem
rem The app harnesses include ug_app_unit.h and the installer harnesses include
rem ug_setup_unit.h: one translation unit per harness, the way the single-file
rem build used to, so a harness can still drive the real functions.
rem
rem None of them touches a real service, task, C:\ProgramData\UpdateGate or the
rem log: every case runs in its own directory under %TEMP%, and the built product
rem binaries are never run.
setlocal
call "%~dp0..\vs_env.bat"
if errorlevel 1 exit /b 1
cd /d "%~dp0"
set "REPO=%~dp0.."
rem /W4 /WX is the warning gate, the same one the product build uses.
set "BASE=/nologo /W4 /WX /std:c++17 /utf-8 /EHsc /DUNICODE /D_UNICODE /I"%REPO%""
set "LIBS=user32.lib advapi32.lib shell32.lib gdiplus.lib dwmapi.lib comctl32.lib oleacc.lib oleaut32.lib ole32.lib uuid.lib shlwapi.lib gdi32.lib"

echo === ux_harness (ARP, confirmation, installer flow)
cl %BASE% ux_harness.cpp /link /SUBSYSTEM:CONSOLE /OUT:ux_harness.exe advapi32.lib
if errorlevel 1 exit /b 1
ux_harness.exe
if errorlevel 1 exit /b 1

echo === tray_log_harness (tray notifications, log view model)
cl %BASE% tray_log_harness.cpp /link /SUBSYSTEM:CONSOLE /OUT:tray_log_harness.exe
if errorlevel 1 exit /b 1
tray_log_harness.exe
if errorlevel 1 exit /b 1

echo === test_tray_balloon (the balloon sequence: one call per episode, no immediate clear)
cl %BASE% test_tray_balloon.cpp /link /SUBSYSTEM:CONSOLE /OUT:test_tray_balloon.exe
if errorlevel 1 exit /b 1
test_tray_balloon.exe
if errorlevel 1 exit /b 1

echo === restore_harness (retry and convergence policy)
cl %BASE% /DUPDATEGATE_HARNESS restore_harness.cpp /link /SUBSYSTEM:CONSOLE /OUT:restore_harness.exe %LIBS%
if errorlevel 1 exit /b 1
restore_harness.exe
if errorlevel 1 exit /b 1

echo === test_plan (block/restore plans, CSV and INI parsers)
cl %BASE% /DUPDATEGATE_HARNESS test_plan.cpp /link /SUBSYSTEM:CONSOLE /OUT:test_plan.exe %LIBS%
if errorlevel 1 exit /b 1
test_plan.exe
if errorlevel 1 exit /b 1

echo === test_launch_protection (measured mode, alert episode, registry fallback)
cl %BASE% /DUPDATEGATE_HARNESS test_launch_protection.cpp /link /SUBSYSTEM:CONSOLE /OUT:test_launch_protection.exe %LIBS%
if errorlevel 1 exit /b 1
test_launch_protection.exe
if errorlevel 1 exit /b 1

echo === test_alert_episode (the episode across load-step-save passes, file-backed)
cl %BASE% /DUPDATEGATE_HARNESS test_alert_episode.cpp /link /SUBSYSTEM:CONSOLE /OUT:test_alert_episode.exe %LIBS%
if errorlevel 1 exit /b 1
test_alert_episode.exe
if errorlevel 1 exit /b 1

echo === test_state (state.ini, snapshot, ledger, status.ini)
cl %BASE% /DUPDATEGATE_HARNESS /DUPDATEGATE_TEST_ACL_STUB test_state.cpp /link /SUBSYSTEM:CONSOLE /OUT:test_state.exe %LIBS%
if errorlevel 1 exit /b 1
test_state.exe
if errorlevel 1 exit /b 1

echo === test_wave7 (ledger, mid-install, policy, counters)
cl %BASE% /DUPDATEGATE_HARNESS test_wave7.cpp /link /SUBSYSTEM:CONSOLE /OUT:test_wave7.exe %LIBS%
if errorlevel 1 exit /b 1
test_wave7.exe
if errorlevel 1 exit /b 1

echo === test_handshake (protocol, executor, wait, progress, counters)
cl %BASE% /DUPDATEGATE_HARNESS test_handshake.cpp /link /SUBSYSTEM:CONSOLE /OUT:test_handshake.exe %LIBS%
if errorlevel 1 exit /b 1
test_handshake.exe "%REPO%"
if errorlevel 1 exit /b 1

echo === test_handshake_acl (the fail-closed direction with the real ACL predicates)
cl %BASE% /DUPDATEGATE_HARNESS /DUG_TEST_REAL_ACL test_handshake.cpp /link /SUBSYSTEM:CONSOLE /OUT:test_handshake_acl.exe %LIBS%
if errorlevel 1 exit /b 1
test_handshake_acl.exe "%REPO%"
if errorlevel 1 exit /b 1

echo === test_fast_status (fast --status path, counters, autostart)
cl %BASE% /DUPDATEGATE_HARNESS test_fast_status.cpp /link /SUBSYSTEM:CONSOLE /OUT:test_fast_status.exe %LIBS%
if errorlevel 1 exit /b 1
test_fast_status.exe
if errorlevel 1 exit /b 1

echo === test_dpi_app (app hit-test at four display scales)
cl %BASE% /DUPDATEGATE_HARNESS test_dpi_app.cpp /link /SUBSYSTEM:CONSOLE /OUT:test_dpi_app.exe %LIBS%
if errorlevel 1 exit /b 1
test_dpi_app.exe
if errorlevel 1 exit /b 1

echo === test_dpi_setup (wizard hit-test at four display scales)
cl %BASE% /DUPDATEGATE_HARNESS test_dpi_setup.cpp /link /SUBSYSTEM:CONSOLE /OUT:test_dpi_setup.exe %LIBS%
if errorlevel 1 exit /b 1
test_dpi_setup.exe
if errorlevel 1 exit /b 1

echo === test_ui (app focus, layout, off-screen render)
cl %BASE% /DUPDATEGATE_HARNESS test_ui.cpp /link /SUBSYSTEM:CONSOLE /OUT:test_ui.exe %LIBS%
if errorlevel 1 exit /b 1
test_ui.exe
if errorlevel 1 exit /b 1

echo === test_setup_ui (wizard focus, layout, off-screen render)
cl %BASE% /DUPDATEGATE_HARNESS test_setup_ui.cpp /link /SUBSYSTEM:CONSOLE /OUT:test_setup_ui.exe %LIBS%
if errorlevel 1 exit /b 1
test_setup_ui.exe
if errorlevel 1 exit /b 1

echo === test_access (app accessibility annotations)
cl %BASE% /DUPDATEGATE_HARNESS test_access.cpp /link /SUBSYSTEM:CONSOLE /OUT:test_access.exe %LIBS%
if errorlevel 1 exit /b 1
test_access.exe
if errorlevel 1 exit /b 1

echo === test_access_setup (wizard accessibility annotations)
cl %BASE% /DUPDATEGATE_HARNESS test_access_setup.cpp /link /SUBSYSTEM:CONSOLE /OUT:test_access_setup.exe %LIBS%
if errorlevel 1 exit /b 1
test_access_setup.exe
if errorlevel 1 exit /b 1

echo === test_viewer (the in-app log viewer window)
cl %BASE% /DUPDATEGATE_HARNESS test_viewer.cpp /link /SUBSYSTEM:CONSOLE /OUT:test_viewer.exe %LIBS%
if errorlevel 1 exit /b 1
test_viewer.exe
if errorlevel 1 exit /b 1

echo === test_elevation (which operations elevate, the launch, the pending state)
cl %BASE% /DUPDATEGATE_HARNESS test_elevation.cpp /link /SUBSYSTEM:CONSOLE /OUT:test_elevation.exe %LIBS%
if errorlevel 1 exit /b 1
test_elevation.exe
if errorlevel 1 exit /b 1

echo harnesses passed
