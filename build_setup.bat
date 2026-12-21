@echo off
setlocal
call "%~dp0vs_env.bat"
if errorlevel 1 exit /b 1
cd /d "%~dp0"
rem The installer embeds UpdateGate.exe as a resource, so the setup target
rem depends on the app target and CMake builds the app first. The source list
rem and the /W4 /WX warning gate live in CMakeLists.txt.
cmake --preset windows-x64 >nul
if errorlevel 1 exit /b 1
cmake --build --preset setup
if errorlevel 1 exit /b 1
copy /y "build\UpdateGate.exe" "UpdateGate.exe" >nul
if errorlevel 1 exit /b 1
copy /y "build\UpdateGateSetup.exe" "UpdateGateSetup.exe" >nul
if errorlevel 1 exit /b 1
echo built UpdateGateSetup.exe
