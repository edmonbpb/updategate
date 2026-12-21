@echo off
setlocal
call "%~dp0vs_env.bat"
if errorlevel 1 exit /b 1
cd /d "%~dp0"
rem The source list and the /W4 /WX warning gate live in CMakeLists.txt; this
rem script only drives that build and puts the image where the READMEs and CI
rem expect it (the repository root).
cmake --preset windows-x64 >nul
if errorlevel 1 exit /b 1
cmake --build --preset app
if errorlevel 1 exit /b 1
copy /y "build\UpdateGate.exe" "UpdateGate.exe" >nul
if errorlevel 1 exit /b 1
echo built UpdateGate.exe
