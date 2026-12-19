@echo off
rem Locates an MSVC x64 toolchain and calls its vcvars64.bat in this shell.
set "VSWHERE=%ProgramFiles(x86)%\Microsoft Visual Studio\Installer\vswhere.exe"
if exist "%VSWHERE%" (
  for /f "usebackq tokens=*" %%i in (`"%VSWHERE%" -latest -products * -requires Microsoft.VisualStudio.Component.VC.Tools.x86.x64 -property installationPath`) do set "VSROOT=%%i"
)
if defined VSROOT if exist "%VSROOT%\VC\Auxiliary\Build\vcvars64.bat" (
  call "%VSROOT%\VC\Auxiliary\Build\vcvars64.bat" >nul
  exit /b 0
)
for %%p in (
  "C:\Program Files (x86)\Microsoft Visual Studio\18\BuildTools"
  "C:\Program Files\Microsoft Visual Studio\18\BuildTools"
  "C:\Program Files\Microsoft Visual Studio\2022\BuildTools"
  "C:\Program Files\Microsoft Visual Studio\2022\Community"
  "C:\Program Files\Microsoft Visual Studio\2022\Professional"
  "C:\Program Files\Microsoft Visual Studio\2022\Enterprise"
) do (
  if exist "%%~p\VC\Auxiliary\Build\vcvars64.bat" (
    call "%%~p\VC\Auxiliary\Build\vcvars64.bat" >nul
    exit /b 0
  )
)
echo Could not find vcvars64.bat. Install Visual Studio Build Tools with the C++ workload. 1>&2
exit /b 1
