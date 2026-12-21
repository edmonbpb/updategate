// language: C++, file: proc.h, target: Windows 10/11 x64, MSVC
// Process-level plumbing: this image's own path, the guard's stop flag and a
// child process whose output is captured. Nothing here knows about the gate.
#pragma once

#include <windows.h>
#include <string>

// The full path of this image, set once at startup. The guard service installs
// itself from it and the run-at-login entry names it.
extern std::wstring g_exe_path;

// Set by the guard service when the SCM asked it to stop. A long schtasks call
// is abandoned instead of delaying the stop.
extern volatile bool g_svc_stop;

// Runs a command line with no window and captures its combined output. Returns
// true when the child exited on its own; `exit_code` is then its code, and -1
// when it had to be terminated (the timeout, or a stop request).
bool run_capture(const std::wstring& command, std::string& out, DWORD* exit_code = nullptr);

// schtasks.exe writes its CSV in the OEM code page, not UTF-8.
std::wstring ansi_to_wide(const std::string& s);
