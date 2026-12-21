// language: C++, file: log_window.h, target: Windows 10/11 x64, MSVC
// The in-app log viewer window. 1.2.0 handed guard.log to ShellExecuteW, and on a
// machine whose .log handler is the packaged Store Notepad that cannot be activated
// from an elevated process, Windows showed "Pick an app" while ShellExecuteW still
// reported success. This window has no handler, no elevation boundary and no
// failure to detect. The view model it renders lives in log_view.h.
#pragma once

#include <windows.h>

void log_window_show(HWND owner);
void log_window_close();
bool log_window_open();
