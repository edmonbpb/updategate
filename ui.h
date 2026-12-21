// language: C++, file: ui.h, target: Windows 10/11 x64, MSVC
// The window process: one owner-drawn client area, the tray icon and the log
// viewer it owns. Everything the window draws is derived from a model built in
// ui.cpp; this header is only the entry point the command line starts.
#pragma once

// Runs the window's message loop. `start_in_tray` is the --tray form the
// run-at-login entry uses: the window exists but is hidden behind the tray icon.
int run_gui(bool start_in_tray = false);
