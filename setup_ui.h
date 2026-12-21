// language: C++, file: setup_ui.h, target: Windows 10/11 x64, MSVC
// The installer wizard's entry point. Everything else in the wizard is internal to
// setup_ui.cpp; the work it starts lives in installer.cpp.
#pragma once

// Runs the wizard's message loop.
int run_gui();
