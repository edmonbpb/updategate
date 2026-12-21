// language: C++, file: installer.h, target: Windows 10/11 x64, MSVC
// The installer's core: the install folder, the files it writes, the guard service
// it registers, the Add/Remove Programs entry, and the install/uninstall sequences.
// The wizard in setup_ui.cpp drives these; the silent --install/--uninstall paths
// call them directly.
#pragma once

#include "setup_flow.h"

#include <functional>
#include <string>

// Where the app is installed. The wizard can change it before the install starts;
// load_install_dir() reads the existing entry so an upgrade lands where the old
// copy is.
extern std::wstring g_install_dir;

std::wstring app_version();
std::wstring app_path();
bool installed();

// The guard service runs UpdateGate.exe as LocalSystem. A binary in a folder that
// a standard user can write to is a local privilege escalation, so the install
// folder (and every folder above it) must be Administrators-only.
bool install_path_secure(const std::wstring& dir, std::wstring& why);

// Runs the install steps. `progress` is called at every step boundary (the window
// posts it to the UI thread), `cancelled_by_user` is polled at the same boundaries,
// and `cancelled` comes back true when a request was honoured. Nothing here touches
// the window: it runs on the worker thread, which is what keeps the installer
// responsive and makes Cancel possible at all.
bool do_install_steps(bool want_service, bool want_shortcut, bool want_login,
                      const std::function<void(ug_install_step)>& progress,
                      const std::function<bool()>& cancelled_by_user, std::wstring& log, bool& cancelled);
bool do_install(std::wstring& log);
bool do_uninstall(std::wstring& log, ug_restore_verdict& verdict,
                  const std::function<void(ug_uninstall_step, int)>& progress);

void load_install_dir();
