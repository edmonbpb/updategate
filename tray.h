// language: C++, file: tray.h, target: Windows 10/11 x64, MSVC
// The notification-area icon: adding it (with the retry Explorer needs right after
// a login), removing it, and its two-item menu. The window it belongs to supplies
// what the menu items do, so this module owns no window state.
#pragma once

#include <windows.h>

#include <functional>

// The message the shell posts to the window that owns the icon.
#define WM_TRAY_MSG (WM_APP + 10)

void tray_init(HWND hwnd);
bool tray_try_add();
void tray_add(HWND hwnd);
// One retry tick from WM_TIMER: tries the icon again and says whether to keep the
// timer running. Explorer can be slow to accept the icon right after a login.
enum class tray_retry { added, waiting, exhausted };
tray_retry tray_retry_tick();
void tray_remove();
bool tray_added();
// One balloon notification through the icon. Returns false when the icon is not in
// the notification area (the window is visible, or Explorer refused it), so the
// caller can leave the announcement to the banner instead.
bool tray_notify(const wchar_t* title, const wchar_t* text);
// "Open UpdateGate" and "Exit completely". The caller decides what each does.
void tray_menu(HWND hwnd, const std::function<void()>& show_app, const std::function<void()>& exit_app);
