// language: C++, file: tray.cpp, target: Windows 10/11 x64, MSVC
// The notification-area icon and its menu.
#include "tray.h"

#include "tray_balloon.h"

#include <windows.h>

#include <string>

#pragma comment(lib, "shell32.lib")


static NOTIFYICONDATAW g_nid;
static ug_balloon_state g_balloon;
static bool g_tray_added = false;
static int g_tray_attempts = 0;

// Explorer can be slow to accept the icon right after a login, so the add is retried
// from a timer instead of sleeping on the UI thread.
static const UINT k_tray_retry_ms = 500;
static const int k_tray_attempts = 6;

// The one place this module talks to the shell. The balloon sequence takes it as a
// callback, so a harness drives the same sequence with a recorder instead of the
// notification area.
static bool tray_send(DWORD message, NOTIFYICONDATAW& nid) {
    return Shell_NotifyIconW(message, &nid) != FALSE;
}

void tray_init(HWND hwnd) {
    ZeroMemory(&g_nid, sizeof(g_nid));
    g_nid.cbSize = sizeof(g_nid);
    g_nid.hWnd = hwnd;
    g_nid.uID = 1;
    g_nid.uFlags = NIF_ICON | NIF_MESSAGE | NIF_TIP | NIF_STATE | NIF_SHOWTIP;
    g_nid.dwState = 0;
    g_nid.dwStateMask = NIS_HIDDEN;
    g_nid.uCallbackMessage = WM_TRAY_MSG;
    g_nid.hIcon = LoadIconW(GetModuleHandleW(nullptr), MAKEINTRESOURCEW(101));
    lstrcpynW(g_nid.szTip, L"UpdateGate - کنترل آپدیت ویندوز", 128);
    // A new icon record carries no balloon text.
    g_balloon = ug_balloon_state{};
}

bool tray_try_add() {
    g_tray_added = tray_send(NIM_ADD, g_nid);
    if (g_tray_added) {
        // Version 4 makes the shell report a click as NIN_SELECT / NIN_KEYSELECT and a
        // right click as WM_CONTEXTMENU. An older shell ignores this and keeps sending
        // the legacy mouse messages; ug_tray_action_for() accepts both forms.
        g_nid.uVersion = NOTIFYICON_VERSION_4;
        tray_send(NIM_SETVERSION, g_nid);
    }
    return g_tray_added;
}

// Explorer can be slow to accept the icon right after a login. The old code slept
// 250 ms on the UI thread; the retry now runs from WM_TIMER so the window paints
// and responds while we wait.
void tray_add(HWND hwnd) {
    if (g_tray_added) return;
    tray_init(hwnd);
    if (tray_try_add()) return;
    g_tray_attempts = 0;
    SetTimer(hwnd, 2, k_tray_retry_ms, nullptr);
}

tray_retry tray_retry_tick() {
    if (tray_try_add()) return tray_retry::added;
    return ++g_tray_attempts >= k_tray_attempts ? tray_retry::exhausted : tray_retry::waiting;
}

void tray_remove() {
    if (!g_tray_added) return;
    ug_balloon_shutdown(g_balloon, g_nid, tray_send);
    g_tray_added = false;
}

bool tray_added() { return g_tray_added; }

// One balloon through the icon, for one episode. The shell keeps the text in the
// icon's record until something replaces it, and nothing is cleared here: a clear
// right after the show closes the balloon before it renders (the 1.2.4 defect).
bool tray_notify(long long episode, const wchar_t* title, const wchar_t* text) {
    if (!g_tray_added) return false;
    return ug_balloon_announce(g_balloon, g_nid, episode, title, text, tray_send);
}

void tray_menu(HWND hwnd, const std::function<void()>& show_app, const std::function<void()>& exit_app) {
    // Opening the menu is the person answering the balloon: it is over.
    ug_balloon_dismiss(g_balloon, g_nid, tray_send);
    HMENU menu = CreatePopupMenu();
    AppendMenuW(menu, MF_STRING, 1, L"باز کردن UpdateGate");
    AppendMenuW(menu, MF_SEPARATOR, 0, nullptr);
    AppendMenuW(menu, MF_STRING, 2, L"خروج کامل");
    POINT pt = {};
    GetCursorPos(&pt);
    SetForegroundWindow(hwnd);
    int cmd = (int)TrackPopupMenu(menu, TPM_RIGHTBUTTON | TPM_RETURNCMD | TPM_NONOTIFY, pt.x, pt.y, 0, hwnd, nullptr);
    DestroyMenu(menu);
    // The documented way to dismiss a tray context menu: without it the next click
    // can be swallowed by the still-open menu.
    PostMessageW(hwnd, WM_NULL, 0, 0);
    if (cmd == 1) {
        show_app();
    } else if (cmd == 2) {
        tray_remove();
        exit_app();
    }
}
