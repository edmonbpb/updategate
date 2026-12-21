// language: C++, file: tray.cpp, target: Windows 10/11 x64, MSVC
// The notification-area icon and its menu.
#include "tray.h"

#include <windows.h>

#include <string>

#pragma comment(lib, "shell32.lib")


static NOTIFYICONDATAW g_nid;
static bool g_tray_added = false;
static int g_tray_attempts = 0;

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
}

bool tray_try_add() {
    g_tray_added = Shell_NotifyIconW(NIM_ADD, &g_nid) != FALSE;
    if (g_tray_added) {
        // Version 4 makes the shell report a click as NIN_SELECT / NIN_KEYSELECT and a
        // right click as WM_CONTEXTMENU. An older shell ignores this and keeps sending
        // the legacy mouse messages; ug_tray_action_for() accepts both forms.
        g_nid.uVersion = NOTIFYICON_VERSION_4;
        Shell_NotifyIconW(NIM_SETVERSION, &g_nid);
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
    SetTimer(hwnd, 2, 500, nullptr);
}

tray_retry tray_retry_tick() {
    if (tray_try_add()) return tray_retry::added;
    return ++g_tray_attempts >= 6 ? tray_retry::exhausted : tray_retry::waiting;
}

void tray_remove() {
    if (!g_tray_added) return;
    Shell_NotifyIconW(NIM_DELETE, &g_nid);
    g_tray_added = false;
}

bool tray_added() { return g_tray_added; }

// One balloon through the icon. The shell keeps the text in the icon's record, so
// it is cleared right after: a later NIM_MODIFY must not re-show an old alert.
bool tray_notify(const wchar_t* title, const wchar_t* text) {
    if (!g_tray_added) return false;
    NOTIFYICONDATAW nid = g_nid;
    nid.uFlags = NIF_INFO;
    nid.dwInfoFlags = NIIF_WARNING;
    lstrcpynW(nid.szInfoTitle, title, ARRAYSIZE(nid.szInfoTitle));
    lstrcpynW(nid.szInfo, text, ARRAYSIZE(nid.szInfo));
    const bool ok = Shell_NotifyIconW(NIM_MODIFY, &nid) != FALSE;
    NOTIFYICONDATAW clear = g_nid;
    clear.uFlags = NIF_INFO;
    clear.szInfo[0] = L'\0';
    clear.szInfoTitle[0] = L'\0';
    Shell_NotifyIconW(NIM_MODIFY, &clear);
    return ok;
}

void tray_menu(HWND hwnd, const std::function<void()>& show_app, const std::function<void()>& exit_app) {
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
