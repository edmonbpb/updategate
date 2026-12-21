// language: C++, file: log_window.cpp, target: Windows 10/11 x64, MSVC
// The in-app log viewer window.
#include "log_window.h"

#include "log_view.h"
#include "state.h"

#include <windows.h>
#include <string>

#pragma comment(lib, "gdi32.lib")

// ---------------------------------------------------------------- log viewer

// The viewer reads guard.log itself. 1.2.0 handed the file to ShellExecuteW, and on
// this machine the .log handler is the packaged Store Notepad, which cannot be
// activated from an elevated process: Windows showed "Pick an app" while
// ShellExecuteW still reported success, so the app said nothing. An in-app window
// has no handler, no elevation boundary and no failure to detect.
#define UG_LOG_CLASS L"UpdateGateLogWindow"
#define UG_LOG_BTN_REFRESH 101
#define UG_LOG_BTN_CLOSE 102

static HWND g_log_hwnd = nullptr;
static HWND g_log_path = nullptr;
static HWND g_log_edit = nullptr;
static HWND g_log_refresh = nullptr;
static HWND g_log_close = nullptr;
static HFONT g_log_ui_font = nullptr;
static HFONT g_log_edit_font = nullptr;
static ug_log_view g_log_view;

static LRESULT WINAPI log_proc(HWND hwnd, UINT msg, WPARAM wp, LPARAM lp);

static void log_fonts_create(HWND hwnd) {
    const UINT dpi = GetDpiForWindow(hwnd);
    auto make = [dpi](const wchar_t* face) {
        return CreateFontW(-MulDiv(9, (int)dpi, 72), 0, 0, 0, FW_NORMAL, FALSE, FALSE, FALSE, DEFAULT_CHARSET,
                           OUT_DEFAULT_PRECIS, CLIP_DEFAULT_PRECIS, CLEARTYPE_QUALITY, DEFAULT_PITCH | FF_DONTCARE,
                           face);
    };
    if (g_log_ui_font) DeleteObject(g_log_ui_font);
    if (g_log_edit_font) DeleteObject(g_log_edit_font);
    g_log_ui_font = make(L"Segoe UI");
    g_log_edit_font = make(L"Consolas");
    if (g_log_path && g_log_ui_font) SendMessageW(g_log_path, WM_SETFONT, (WPARAM)g_log_ui_font, TRUE);
    if (g_log_refresh && g_log_ui_font) SendMessageW(g_log_refresh, WM_SETFONT, (WPARAM)g_log_ui_font, TRUE);
    if (g_log_close && g_log_ui_font) SendMessageW(g_log_close, WM_SETFONT, (WPARAM)g_log_ui_font, TRUE);
    if (g_log_edit && g_log_edit_font) SendMessageW(g_log_edit, WM_SETFONT, (WPARAM)g_log_edit_font, TRUE);
}

static void log_layout(HWND hwnd) {
    if (!g_log_path || !g_log_edit || !g_log_refresh || !g_log_close) return;
    RECT client = {};
    GetClientRect(hwnd, &client);
    const UINT dpi = GetDpiForWindow(hwnd);
    auto px = [dpi](int logical) { return MulDiv(logical, (int)dpi, 96); };
    const int pad = px(12);
    const int header_h = px(38);
    const int gap = px(8);
    const int button_w = px(112);
    const int button_h = px(30);
    const int btn_y = client.bottom - pad - button_h;
    MoveWindow(g_log_path, pad, pad, client.right - pad * 2, header_h, TRUE);
    MoveWindow(g_log_edit, pad, pad + header_h + gap, client.right - pad * 2,
               btn_y - (pad + header_h + gap) - gap, TRUE);
    MoveWindow(g_log_refresh, client.right - pad - button_w * 2 - gap, btn_y, button_w, button_h, TRUE);
    MoveWindow(g_log_close, client.right - pad - button_w, btn_y, button_w, button_h, TRUE);
}

static void log_sync() {
    if (!g_log_path || !g_log_edit) return;
    SetWindowTextW(g_log_path, ug_log_view_header(g_log_view).c_str());
    std::wstring body = g_log_view.content.body;
    if (body.empty() && g_log_view.content.state == ug_log_state::loaded) body = L"(لاگ خالی است)";
    SetWindowTextW(g_log_edit, body.c_str());
    // The newest lines are at the end, which is what the user opened the window for.
    const int len = GetWindowTextLengthW(g_log_edit);
    SendMessageW(g_log_edit, EM_SETSEL, (WPARAM)len, (LPARAM)len);
    SendMessageW(g_log_edit, EM_SCROLLCARET, 0, 0);
}

void log_window_show(HWND owner) {
    const std::wstring path = data_path(L"guard.log");
    if (g_log_hwnd && IsWindow(g_log_hwnd)) {
        ug_log_view_refresh(g_log_view, path);
        log_sync();
        ShowWindow(g_log_hwnd, SW_SHOW);
        SetForegroundWindow(g_log_hwnd);
        return;
    }
    static bool registered = false;
    if (!registered) {
        WNDCLASSEXW wc = {};
        wc.cbSize = sizeof(wc);
        wc.style = CS_HREDRAW | CS_VREDRAW;
        wc.lpfnWndProc = log_proc;
        wc.hInstance = GetModuleHandleW(nullptr);
        wc.hCursor = LoadCursorW(nullptr, IDC_ARROW);
        wc.hbrBackground = (HBRUSH)(COLOR_WINDOW + 1);
        wc.hIcon = LoadIconW(wc.hInstance, MAKEINTRESOURCEW(100));
        wc.lpszClassName = UG_LOG_CLASS;
        if (!RegisterClassExW(&wc)) return;
        registered = true;
    }
    ug_log_view_open(g_log_view, path);
    const UINT dpi = GetDpiForWindow(owner);
    RECT rc = {0, 0, MulDiv(760, (int)dpi, 96), MulDiv(540, (int)dpi, 96)};
    AdjustWindowRectExForDpi(&rc, WS_CAPTION | WS_SYSMENU | WS_MINIMIZEBOX | WS_MAXIMIZEBOX | WS_THICKFRAME, FALSE,
                             0, dpi);
    RECT own = {};
    GetWindowRect(owner, &own);
    const int w = rc.right - rc.left;
    const int h = rc.bottom - rc.top;
    const int x = own.left + ((own.right - own.left) - w) / 2;
    const int y = own.top + ((own.bottom - own.top) - h) / 2;
    g_log_hwnd = CreateWindowExW(0, UG_LOG_CLASS, L"UpdateGate - لاگ نگهبان",
                                 WS_CAPTION | WS_SYSMENU | WS_MINIMIZEBOX | WS_MAXIMIZEBOX | WS_THICKFRAME,
                                 x, y, w, h, owner, nullptr, GetModuleHandleW(nullptr), nullptr);
    if (!g_log_hwnd) return;
    ShowWindow(g_log_hwnd, SW_SHOW);
    UpdateWindow(g_log_hwnd);
}

static LRESULT WINAPI log_proc(HWND hwnd, UINT msg, WPARAM wp, LPARAM lp) {
    switch (msg) {
    case WM_CREATE: {
        HINSTANCE inst = GetModuleHandleW(nullptr);
        g_log_path = CreateWindowExW(0, L"STATIC", L"", WS_CHILD | WS_VISIBLE | SS_LEFT | SS_NOPREFIX, 0, 0, 0, 0,
                                     hwnd, nullptr, inst, nullptr);
        g_log_edit = CreateWindowExW(WS_EX_CLIENTEDGE, L"EDIT", L"",
                                     WS_CHILD | WS_VISIBLE | WS_VSCROLL | WS_HSCROLL | ES_MULTILINE | ES_READONLY |
                                         ES_AUTOVSCROLL | ES_AUTOHSCROLL | ES_NOHIDESEL,
                                     0, 0, 0, 0, hwnd, nullptr, inst, nullptr);
        g_log_refresh = CreateWindowExW(0, L"BUTTON", L"بازخوانی", WS_CHILD | WS_VISIBLE | BS_PUSHBUTTON, 0, 0, 0, 0,
                                        hwnd, (HMENU)(INT_PTR)UG_LOG_BTN_REFRESH, inst, nullptr);
        g_log_close = CreateWindowExW(0, L"BUTTON", L"بستن", WS_CHILD | WS_VISIBLE | BS_PUSHBUTTON, 0, 0, 0, 0, hwnd,
                                      (HMENU)(INT_PTR)UG_LOG_BTN_CLOSE, inst, nullptr);
        log_fonts_create(hwnd);
        log_layout(hwnd);
        log_sync();
        return 0;
    }
    case WM_SIZE:
        log_layout(hwnd);
        return 0;
    case WM_GETMINMAXINFO: {
        auto* mmi = reinterpret_cast<MINMAXINFO*>(lp);
        const UINT dpi = GetDpiForWindow(hwnd);
        mmi->ptMinTrackSize.x = MulDiv(560, (int)dpi, 96);
        mmi->ptMinTrackSize.y = MulDiv(320, (int)dpi, 96);
        return 0;
    }
    case WM_DPICHANGED: {
        const RECT* suggested = reinterpret_cast<const RECT*>(lp);
        SetWindowPos(hwnd, nullptr, suggested->left, suggested->top, suggested->right - suggested->left,
                     suggested->bottom - suggested->top, SWP_NOZORDER | SWP_NOACTIVATE);
        log_fonts_create(hwnd);
        log_layout(hwnd);
        return 0;
    }
    case WM_COMMAND:
        if (LOWORD(wp) == UG_LOG_BTN_REFRESH) {
            ug_log_view_refresh(g_log_view, data_path(L"guard.log"));
            log_sync();
            return 0;
        }
        if (LOWORD(wp) == UG_LOG_BTN_CLOSE) {
            DestroyWindow(hwnd);
            return 0;
        }
        return 0;
    case WM_CLOSE:
        DestroyWindow(hwnd);
        return 0;
    case WM_DESTROY:
        ug_log_view_close(g_log_view);
        if (g_log_ui_font) {
            DeleteObject(g_log_ui_font);
            g_log_ui_font = nullptr;
        }
        if (g_log_edit_font) {
            DeleteObject(g_log_edit_font);
            g_log_edit_font = nullptr;
        }
        g_log_path = g_log_edit = g_log_refresh = g_log_close = nullptr;
        g_log_hwnd = nullptr;
        return 0;
    }
    return DefWindowProcW(hwnd, msg, wp, lp);
}

bool log_window_open() {
    return g_log_hwnd && IsWindow(g_log_hwnd);
}

void log_window_close() {
    if (log_window_open()) DestroyWindow(g_log_hwnd);
}
