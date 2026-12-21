// Scratch harness for the log viewer window itself. Not part of the repository.
// It includes the product source with UPDATEGATE_HARNESS, points g_data_dir at a
// temporary folder, creates a hidden owner window and drives the real viewer
// window: open, content, Refresh after an append, the absent-file state, and close.
// No service, task, ProgramData file or real log is touched.
#include "aclcheck.h"
#include "servicecfg.h"
#include "restore_handshake.h"
#define ug_secure_data_dir(path) (true)
#define wWinMain updategate_entry_unused
#include "ug_app_unit.h"
#undef wWinMain

#include <cstdio>

static int g_fail = 0;
static int g_checks = 0;
static void check(bool ok, const wchar_t* what) {
    g_checks++;
    wprintf(ok ? L"ok   %s\n" : L"FAIL %s\n", what);
    if (!ok) g_fail++;
}

static void pump(DWORD ms) {
    const ULONGLONG end = GetTickCount64() + ms;
    MSG msg = {};
    while (GetTickCount64() < end) {
        while (PeekMessageW(&msg, nullptr, 0, 0, PM_REMOVE)) {
            TranslateMessage(&msg);
            DispatchMessageW(&msg);
        }
        Sleep(10);
    }
}

static void write_utf8(const std::wstring& path, const std::string& text) {
    HANDLE h = CreateFileW(path.c_str(), GENERIC_WRITE, 0, nullptr, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (h == INVALID_HANDLE_VALUE) return;
    DWORD wrote = 0;
    WriteFile(h, text.data(), (DWORD)text.size(), &wrote, nullptr);
    CloseHandle(h);
}

static void append_utf8(const std::wstring& path, const std::string& text) {
    HANDLE h = CreateFileW(path.c_str(), FILE_APPEND_DATA, FILE_SHARE_READ, nullptr, OPEN_ALWAYS,
                           FILE_ATTRIBUTE_NORMAL, nullptr);
    if (h == INVALID_HANDLE_VALUE) return;
    DWORD wrote = 0;
    WriteFile(h, text.data(), (DWORD)text.size(), &wrote, nullptr);
    CloseHandle(h);
}

static std::wstring edit_text() {
    const int len = GetWindowTextLengthW(g_log_edit);
    std::wstring out((size_t)len, L'\0');
    GetWindowTextW(g_log_edit, out.data(), len + 1);
    return out;
}

static std::wstring header_text() {
    wchar_t buf[1024] = {};
    GetWindowTextW(g_log_path, buf, 1024);
    return buf;
}

int main() {
    wchar_t tmp[MAX_PATH] = {};
    GetTempPathW(MAX_PATH, tmp);
    g_data_dir = std::wstring(tmp) + L"ug-viewer-" + std::to_wstring(GetCurrentProcessId());
    CreateDirectoryW(g_data_dir.c_str(), nullptr);
    const std::wstring log = g_data_dir + L"\\guard.log";

    HWND owner = CreateWindowExW(0, L"STATIC", L"owner", WS_POPUP, 0, 0, 400, 300, nullptr, nullptr,
                                 GetModuleHandleW(nullptr), nullptr);
    check(owner != nullptr, L"hidden owner window exists");

    write_utf8(log, "line one\r\nline two\r\nline three\r\n");
    log_window_show(owner);
    pump(150);
    check(g_log_hwnd != nullptr && IsWindow(g_log_hwnd), L"the viewer window was created");
    check(IsWindowVisible(g_log_hwnd), L"the viewer is visible");
    check(g_log_edit != nullptr && g_log_refresh != nullptr && g_log_close != nullptr, L"the viewer controls exist");
    std::wstring text = edit_text();
    check(text.find(L"line three") != std::wstring::npos, L"the viewer shows the log tail");
    check(header_text().find(log) != std::wstring::npos, L"the header shows the full path");
    check(header_text().find(L"3 خط") != std::wstring::npos, L"the header says how many lines are shown");

    append_utf8(log, "line four\r\n");
    SendMessageW(g_log_hwnd, WM_COMMAND, MAKEWPARAM(UG_LOG_BTN_REFRESH, BN_CLICKED), (LPARAM)g_log_refresh);
    pump(100);
    text = edit_text();
    check(text.find(L"line four") != std::wstring::npos, L"Refresh picks up the appended line");

    DeleteFileW(log.c_str());
    SendMessageW(g_log_hwnd, WM_COMMAND, MAKEWPARAM(UG_LOG_BTN_REFRESH, BN_CLICKED), (LPARAM)g_log_refresh);
    pump(100);
    check(header_text().find(L"ساخته نشده") != std::wstring::npos, L"a missing log is reported in the header");
    check(edit_text().empty(), L"the body is empty when there is no log");

    DestroyWindow(g_log_hwnd);
    pump(80);
    check(g_log_hwnd == nullptr, L"closing the viewer clears its handle");
    check(IsWindow(owner), L"the owner window survived the viewer");

    // Reopening after close creates a fresh window.
    write_utf8(log, "again\r\n");
    log_window_show(owner);
    pump(100);
    check(g_log_hwnd != nullptr && edit_text().find(L"again") != std::wstring::npos, L"reopening loads the log again");

    DestroyWindow(owner);
    DeleteFileW(log.c_str());
    RemoveDirectoryW(g_data_dir.c_str());
    wprintf(L"\nviewer window harness: %d checks, %d failed\n", g_checks, g_fail);
    return g_fail == 0 ? 0 : 1;
}
