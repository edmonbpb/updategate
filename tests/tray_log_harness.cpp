// language: C++, file: tests/tray_log_harness.cpp, target: Windows 10/11 x64, MSVC
// Proves the two header-only units the tray fix and the log viewer rely on:
//   tray_click.h - the notification decoder, fed every form the shell uses: the
//                  legacy mouse message, the packed lParam the live click produced
//                  (0x00010202 for icon 1), and the version-4 NIN_SELECT /
//                  NIN_KEYSELECT / WM_CONTEXTMENU notifications;
//   log_view.h   - the bounded tail read and the open / refresh / close state the
//                  in-app viewer paints from, on temporary files only.
//
// It creates no window, touches no real log, service or task: every file lives in
// one folder under %TEMP% and is removed before the harness exits.
//
// Build and run: tests\build_tests.bat
#include "../log_view.h"
#include "../tray_click.h"
#include <windows.h>
#include <cstdio>
#include <string>
#include <vector>

static int g_checks = 0;
static int g_failed = 0;

static void check(bool ok, const char* what) {
    g_checks++;
    if (ok) {
        std::printf("[ok]   %s\n", what);
    } else {
        g_failed++;
        std::printf("[FAIL] %s\n", what);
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

static std::wstring temp_dir() {
    wchar_t tmp[MAX_PATH] = {};
    GetTempPathW(MAX_PATH, tmp);
    return std::wstring(tmp) + L"ug-tray-log-" + std::to_wstring(GetCurrentProcessId());
}

static void test_tray() {
    int windows = 0;
    int menus = 0;
    auto show = [&] { windows++; };
    auto menu = [&] { menus++; };
    auto feed = [&](LPARAM lp) { return ug_tray_dispatch(lp, show, menu); };

    // The live defect: the shell packed the icon id into the high word and the old
    // comparison against WM_LBUTTONUP never matched.
    check(ug_tray_notification(0x00010202) == WM_LBUTTONUP, "the live lParam carries WM_LBUTTONUP in its low word");
    check(((unsigned)0x00010202 != (unsigned)WM_LBUTTONUP), "the packed lParam differs from the bare message (the 1.2.0 bug)");

    check(feed(WM_LBUTTONUP) == ug_tray_action::show_window && windows == 1 && menus == 0,
          "legacy left click restores the window");
    check(feed(0x00010202) == ug_tray_action::show_window && windows == 2,
          "the packed Shell click (0x00010202) restores the window");
    check(feed(0x00010203) == ug_tray_action::show_window && windows == 3,
          "legacy double click restores the window");
    check(feed(NIN_SELECT) == ug_tray_action::show_window && windows == 4,
          "version 4 NIN_SELECT restores the window");
    check(feed((LPARAM)MAKELONG(NIN_SELECT, 1)) == ug_tray_action::show_window && windows == 5,
          "version 4 NIN_SELECT with the icon id in the high word restores the window");
    check(feed((LPARAM)MAKELONG(NIN_KEYSELECT, 1)) == ug_tray_action::show_window && windows == 6,
          "version 4 NIN_KEYSELECT restores the window");

    check(feed(WM_RBUTTONUP) == ug_tray_action::show_menu && menus == 1 && windows == 6,
          "legacy right click opens the menu");
    check(feed(0x00010205) == ug_tray_action::show_menu && menus == 2,
          "the packed Shell right click opens the menu");
    check(feed((LPARAM)MAKELONG(WM_CONTEXTMENU, 1)) == ug_tray_action::show_menu && menus == 3,
          "version 4 WM_CONTEXTMENU opens the menu");

    check(feed(WM_LBUTTONDOWN) == ug_tray_action::ignore && feed(WM_RBUTTONDOWN) == ug_tray_action::ignore &&
              feed(WM_MOUSEMOVE) == ug_tray_action::ignore,
          "button-down and mouse-move notifications do nothing");
    check(feed((LPARAM)MAKELONG(WM_LBUTTONUP, 0)) == ug_tray_action::show_window && windows == 7,
          "icon id 0 uses the same decoder");
    check(windows == 7 && menus == 3, "every click form reached exactly one callback");

    // The version-4 wParam is the cursor position, not the icon id; the decoder must
    // not depend on it.
    check(ug_tray_action_for((LPARAM)MAKELONG(NIN_SELECT, 1)) == ug_tray_action::show_window,
          "the notification alone decides the action");
}

static void test_log_view() {
    const std::wstring dir = temp_dir();
    CreateDirectoryW(dir.c_str(), nullptr);
    const std::wstring path = dir + L"\\guard.log";
    DeleteFileW(path.c_str());

    ug_log_view view;
    check(!ug_log_view_refresh(view, path), "refresh before open is ignored");
    check(view.generation == 0, "an ignored refresh does not bump the generation");

    check(ug_log_view_open(view, path), "open loads even when the file is absent");
    check(view.open && view.generation == 1 && view.content.state == ug_log_state::absent,
          "an absent log opens as 'nothing logged yet'");
    check(view.content.path == path, "the viewer keeps the full path");
    const std::wstring absent_header = ug_log_view_header(view);
    check(absent_header.find(path) != std::wstring::npos &&
              absent_header.find(L"ساخته نشده") != std::wstring::npos,
          "the absent header names the file and says it is not created yet");
    check(ug_log_view_refresh(view, path) && view.generation == 2 && view.content.state == ug_log_state::absent,
          "refresh reloads while the file is still absent");

    write_utf8(path, "line one\r\nline two\r\nline three\r\n");
    check(ug_log_view_refresh(view, path), "refresh reloads an existing log");
    check(view.generation == 3 && view.content.state == ug_log_state::loaded, "the log is loaded");
    check(view.content.lines == 3, "three lines are shown");
    check(view.content.body == L"line one\r\nline two\r\nline three", "the body is CRLF separated, no blank tail");
    check(!view.content.truncated, "a short file is not truncated");

    append_utf8(path, "line four\r\n");
    check(ug_log_view_refresh(view, path) && view.content.lines == 4, "refresh sees an appended line");
    check(view.content.body.find(L"line four") != std::wstring::npos, "the new line is in the body");
    check(view.generation == 4, "each reload bumps the generation");

    // A file with bare LF endings is normalised for the edit control.
    write_utf8(path, "a\nb\nc");
    ug_log_view_refresh(view, path);
    check(view.content.body == L"a\r\nb\r\nc", "bare LF endings become CRLF");

    // Non-ASCII (the guard writes UTF-8) survives the tail read.
    write_utf8(path, "سلام\r\n");
    ug_log_view_refresh(view, path);
    check(view.content.body == L"سلام", "UTF-8 text is decoded, not garbled");

    ug_log_view_close(view);
    check(!view.open, "close marks the viewer closed");
    const int closed_generation = (int)view.generation;
    check(!ug_log_view_refresh(view, path) && (int)view.generation == closed_generation,
          "refresh while closed is ignored and does not reload");
    check(ug_log_view_open(view, path) && view.open && (int)view.generation == closed_generation + 1,
          "opening again reloads from the start");

    // The tail is bounded by lines and by bytes.
    std::string many;
    for (int i = 1; i <= 500; i++) {
        char line[32] = {};
        std::snprintf(line, sizeof(line), "line %d\r\n", i);
        many += line;
    }
    write_utf8(path, many);
    const ug_log_content tail = ug_log_load(path, 400, UG_LOG_VIEW_BYTES);
    check(tail.state == ug_log_state::loaded && tail.lines == 400, "a long log is cut to the last 400 lines");
    check(tail.truncated, "the tail says it is truncated");
    check(tail.body.rfind(L"line 101\r\n", 0) == 0, "the tail starts at line 101");
    check(tail.body.find(L"line 500") != std::wstring::npos, "the tail ends with the newest line");

    // A byte window that lands inside a line drops that half line instead of
    // showing a broken one.
    std::string digits;
    for (int i = 1; i <= 40; i++) {
        char line[32] = {};
        std::snprintf(line, sizeof(line), "%010d\n", i);
        digits += line;
    }
    write_utf8(path, digits);
    const ug_log_content bytes = ug_log_load(path, 400, 45);
    check(bytes.state == ug_log_state::loaded && bytes.truncated, "a byte-truncated tail is marked truncated");
    check(!bytes.body.empty() && bytes.body.back() == L'0', "the byte-truncated tail ends on a whole line");
    check(bytes.body.find(L"\n") == std::wstring::npos || bytes.body.rfind(L"\r\n", 0) != 0,
          "the byte-truncated tail does not start with an empty line");

    // An empty file is loaded with no lines, not reported as absent.
    write_utf8(path, "");
    ug_log_view_refresh(view, path);
    check(view.content.state == ug_log_state::loaded && view.content.lines == 0 && view.content.body.empty(),
          "an empty log loads with zero lines");
    check(ug_log_view_header(view).find(L"0 خط") != std::wstring::npos, "the empty header says zero lines");

    // A folder is present but cannot be read as a log: the viewer says so and keeps
    // the path, instead of opening a picker.
    ug_log_view_refresh(view, dir);
    check(view.content.state == ug_log_state::unreadable && view.content.error != 0,
          "an unreadable path is reported as an error");
    check(ug_log_view_header(view).find(L"خطای ") != std::wstring::npos, "the error header carries the error code");

    DeleteFileW(path.c_str());
    RemoveDirectoryW(dir.c_str());
}

int main() {
    test_tray();
    test_log_view();
    std::printf("\n%d checks, %d failed\n", g_checks, g_failed);
    return g_failed == 0 ? 0 : 1;
}
