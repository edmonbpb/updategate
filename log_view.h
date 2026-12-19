// language: C++, file: log_view.h, target: Windows 10/11 x64, MSVC
// The reading half of the in-app log viewer: the tail of a log file, decoded, with
// the window state that the viewer paints from.
//
// Why it exists: 1.2.0 handed guard.log to ShellExecuteW. On a machine whose .log
// handler is the packaged Store Notepad, the shell cannot activate that app from an
// elevated process and shows "Pick an app" instead; ShellExecuteW still returns
// success, so the app reported nothing. The viewer reads the file itself, so no
// external handler is involved at all. This header holds the part worth testing
// without a window: the bounded tail read and the open / refresh / close state.
#ifndef UG_LOG_VIEW_H
#define UG_LOG_VIEW_H

#include <windows.h>
#include <string>
#include <vector>

// A guard.log rotates at 1 MiB; the viewer shows the end of it, not the whole file.
inline constexpr size_t UG_LOG_VIEW_LINES = 400;
inline constexpr size_t UG_LOG_VIEW_BYTES = 128 * 1024;

enum class ug_log_state : int {
    absent = 0,     // the file does not exist yet - nothing has been logged
    loaded = 1,     // the tail below was read
    unreadable = 2, // the file exists but could not be opened (error holds why)
};

struct ug_log_content {
    std::wstring path;
    ug_log_state state = ug_log_state::absent;
    DWORD error = 0;
    bool truncated = false;  // the file is longer than what is shown
    size_t lines = 0;        // lines in body
    std::wstring body;       // CRLF separated, no trailing newline
};

inline std::wstring ug_log_utf8_to_wide(const std::string& data) {
    if (data.empty()) return {};
    int need = MultiByteToWideChar(CP_UTF8, 0, data.c_str(), (int)data.size(), nullptr, 0);
    if (need <= 0) return {};
    std::wstring out((size_t)need, L'\0');
    MultiByteToWideChar(CP_UTF8, 0, data.c_str(), (int)data.size(), out.data(), need);
    if (!out.empty() && out.front() == 0xFEFF) out.erase(0, 1);
    return out;
}

// The last max_lines lines and at most max_bytes bytes of path. The first line of a
// byte-truncated tail is dropped: the offset can land inside a UTF-8 sequence, and
// a half line is not a line the viewer should show.
inline ug_log_content ug_log_load(const std::wstring& path, size_t max_lines = UG_LOG_VIEW_LINES,
                                  size_t max_bytes = UG_LOG_VIEW_BYTES) {
    ug_log_content out;
    out.path = path;
    HANDLE h = CreateFileW(path.c_str(), GENERIC_READ,
                           FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, nullptr, OPEN_EXISTING,
                           FILE_ATTRIBUTE_NORMAL, nullptr);
    if (h == INVALID_HANDLE_VALUE) {
        out.error = GetLastError();
        out.state = (out.error == ERROR_FILE_NOT_FOUND || out.error == ERROR_PATH_NOT_FOUND)
                        ? ug_log_state::absent
                        : ug_log_state::unreadable;
        return out;
    }
    LARGE_INTEGER size = {};
    LONGLONG start = 0;
    if (!GetFileSizeEx(h, &size)) {
        out.error = GetLastError();
        out.state = ug_log_state::unreadable;
        CloseHandle(h);
        return out;
    }
    if (size.QuadPart > (LONGLONG)max_bytes) start = size.QuadPart - (LONGLONG)max_bytes;
    LARGE_INTEGER offset = {};
    offset.QuadPart = start;
    std::string data;
    if (!SetFilePointerEx(h, offset, nullptr, FILE_BEGIN)) {
        out.error = GetLastError();
        out.state = ug_log_state::unreadable;
        CloseHandle(h);
        return out;
    }
    char buf[4096];
    DWORD got = 0;
    while (ReadFile(h, buf, sizeof(buf), &got, nullptr) && got) data.append(buf, (size_t)got);
    CloseHandle(h);

    std::wstring text = ug_log_utf8_to_wide(data);
    if (start > 0) {
        const size_t nl = text.find(L'\n');
        text.erase(0, nl == std::wstring::npos ? text.size() : nl + 1);
    }
    std::vector<std::wstring> lines;
    size_t pos = 0;
    while (pos < text.size()) {
        size_t eol = text.find(L'\n', pos);
        if (eol == std::wstring::npos) eol = text.size();
        std::wstring line = text.substr(pos, eol - pos);
        pos = eol + 1;
        if (!line.empty() && line.back() == L'\r') line.pop_back();
        lines.push_back(line);
    }
    // A file that ends with a newline contributes one empty trailing line; it is not
    // content the viewer should show.
    if (!lines.empty() && lines.back().empty()) lines.pop_back();
    bool cut = start > 0;
    if (lines.size() > max_lines) {
        lines.erase(lines.begin(), lines.begin() + (lines.size() - max_lines));
        cut = true;
    }
    out.truncated = cut;
    out.lines = lines.size();
    for (size_t i = 0; i < lines.size(); ++i) {
        if (i) out.body += L"\r\n";
        out.body += lines[i];
    }
    out.state = ug_log_state::loaded;
    return out;
}

// The viewer window's state, kept out of the window procedure so the open / refresh
// / close path can be tested without creating a window.
struct ug_log_view {
    bool open = false;
    unsigned generation = 0;  // bumped on every successful reload
    ug_log_content content;
};

inline bool ug_log_view_reload(ug_log_view& view, const std::wstring& path, size_t max_lines = UG_LOG_VIEW_LINES,
                               size_t max_bytes = UG_LOG_VIEW_BYTES) {
    view.content = ug_log_load(path, max_lines, max_bytes);
    ++view.generation;
    return true;
}

inline bool ug_log_view_open(ug_log_view& view, const std::wstring& path, size_t max_lines = UG_LOG_VIEW_LINES,
                            size_t max_bytes = UG_LOG_VIEW_BYTES) {
    view.open = true;
    return ug_log_view_reload(view, path, max_lines, max_bytes);
}

// Refresh is a no-op while the window is closed: the next open reloads anyway, and
// a stale refresh must not touch the content the caller is about to show.
inline bool ug_log_view_refresh(ug_log_view& view, const std::wstring& path, size_t max_lines = UG_LOG_VIEW_LINES,
                                size_t max_bytes = UG_LOG_VIEW_BYTES) {
    if (!view.open) return false;
    return ug_log_view_reload(view, path, max_lines, max_bytes);
}

inline void ug_log_view_close(ug_log_view& view) {
    view.open = false;
}

// Two lines for the viewer's header: where the file is, and what is being shown.
inline std::wstring ug_log_view_header(const ug_log_view& view) {
    std::wstring text = view.content.path;
    switch (view.content.state) {
    case ug_log_state::absent:
        text += L"\r\nفایل لاگ هنوز ساخته نشده است";
        break;
    case ug_log_state::unreadable: {
        text += L"\r\nلاگ خوانده نشد (خطای " + std::to_wstring(view.content.error) + L")";
        break;
    }
    case ug_log_state::loaded:
        if (view.content.truncated) {
            text += L"\r\nآخرین " + std::to_wstring(view.content.lines) + L" خط";
        } else {
            text += L"\r\n" + std::to_wstring(view.content.lines) + L" خط";
        }
        break;
    }
    return text;
}

#endif
