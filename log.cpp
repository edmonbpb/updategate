// language: C++, file: log.cpp, target: Windows 10/11 x64, MSVC
// The guard log, the intervention trail and the console writer.
#include "log.h"

#include "restore_handshake.h"
#include "state.h"

#include <cstdio>
#include <string>

static const DWORD k_log_max_bytes = 1024 * 1024;

static void rotate_log_if_needed(const std::wstring& path) {
    WIN32_FILE_ATTRIBUTE_DATA fad = {};
    if (!GetFileAttributesExW(path.c_str(), GetFileExInfoStandard, &fad)) return;
    ULARGE_INTEGER size = {};
    size.HighPart = fad.nFileSizeHigh;
    size.LowPart = fad.nFileSizeLow;
    if (size.QuadPart < k_log_max_bytes) return;
    MoveFileExW(path.c_str(), (path + L".1").c_str(), MOVEFILE_REPLACE_EXISTING);
}

void log_line(const wchar_t* text) {
    if (!ensure_data_dir()) return;
    SYSTEMTIME st;
    GetLocalTime(&st);
    wchar_t stamp[64];
    swprintf_s(stamp, L"%04u-%02u-%02u %02u:%02u:%02u  ", st.wYear, st.wMonth, st.wDay,
               st.wHour, st.wMinute, st.wSecond);
    std::wstring line = std::wstring(stamp) + text + L"\r\n";
    std::wstring path = data_path(L"guard.log");
    rotate_log_if_needed(path);
    HANDLE h = CreateFileW(path.c_str(), FILE_APPEND_DATA,
                            FILE_SHARE_READ | FILE_SHARE_WRITE, nullptr, OPEN_ALWAYS,
                            FILE_ATTRIBUTE_NORMAL, nullptr);
    if (h == INVALID_HANDLE_VALUE) return;
    int need = WideCharToMultiByte(CP_UTF8, 0, line.c_str(), (int)line.size(), nullptr, 0, nullptr, nullptr);
    std::string data(need, '\0');
    WideCharToMultiByte(CP_UTF8, 0, line.c_str(), (int)line.size(), data.data(), need, nullptr, nullptr);
    DWORD wrote = 0;
    SetFilePointer(h, 0, nullptr, FILE_END);
    WriteFile(h, data.data(), (DWORD)data.size(), &wrote, nullptr);
    CloseHandle(h);
}

void log_failure(const wchar_t* op, DWORD code) {
    wchar_t buf[200];
    swprintf_s(buf, L"%s failed (error %lu)", op, code);
    log_line(buf);
}

// ---------------------------------------------------------------- interventions

// Every corrective change the gate makes after the fact is one compact log line:
//   intervention kind=re-disable target=service:wuauserv count=3
// The count field is how many times the same kind and target appear in the retained
// log, so a tamper loop is visible as a growing number instead of an unreadable wall
// of identical lines. Restore actions are recorded too (kind=re-enable), which is
// the "re-enabled something" trail. --status and the window show the latest line.
std::wstring intervention_line(const wchar_t* kind, const std::wstring& target, int count) {
    return std::wstring(L"intervention kind=") + kind + L" target=" + target + L" count=" +
           std::to_wstring(count);
}

int count_interventions(const wchar_t* kind, const std::wstring& target) {
    const std::wstring needle = std::wstring(L"intervention kind=") + kind + L" target=" + target + L" ";
    int count = 0;
    for (const wchar_t* leaf : {L"guard.log", L"guard.log.1"}) {
        for (const auto& line : ug_split_lines(read_text(data_path(leaf)))) {
            if (line.find(needle) != std::wstring::npos) ++count;
        }
    }
    return count;
}

void log_intervention(const wchar_t* kind, const std::wstring& target) {
    if (!ensure_data_dir()) return;
    const int count = count_interventions(kind, target) + 1;
    log_line(intervention_line(kind, target, count).c_str());
}

// Reads the newest line out of one log text. Kept separate from the file reads so
// the window can reuse the text it already loaded for its log tail.
bool last_intervention_in(const std::wstring& text, intervention& out) {
    const auto lines = ug_split_lines(text);
    for (auto it = lines.rbegin(); it != lines.rend(); ++it) {
        const size_t at = it->find(L"intervention kind=");
        if (at == std::wstring::npos) continue;
        const std::wstring body = it->substr(at);
        const std::wstring kind_prefix = L"intervention kind=";
        const size_t kind_end = body.find(L" target=", kind_prefix.size());
        if (kind_end == std::wstring::npos) continue;
        const size_t target_begin = kind_end + std::wstring(L" target=").size();
        const size_t count_at = body.find(L" count=", target_begin);
        if (count_at == std::wstring::npos) continue;
        long long count = 0;
        if (!ug_parse_seconds(body.substr(count_at + std::wstring(L" count=").size()), count)) continue;
        out.kind = body.substr(kind_prefix.size(), kind_end - kind_prefix.size());
        out.target = body.substr(target_begin, count_at - target_begin);
        out.count = static_cast<int>(count);
        if (it->size() >= 19) out.when = it->substr(11, 8);
        return true;
    }
    return false;
}

bool read_last_intervention(intervention& out) {
    if (last_intervention_in(read_text(data_path(L"guard.log")), out)) return true;
    return last_intervention_in(read_text(data_path(L"guard.log.1")), out);
}


void out(const std::wstring& text) {
    HANDLE stdout_handle = GetStdHandle(STD_OUTPUT_HANDLE);
    if (!stdout_handle || stdout_handle == INVALID_HANDLE_VALUE) return;
    DWORD mode = 0;
    if (GetConsoleMode(stdout_handle, &mode)) {
        std::wstring copy = text;
        DWORD wrote = 0;
        WriteConsoleW(stdout_handle, copy.c_str(), (DWORD)copy.size(), &wrote, nullptr);
    } else {
        int need = WideCharToMultiByte(CP_UTF8, 0, text.c_str(), (int)text.size(), nullptr, 0, nullptr, nullptr);
        std::string data(need, '\0');
        WideCharToMultiByte(CP_UTF8, 0, text.c_str(), (int)text.size(), data.data(), need, nullptr, nullptr);
        DWORD wrote = 0;
        WriteFile(stdout_handle, data.data(), (DWORD)data.size(), &wrote, nullptr);
    }
}
