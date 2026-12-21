// language: C++, file: state.cpp, target: Windows 10/11 x64, MSVC
// The gate's own state on disk: the administrator-only data folder, the atomic
// text replace every state file uses, state.ini, snapshot.ini, the blocked-task
// ledger and the status.ini the guard publishes.
#include "state.h"

#include "aclcheck.h"
#include "restore_handshake.h"

#include <shlobj.h>
#include <string>
#include <vector>

#pragma comment(lib, "shell32.lib")
#pragma comment(lib, "advapi32.lib")

std::wstring g_data_dir;

const long long k_status_fresh_s = 600;

// ---------------------------------------------------------------- utilities

std::wstring data_path(const wchar_t* leaf) {
    return g_data_dir + L"\\" + leaf;
}

bool ensure_data_dir() {
    if (g_data_dir.empty()) {
        wchar_t buf[MAX_PATH] = {};
        if (FAILED(SHGetFolderPathW(nullptr, CSIDL_COMMON_APPDATA, nullptr, 0, buf))) return false;
        g_data_dir = std::wstring(buf) + L"\\UpdateGate";
    }
    // Created with an explicit SYSTEM/Administrators-only DACL, and verified (and
    // rebuilt) on every start: the SYSTEM service trusts state.ini, snapshot.ini
    // and status.ini, which is exactly what a standard user could write when the
    // folder was left with the inherited ProgramData ACL.
    return ug_secure_data_dir(g_data_dir);
}

std::wstring read_text(const std::wstring& path) {
    // FILE_SHARE_DELETE too: a writer publishes state files by renaming over them, and
    // a reader that held the file without that share mode would make the write fail.
    HANDLE h = CreateFileW(path.c_str(), GENERIC_READ,
                            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, nullptr,
                            OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (h == INVALID_HANDLE_VALUE) return {};
    std::string data;
    char buf[4096];
    DWORD got = 0;
    while (ReadFile(h, buf, sizeof(buf), &got, nullptr) && got) data.append(buf, got);
    CloseHandle(h);
    int need = MultiByteToWideChar(CP_UTF8, 0, data.c_str(), (int)data.size(), nullptr, 0);
    std::wstring out(need, L'\0');
    MultiByteToWideChar(CP_UTF8, 0, data.c_str(), (int)data.size(), out.data(), need);
    return out;
}

// Reads only the tail of a text file. The window shows the last log line, and
// rereading a growing guard.log in full every refresh was pure I/O.
std::wstring read_text_tail(const std::wstring& path, DWORD max_bytes) {
    HANDLE h = CreateFileW(path.c_str(), GENERIC_READ,
                            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, nullptr,
                            OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (h == INVALID_HANDLE_VALUE) return {};
    LARGE_INTEGER size = {};
    if (!GetFileSizeEx(h, &size)) {
        CloseHandle(h);
        return {};
    }
    LONGLONG start = size.QuadPart > max_bytes ? size.QuadPart - max_bytes : 0;
    LARGE_INTEGER offset = {};
    offset.QuadPart = start;
    if (!SetFilePointerEx(h, offset, nullptr, FILE_BEGIN)) {
        CloseHandle(h);
        return {};
    }
    std::string data;
    if (size.QuadPart > start) data.reserve((size_t)(size.QuadPart - start));
    char buf[4096];
    DWORD got = 0;
    while (ReadFile(h, buf, sizeof(buf), &got, nullptr) && got) data.append(buf, got);
    CloseHandle(h);
    int need = MultiByteToWideChar(CP_UTF8, 0, data.c_str(), (int)data.size(), nullptr, 0);
    std::wstring out(need, L'\0');
    MultiByteToWideChar(CP_UTF8, 0, data.c_str(), (int)data.size(), out.data(), need);
    // A byte offset can land inside a UTF-8 sequence; the first partial line is
    // not a line we want to show, so start at the first newline in the tail.
    if (start > 0) {
        const size_t nl = out.find(L'\n');
        out.erase(0, nl == std::wstring::npos ? out.size() : nl + 1);
    }
    return out;
}

long long file_modified_seconds(const std::wstring& path) {
    WIN32_FILE_ATTRIBUTE_DATA fad = {};
    if (!GetFileAttributesExW(path.c_str(), GetFileExInfoStandard, &fad)) return 0;
    ULARGE_INTEGER stamp = {};
    stamp.LowPart = fad.ftLastWriteTime.dwLowDateTime;
    stamp.HighPart = fad.ftLastWriteTime.dwHighDateTime;
    return (long long)(stamp.QuadPart / 10000000ULL) - 11644473600LL;
}

// The last complete line of a log tail. A trailing line without its newline may
// still be in flight from the writer, so it is not shown as the last event.
std::wstring last_complete_line(const std::wstring& text) {
    const size_t end = text.find_last_of(L'\n');
    if (end == std::wstring::npos) return {};
    const size_t begin = end == 0 ? std::wstring::npos : text.find_last_of(L'\n', end - 1);
    const size_t from = begin == std::wstring::npos ? 0 : begin + 1;
    std::wstring line = text.substr(from, end - from);
    while (!line.empty() && line.back() == L'\r') line.pop_back();
    return line;
}

bool write_text(const std::wstring& path, const std::wstring& text) {
    // Temp file + atomic replace so readers never observe a truncated state file.
    return ug_write_file_text(path, text);
}

static const wchar_t* k_blocked_tasks_leaf = L"blocked_tasks.ini";

blocked_tasks load_blocked_tasks() {
    blocked_tasks ledger;
    const std::wstring text = read_text(data_path(k_blocked_tasks_leaf));
    if (text.empty()) return ledger;
    ledger.present = true;
    for (const auto& line : ug_split_lines(text)) {
        if (line.rfind(L"task=", 0) != 0) continue;
        const size_t eq = line.find(L'=', 5);
        if (eq == std::wstring::npos) continue;
        blocked_task entry;
        entry.name = line.substr(5, eq - 5);
        if (entry.name.empty() || !ug_is_safe_task_name(entry.name.c_str())) continue;
        ug_parse_seconds(line.substr(eq + 1), entry.since);
        bool duplicate = false;
        for (const auto& known : ledger.entries) {
            if (known.name == entry.name) { duplicate = true; break; }
        }
        if (!duplicate) ledger.entries.push_back(entry);
    }
    return ledger;
}

bool save_blocked_tasks(const blocked_tasks& ledger) {
    std::wstring text = L"# UpdateGate blocked-task ledger - tasks this gate disabled and has not restored\r\n";
    for (const auto& entry : ledger.entries) {
        text += L"task=" + entry.name + L"=" + std::to_wstring(entry.since) + L"\r\n";
    }
    // One atomic replace, same rule as every other state file: readers either see
    // the previous ledger or the next one, never a truncated one.
    return write_text(data_path(k_blocked_tasks_leaf), text);
}

// The app writes the ledger while blocking and the guard writes it when its
// enforcement pass changes a task, so two processes can race. This file lock makes
// the read-modify-write single-writer; readers take no lock and rely on the atomic
// replace. Failure to lock is not fatal: the worst case is a lost entry, which the
// snapshot and the tracked-folder rule still cover.
class ledger_lock {
public:
    ledger_lock()
        : handle_(CreateFileW(data_path(L"blocked_tasks.lock").c_str(), GENERIC_READ | GENERIC_WRITE, 0,
                              nullptr, OPEN_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr)) {}
    ~ledger_lock() {
        if (handle_ != INVALID_HANDLE_VALUE) CloseHandle(handle_);
    }
    ledger_lock(const ledger_lock&) = delete;
    ledger_lock& operator=(const ledger_lock&) = delete;

private:
    HANDLE handle_;
};

bool ledger_note_disabled(const std::vector<std::wstring>& names) {
    if (names.empty()) return true;
    ledger_lock lock;
    blocked_tasks ledger = load_blocked_tasks();
    const long long now = ug_now_seconds();
    bool changed = false;
    for (const auto& name : names) {
        if (!ug_is_safe_task_name(name.c_str())) continue;
        bool known = false;
        for (const auto& entry : ledger.entries) {
            if (entry.name == name) { known = true; break; }
        }
        if (!known) {
            ledger.entries.push_back({name, now});
            changed = true;
        }
    }
    if (!changed) return true;
    return save_blocked_tasks(ledger);
}

// Removes the entries that were restored in this pass. A failed enable keeps its
// entry, so the next restore retries it and the ledger keeps naming what is still
// blocked.
bool ledger_forget_many(const std::vector<std::wstring>& names) {
    if (names.empty()) return true;
    ledger_lock lock;
    blocked_tasks ledger = load_blocked_tasks();
    if (!ledger.present) return true;
    std::vector<blocked_task> kept;
    bool changed = false;
    for (const auto& entry : ledger.entries) {
        bool restored = false;
        for (const auto& name : names) {
            if (entry.name == name) { restored = true; break; }
        }
        if (restored) {
            changed = true;
        } else {
            kept.push_back(entry);
        }
    }
    if (!changed) return true;
    ledger.entries.swap(kept);
    return save_blocked_tasks(ledger);
}


const wchar_t* mode_text(gate_mode mode) {
    return mode == gate_mode::blocked ? L"blocked" : mode == gate_mode::partial ? L"partial" : L"allowed";
}

gate_mode read_mode() {
    std::wstring text = read_text(data_path(L"state.ini"));
    if (text.find(L"Mode=blocked") != std::wstring::npos) return gate_mode::blocked;
    if (text.find(L"Mode=partial") != std::wstring::npos) return gate_mode::partial;
    return gate_mode::allowed;
}

std::vector<std::wstring> read_mode_reasons() {
    std::vector<std::wstring> reasons;
    std::wstring text = read_text(data_path(L"state.ini"));
    size_t pos = 0;
    while (pos < text.size()) {
        size_t eol = text.find(L'\n', pos);
        if (eol == std::wstring::npos) eol = text.size();
        std::wstring line = text.substr(pos, eol - pos);
        pos = eol + 1;
        while (!line.empty() && line.back() == L'\r') line.pop_back();
        if (line.rfind(L"Reason=", 0) == 0) reasons.push_back(line.substr(7));
    }
    return reasons;
}

// The guard keeps enforcing while the gate is blocked or only partly blocked.
bool mode_blocked() {
    gate_mode mode = read_mode();
    return mode == gate_mode::blocked || mode == gate_mode::partial;
}

bool write_mode(gate_mode mode, const std::vector<std::wstring>& reasons) {
    if (!ensure_data_dir()) return false;
    std::wstring text = std::wstring(L"Mode=") + mode_text(mode) + L"\r\n";
    for (const auto& reason : reasons) text += L"Reason=" + reason + L"\r\n";
    return write_text(data_path(L"state.ini"), text);
}

status_file read_status_file() {
    status_file sf;
    const std::wstring path = data_path(L"status.ini");
    const std::wstring text = read_text(path);
    if (text.empty()) return sf;
    sf.present = true;
    sf.modified_at = file_modified_seconds(path);
    long long disabled = -1;
    long long total = -1;
    for (const auto& line : ug_split_lines(text)) {
        const size_t eq = line.find(L'=');
        if (eq == std::wstring::npos) continue;
        const std::wstring key = line.substr(0, eq);
        const std::wstring value = line.substr(eq + 1);
        long long number = 0;
        if (key == L"tasks_disabled" && ug_parse_seconds(value, number)) disabled = number;
        else if (key == L"tasks_total" && ug_parse_seconds(value, number)) total = number;
        else if (key == L"tasks_measured_at" && ug_parse_seconds(value, number)) sf.counters.measured_at = number;
        else if (key == L"tasks_stale") sf.counters.stale = value != L"0";
        else if (key == L"medic_protected") sf.medic_protected = value == L"1";
        else if (key == L"mode") {
            // The measured mode. A file written by 1.2.2 or older carries the intent
            // here; mode_known stays false for anything this parser does not know, so
            // a reader can tell "measured partial" from "no measurement published".
            if (value == L"blocked") { sf.mode = gate_mode::blocked; sf.mode_known = true; }
            else if (value == L"partial") { sf.mode = gate_mode::partial; sf.mode_known = true; }
            else if (value == L"allowed") { sf.mode = gate_mode::allowed; sf.mode_known = true; }
        }
        else if (key == L"mode_item" && !value.empty()) sf.mode_items.push_back(value);
        else if (key == L"mode_reason" && !value.empty()) sf.mode_reasons.push_back(value);
        else if (key == L"alert") sf.alert = value == L"1";
        else if (key == L"alert_since" && ug_parse_seconds(value, number)) sf.alert_since = number;
        else if (key == L"alert_item" && !value.empty()) sf.alert_items.push_back(value);
        else if (key == L"svc") {
            const size_t second = value.find(L'=');
            if (second == std::wstring::npos) continue;
            const std::wstring name = value.substr(0, second);
            long long start = 0;
            if (!ug_parse_seconds(value.substr(second + 1), start) || start > SERVICE_DISABLED) continue;
            for (int i = 0; i < 3; i++) {
                if (name == k_gated_services[i]) {
                    sf.starts[i] = (DWORD)start;
                    sf.starts_known[i] = true;
                }
            }
        }
    }
    if (disabled >= 0 && total >= 0 && sf.counters.measured_at > 0) {
        sf.counters.present = true;
        sf.counters.disabled = (int)disabled;
        sf.counters.total = (int)total;
    }
    return sf;
}

published_counters read_published_counters() {
    return read_status_file().counters;
}

bool snapshot_complete(const snapshot& s) {
    for (const wchar_t* name : k_gated_services) {
        bool found = false;
        for (const auto& [svc_name, start] : s.services) {
            if (svc_name == name && start <= SERVICE_DISABLED) { found = true; break; }
        }
        if (!found) return false;
    }
    return true;
}

snapshot load_snapshot_file(const wchar_t* leaf) {
    snapshot s;
    std::wstring text = read_text(data_path(leaf));
    if (text.empty()) return s;
    size_t pos = 0;
    while (pos < text.size()) {
        size_t eol = text.find(L'\n', pos);
        if (eol == std::wstring::npos) eol = text.size();
        std::wstring line = text.substr(pos, eol - pos);
        pos = eol + 1;
        while (!line.empty() && (line.back() == L'\r')) line.pop_back();
        if (line.rfind(L"svc=", 0) == 0) {
            size_t eq = line.find(L'=', 4);
            if (eq != std::wstring::npos) s.services.push_back({line.substr(4, eq - 4), (DWORD)_wtoi(line.c_str() + eq + 1)});
        } else if (line.rfind(L"task=", 0) == 0) {
            size_t eq = line.find(L'=', 5);
            if (eq != std::wstring::npos) s.tasks.push_back({line.substr(5, eq - 5), line.substr(eq + 1)});
        } else if (line.rfind(L"reg_noautoupdate=", 0) == 0) {
            std::wstring v = line.substr(17);
            s.no_auto_update.exists = v.rfind(L"absent", 0) != 0;
            s.no_auto_update.value = (DWORD)_wtoi(v.c_str());
            s.policies_recorded = true;
        } else if (line.rfind(L"reg_auoptions=", 0) == 0) {
            std::wstring v = line.substr(14);
            s.au_options.exists = v.rfind(L"absent", 0) != 0;
            s.au_options.value = (DWORD)_wtoi(v.c_str());
            s.policies_recorded = true;
        }
    }
    s.valid = snapshot_complete(s);
    return s;
}

snapshot load_snapshot(std::vector<std::wstring>* notes) {
    snapshot s = load_snapshot_file(L"snapshot.ini");
    if (s.valid) return s;
    snapshot backup = load_snapshot_file(L"snapshot.bak");
    if (backup.valid) {
        if (notes) notes->push_back(L"snapshot.ini missing or corrupt; recovered snapshot.bak");
        return backup;
    }
    return s;
}

bool save_snapshot(const snapshot& s) {
    std::wstring text = L"# UpdateGate snapshot - original state before the first block\r\n";
    for (const auto& [name, start] : s.services) {
        text += L"svc=" + name + L"=" + std::to_wstring(start) + L"\r\n";
    }
    for (const auto& [name, status] : s.tasks) {
        text += L"task=" + name + L"=" + status + L"\r\n";
    }
    // Only a snapshot that really carries policy values writes them back; a fresh
    // snapshot has policies_recorded == false and stays policy-free.
    if (s.policies_recorded || s.no_auto_update.exists || s.au_options.exists) {
        text += std::wstring(L"reg_noautoupdate=") +
                (s.no_auto_update.exists ? std::to_wstring(s.no_auto_update.value) : L"absent") + L"\r\n";
        text += std::wstring(L"reg_auoptions=") +
                (s.au_options.exists ? std::to_wstring(s.au_options.value) : L"absent") + L"\r\n";
    }
    // Keep the last known-good snapshot as a fallback, then replace atomically.
    snapshot current = load_snapshot_file(L"snapshot.ini");
    if (current.valid) CopyFileW(data_path(L"snapshot.ini").c_str(), data_path(L"snapshot.bak").c_str(), FALSE);
    return write_text(data_path(L"snapshot.ini"), text);
}

snapshot take_snapshot() {
    snapshot s;
    for (const wchar_t* name : k_gated_services) {
        DWORD start = 0;
        if (service_start_type(name, start)) s.services.push_back({name, start});
    }
    for (const auto& t : hx_enumerate_tasks()) s.tasks.push_back({t.name, t.status});
    // No policy values: this version writes none, so recording them here would make
    // --allow claim it restored something it never changed.
    s.valid = true;
    return s;
}
