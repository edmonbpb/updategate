// language: C++, file: restore_handshake.h, target: Windows 10/11 x64, MSVC
// Bounded, authenticated restore handshake between the elevated app (CLI or window)
// and the SYSTEM guard service.
//
// Why it exists: Windows keeps part of Windows Update out of reach of an
// administrator token. The tasks under \Microsoft\Windows\UpdateOrchestrator\ and
// \Microsoft\Windows\WaaSMedic\ refuse even schtasks /query as an administrator, and
// a launch-protected service (WaaSMedicSvc, LaunchProtected=2) refuses
// ChangeServiceConfig even for LocalSystem. Measured on 1.1.0: `--allow` as an
// administrator restored six InstallService tasks and then reported
// "mode unchanged - restore incomplete" because eight tasks answered access denied,
// while the guard service changed four of those same tasks on its next pass.
//
// The handshake turns that asymmetry into a supported path:
//   1. the elevated caller writes restore.req into the state folder, which only
//      SYSTEM and Administrators can write, carrying an id, the operation and an
//      expiry;
//   2. it wakes the guard with a user-defined service control and then polls
//      restore.ack until a timeout;
//   3. the guard re-checks that the folder and the file are administrator-only,
//      that the request is fresh and well formed, performs the restore as SYSTEM,
//      writes the verdict and deletes the request;
//   4. the caller maps the verdict to an exit code and prints the guard's notes.
//
// Requests are single use and expire: a guard that starts an hour later will not
// act on an old file, and a request can never name an arbitrary command. The file
// format is plain UTF-8 key=value so it can be inspected with type/notepad.
#ifndef UG_RESTORE_HANDSHAKE_H
#define UG_RESTORE_HANDSHAKE_H

#include <windows.h>
#include <algorithm>
#include <string>
#include <vector>
#include <cstdio>
#include <ctime>
#include "aclcheck.h"

#define UG_REQUEST_FILE L"restore.req"
#define UG_ACK_FILE L"restore.ack"
#define UG_PROGRESS_FILE L"restore.progress"

inline constexpr long long UG_HANDSHAKE_TTL_S = 300;   // a request older than this is refused
inline constexpr long long UG_HANDSHAKE_SKEW_S = 60;   // tolerated clock skew on Created=
inline constexpr DWORD UG_HANDSHAKE_MAX_REQUEST_BYTES = 4096;
inline constexpr DWORD UG_HANDSHAKE_MAX_ACK_BYTES = 16384;
inline constexpr DWORD UG_HANDSHAKE_MAX_PROGRESS_BYTES = 4096;
inline constexpr size_t UG_HANDSHAKE_MAX_NOTES = 32;
inline constexpr size_t UG_HANDSHAKE_MAX_NOTE_LEN = 240;

// How long --allow / --block wait for the guard's verdict. The transition is slow
// by nature: a protected schtasks change executed as SYSTEM takes tens of seconds,
// and the slowest cycle measured on the reference machine took 273 s for a 23-task
// block (102 s for the matching allow). 600 s is more than twice that worst case.
// The wait is not silent - the guard publishes restore.progress while it works and
// the caller prints it - and --wait=<seconds> overrides the budget on a slower
// machine. The request itself still expires after UG_HANDSHAKE_TTL_S, because that
// bounds when the guard may start, not how long the work may take.
inline constexpr long long UG_WAIT_DEFAULT_S = 600;
inline constexpr long long UG_WAIT_MIN_S = 10;
inline constexpr long long UG_WAIT_MAX_S = 3600;

// Exit codes of --allow / --block. 0 and 1 keep their 1.1.0 meaning.
inline constexpr int UG_EXIT_OK = 0;
inline constexpr int UG_EXIT_INCOMPLETE = 1;
inline constexpr int UG_EXIT_NO_VERDICT = 3;  // the wait ended with no verdict; work may still be running
inline constexpr int UG_EXIT_REFUSED = 4;     // the request was refused, expired or could not be formed
// --block refused because Windows is servicing or waiting to finish an update.
// Stopping the update services in that window can break the install.
inline constexpr int UG_EXIT_UPDATE_IN_PROGRESS = 6;

enum ug_request_state : int {
    UG_REQUEST_NONE = 0,  // nothing pending
    UG_REQUEST_VALID,     // well formed, fresh and administrator-only
    UG_REQUEST_REJECTED,  // present but must not be honoured
};

struct ug_restore_request {
    std::wstring id;
    bool allow = true;
    // --block --force: block even though Windows reports an update pending or in
    // progress. A guard from 1.1.x ignores this key and blocks regardless, which is
    // why the calling app also checks before it writes a request.
    bool force = false;
    long long created = 0;
    long long expires = 0;
};

struct ug_restore_ack {
    std::wstring id;
    std::wstring status;  // ok | partial | failed | expired | rejected
    std::wstring mode;    // allowed | blocked | partial | unchanged
    std::vector<std::wstring> notes;
    long long finished = 0;
};

// Written by the guard while a request runs, read by the caller only to show that
// the transition is alive. It never decides an exit code: only the verdict does.
// The guard is the single writer, in the same administrator-only folder as the
// request and the verdict.
struct ug_restore_progress {
    std::wstring id;
    bool allow = true;
    std::wstring phase;   // accepted | applying | finishing
    int steps = 0;        // lines the guard has recorded for this transition
    std::wstring detail;  // the last recorded line, for display only
    long long started = 0;
    long long updated = 0;
};

inline long long ug_now_seconds() {
    return static_cast<long long>(time(nullptr));
}

// The id only has to separate this call's verdict from an earlier one; the state
// folder ACL is the authentication, so no cryptographic randomness is needed.
inline std::wstring ug_new_request_id() {
    static unsigned long counter = 0;
    FILETIME ft = {};
    GetSystemTimeAsFileTime(&ft);
    wchar_t buf[64];
    swprintf_s(buf, L"%08lx%08lx%08lx%08lx%04lx", static_cast<unsigned long>(GetCurrentProcessId()),
               static_cast<unsigned long>(GetTickCount64()),
               static_cast<unsigned long>(ft.dwHighDateTime),
               static_cast<unsigned long>(ft.dwLowDateTime), counter++);
    return buf;
}

inline std::string ug_wide_to_utf8(const std::wstring& text) {
    if (text.empty()) return {};
    const int need = WideCharToMultiByte(CP_UTF8, 0, text.c_str(), static_cast<int>(text.size()), nullptr, 0,
                                         nullptr, nullptr);
    if (need <= 0) return {};
    std::string out(static_cast<size_t>(need), '\0');
    WideCharToMultiByte(CP_UTF8, 0, text.c_str(), static_cast<int>(text.size()), out.data(), need, nullptr, nullptr);
    return out;
}

inline std::wstring ug_utf8_to_wide(const std::string& data) {
    if (data.empty()) return {};
    const int need = MultiByteToWideChar(CP_UTF8, 0, data.c_str(), static_cast<int>(data.size()), nullptr, 0);
    if (need <= 0) return {};
    std::wstring out(static_cast<size_t>(need), L'\0');
    MultiByteToWideChar(CP_UTF8, 0, data.c_str(), static_cast<int>(data.size()), out.data(), need);
    return out;
}

inline std::vector<std::wstring> ug_split_lines(const std::wstring& text) {
    std::vector<std::wstring> lines;
    size_t pos = 0;
    for (;;) {
        size_t eol = text.find(L'\n', pos);
        const bool last = eol == std::wstring::npos;
        if (last) eol = text.size();
        std::wstring line = text.substr(pos, eol - pos);
        while (!line.empty() && line.back() == L'\r') line.pop_back();
        if (!line.empty()) lines.push_back(line);
        if (last) break;
        pos = eol + 1;
    }
    return lines;
}

// Plain decimal seconds; no sign, no separators, no locale dependence.
inline bool ug_parse_seconds(const std::wstring& value, long long& out) {
    if (value.empty() || value.size() > 18) return false;
    long long v = 0;
    for (const wchar_t c : value) {
        if (c < L'0' || c > L'9') return false;
        v = v * 10 + static_cast<long long>(c - L'0');
    }
    out = v;
    return true;
}

inline std::wstring ug_request_text(const ug_restore_request& req) {
    std::wstring text = L"Request=";
    text += req.allow ? L"allow" : L"block";
    text += L"\r\nId=" + req.id;
    text += L"\r\nCreated=" + std::to_wstring(req.created);
    text += L"\r\nExpires=" + std::to_wstring(req.expires);
    if (req.force) text += L"\r\nForce=1";
    text += L"\r\n";
    return text;
}

inline bool ug_parse_request(const std::wstring& text, ug_restore_request& req, std::wstring& why) {
    req.force = false;  // a reused struct must not keep a Force from the previous parse
    std::wstring op;
    bool have_id = false;
    bool have_created = false;
    bool have_expires = false;
    for (const auto& line : ug_split_lines(text)) {
        const size_t eq = line.find(L'=');
        if (eq == std::wstring::npos) {
            why = L"a request line has no '=': " + line;
            return false;
        }
        const std::wstring key = line.substr(0, eq);
        const std::wstring value = line.substr(eq + 1);
        if (key == L"Request") {
            op = value;
        } else if (key == L"Id") {
            req.id = value;
            have_id = true;
        } else if (key == L"Created") {
            have_created = ug_parse_seconds(value, req.created);
        } else if (key == L"Expires") {
            have_expires = ug_parse_seconds(value, req.expires);
        } else if (key == L"Force") {
            req.force = value == L"1";
        }
        // Unknown keys are ignored so a newer writer cannot break an older guard.
    }
    if (!have_id || req.id.empty()) {
        why = L"the request has no Id";
        return false;
    }
    if (req.id.size() > 40) {
        why = L"the request Id is too long";
        return false;
    }
    for (const wchar_t c : req.id) {
        const bool ok = (c >= L'0' && c <= L'9') || (c >= L'a' && c <= L'f') || (c >= L'A' && c <= L'F');
        if (!ok) {
            why = L"the request Id has an unexpected character";
            return false;
        }
    }
    if (op != L"allow" && op != L"block") {
        why = L"the request does not ask for allow or block";
        return false;
    }
    req.allow = op == L"allow";
    if (!have_created || !have_expires) {
        why = L"the request has no usable Created or Expires";
        return false;
    }
    if (req.expires <= req.created) {
        why = L"the request expires before it was created";
        return false;
    }
    if (req.expires - req.created > UG_HANDSHAKE_TTL_S) {
        why = L"the request asks for more than the allowed lifetime";
        return false;
    }
    return true;
}

// The decision the guard makes, with the ACL facts passed in so the predicate can
// be exercised without an elevated token.
inline ug_request_state ug_check_request(const std::wstring& text, bool dir_locked, bool file_admin_only,
                                        long long now, ug_restore_request& req, std::wstring& why) {
    if (text.empty()) {
        why = L"the request file is empty";
        return UG_REQUEST_REJECTED;
    }
    if (!ug_parse_request(text, req, why)) return UG_REQUEST_REJECTED;
    if (!dir_locked) {
        why = L"the state folder is not locked to SYSTEM and Administrators";
        return UG_REQUEST_REJECTED;
    }
    if (!file_admin_only) {
        why = L"the request file can be written by an untrusted principal";
        return UG_REQUEST_REJECTED;
    }
    if (req.created > now + UG_HANDSHAKE_SKEW_S) {
        why = L"the request is dated in the future";
        return UG_REQUEST_REJECTED;
    }
    if (now > req.expires) {
        why = L"the request expired";
        return UG_REQUEST_REJECTED;
    }
    return UG_REQUEST_VALID;
}

inline std::wstring ug_ack_text(const ug_restore_ack& ack) {
    std::wstring text = L"Id=" + ack.id;
    text += L"\r\nStatus=" + ack.status;
    text += L"\r\nMode=" + ack.mode;
    text += L"\r\nFinished=" + std::to_wstring(ack.finished);
    size_t count = 0;
    for (auto note : ack.notes) {
        if (count++ >= UG_HANDSHAKE_MAX_NOTES) break;
        note.erase(std::remove(note.begin(), note.end(), L'\r'), note.end());
        note.erase(std::remove(note.begin(), note.end(), L'\n'), note.end());
        if (note.size() > UG_HANDSHAKE_MAX_NOTE_LEN) note.resize(UG_HANDSHAKE_MAX_NOTE_LEN);
        text += L"\r\nNote=" + note;
    }
    text += L"\r\n";
    return text;
}

inline bool ug_parse_ack(const std::wstring& text, ug_restore_ack& ack, std::wstring& why) {
    ack = ug_restore_ack();
    bool have_finished = false;
    for (const auto& line : ug_split_lines(text)) {
        const size_t eq = line.find(L'=');
        if (eq == std::wstring::npos) continue;
        const std::wstring key = line.substr(0, eq);
        const std::wstring value = line.substr(eq + 1);
        if (key == L"Id") {
            ack.id = value;
        } else if (key == L"Status") {
            ack.status = value;
        } else if (key == L"Mode") {
            ack.mode = value;
        } else if (key == L"Finished") {
            have_finished = ug_parse_seconds(value, ack.finished);
        } else if (key == L"Note") {
            if (ack.notes.size() < UG_HANDSHAKE_MAX_NOTES) ack.notes.push_back(value);
        }
    }
    if (ack.id.empty() || ack.status.empty() || !have_finished) {
        why = L"the verdict is incomplete";
        return false;
    }
    if (ack.status != L"ok" && ack.status != L"partial" && ack.status != L"failed" &&
        ack.status != L"expired" && ack.status != L"rejected") {
        why = L"the verdict has an unknown status: " + ack.status;
        return false;
    }
    return true;
}

inline int ug_ack_exit_code(const ug_restore_ack& ack) {
    if (ack.status == L"ok") return UG_EXIT_OK;
    if (ack.status == L"expired" || ack.status == L"rejected") return UG_EXIT_REFUSED;
    return UG_EXIT_INCOMPLETE;
}

// A progress entry is a convenience for the caller, so it is written and read
// tolerantly: an entry the reader cannot use is ignored, never treated as a
// verdict. The guard still writes it atomically, so no reader sees half a line.
inline std::wstring ug_progress_text(const ug_restore_progress& p) {
    std::wstring text = L"Op=";
    text += p.allow ? L"allow" : L"block";
    text += L"\r\nId=" + p.id;
    text += L"\r\nPhase=" + p.phase;
    text += L"\r\nSteps=" + std::to_wstring(p.steps);
    text += L"\r\nStarted=" + std::to_wstring(p.started);
    text += L"\r\nUpdated=" + std::to_wstring(p.updated);
    std::wstring detail = p.detail;
    detail.erase(std::remove(detail.begin(), detail.end(), L'\r'), detail.end());
    detail.erase(std::remove(detail.begin(), detail.end(), L'\n'), detail.end());
    if (detail.size() > UG_HANDSHAKE_MAX_NOTE_LEN) detail.resize(UG_HANDSHAKE_MAX_NOTE_LEN);
    if (!detail.empty()) text += L"\r\nDetail=" + detail;
    text += L"\r\n";
    return text;
}

inline bool ug_parse_progress(const std::wstring& text, ug_restore_progress& p, std::wstring& why) {
    p = ug_restore_progress();
    std::wstring op;
    long long steps = 0;
    bool have_steps = false;
    bool have_started = false;
    bool have_updated = false;
    for (const auto& line : ug_split_lines(text)) {
        const size_t eq = line.find(L'=');
        if (eq == std::wstring::npos) continue;
        const std::wstring key = line.substr(0, eq);
        const std::wstring value = line.substr(eq + 1);
        if (key == L"Op") {
            op = value;
        } else if (key == L"Id") {
            p.id = value;
        } else if (key == L"Phase") {
            p.phase = value;
        } else if (key == L"Steps") {
            have_steps = ug_parse_seconds(value, steps);
        } else if (key == L"Detail") {
            p.detail = value;
        } else if (key == L"Started") {
            have_started = ug_parse_seconds(value, p.started);
        } else if (key == L"Updated") {
            have_updated = ug_parse_seconds(value, p.updated);
        }
    }
    if (p.id.empty() || p.id.size() > 40) {
        why = L"the progress entry has no usable Id";
        return false;
    }
    for (const wchar_t c : p.id) {
        const bool ok = (c >= L'0' && c <= L'9') || (c >= L'a' && c <= L'f') || (c >= L'A' && c <= L'F');
        if (!ok) {
            why = L"the progress entry Id has an unexpected character";
            return false;
        }
    }
    if (op != L"allow" && op != L"block") {
        why = L"the progress entry does not name allow or block";
        return false;
    }
    if (p.phase != L"accepted" && p.phase != L"applying" && p.phase != L"finishing") {
        why = L"the progress entry has an unknown phase";
        return false;
    }
    if (!have_steps || steps < 0 || steps > 100000) {
        why = L"the progress entry has no usable step count";
        return false;
    }
    if (!have_started || !have_updated || p.updated < p.started) {
        why = L"the progress entry has no usable timestamps";
        return false;
    }
    p.allow = op == L"allow";
    p.steps = static_cast<int>(steps);
    if (p.detail.size() > UG_HANDSHAKE_MAX_NOTE_LEN) p.detail.resize(UG_HANDSHAKE_MAX_NOTE_LEN);
    return true;
}

// ---------------------------------------------------------------- file access

// Reads a small file, refusing anything bigger than max_bytes.
inline bool ug_read_file_text(const std::wstring& path, DWORD max_bytes, std::wstring& text, std::wstring& why) {
    // FILE_SHARE_DELETE too: the writer replaces the file by renaming, and a reader
    // that keeps it open without that share mode would make the verdict write fail.
    HANDLE h = CreateFileW(path.c_str(), GENERIC_READ,
                           FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, nullptr, OPEN_EXISTING,
                           FILE_ATTRIBUTE_NORMAL, nullptr);
    if (h == INVALID_HANDLE_VALUE) {
        why = L"cannot open " + path + L" (error " + std::to_wstring(GetLastError()) + L")";
        return false;
    }
    LARGE_INTEGER size = {};
    if (!GetFileSizeEx(h, &size) || size.QuadPart > static_cast<LONGLONG>(max_bytes)) {
        CloseHandle(h);
        why = path + L" is larger than the limit";
        return false;
    }
    std::string data;
    char buf[1024];
    DWORD got = 0;
    while (ReadFile(h, buf, sizeof(buf), &got, nullptr) && got) data.append(buf, got);
    CloseHandle(h);
    if (data.size() > max_bytes) {
        why = path + L" grew while it was read";
        return false;
    }
    text = ug_utf8_to_wide(data);
    return true;
}

// Atomic replace: temp file in the same folder, flush, then MoveFileEx. Readers
// never see a half-written file (the rule 1.1.0 uses for state.ini).
inline bool ug_write_file_text(const std::wstring& path, const std::wstring& text, std::wstring* why = nullptr) {
    const std::wstring temp = path + L"." + std::to_wstring(GetCurrentProcessId()) + L".tmp";
    HANDLE h = CreateFileW(temp.c_str(), GENERIC_WRITE, 0, nullptr, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (h == INVALID_HANDLE_VALUE) {
        if (why) *why = L"cannot create " + temp + L" (error " + std::to_wstring(GetLastError()) + L")";
        return false;
    }
    const std::string data = ug_wide_to_utf8(text);
    DWORD wrote = 0;
    BOOL ok = WriteFile(h, data.data(), static_cast<DWORD>(data.size()), &wrote, nullptr);
    if (ok) ok = FlushFileBuffers(h);
    CloseHandle(h);
    if (!ok) {
        DeleteFileW(temp.c_str());
        if (why) *why = L"writing " + temp + L" failed";
        return false;
    }
    if (!MoveFileExW(temp.c_str(), path.c_str(), MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH)) {
        DeleteFileW(temp.c_str());
        if (why) *why = L"replacing " + path + L" failed (error " + std::to_wstring(GetLastError()) + L")";
        return false;
    }
    return true;
}

// True when the file is not a reparse point, its owner is SYSTEM, Administrators
// or TrustedInstaller, and its DACL grants no write-class right to anybody else.
inline bool ug_file_is_admin_only(const std::wstring& path, std::wstring& why) {
    const DWORD attrs = GetFileAttributesW(path.c_str());
    if (attrs == INVALID_FILE_ATTRIBUTES) {
        why = L"cannot stat " + path;
        return false;
    }
    if ((attrs & FILE_ATTRIBUTE_REPARSE_POINT) != 0) {
        why = path + L" is a reparse point";
        return false;
    }
    PACL dacl = nullptr;
    PSID owner = nullptr;
    PSECURITY_DESCRIPTOR sd = nullptr;
    if (GetNamedSecurityInfoW(const_cast<LPWSTR>(path.c_str()), SE_FILE_OBJECT,
                              DACL_SECURITY_INFORMATION | OWNER_SECURITY_INFORMATION, &owner, nullptr, &dacl,
                              nullptr, &sd) != ERROR_SUCCESS) {
        why = L"the security of " + path + L" cannot be read";
        return false;
    }
    const bool open_dacl = ug_dacl_has_untrusted_write(dacl);
    const bool trusted_owner = ug_sid_is_trusted(owner);
    if (sd) LocalFree(sd);
    if (open_dacl) {
        why = path + L" can be written by a principal other than SYSTEM or Administrators";
        return false;
    }
    if (!trusted_owner) {
        why = path + L" is owned by an untrusted principal";
        return false;
    }
    return true;
}

// ---------------------------------------------------------------- request / verdict

// Reads the raw request text. The ACL facts are decided by the caller: the guard
// knows the state folder and applies updategate.cpp's policy, and keeping them out
// of here is what makes ug_check_request testable without an elevated token.
inline bool ug_read_request_text(const std::wstring& dir, std::wstring& text, std::wstring& why) {
    return ug_read_file_text(dir + L"\\" + UG_REQUEST_FILE, UG_HANDSHAKE_MAX_REQUEST_BYTES, text, why);
}

// Deletes the request only when it is still the one this caller wrote, so a newer
// request written in the meantime is left for the guard.
inline bool ug_remove_request(const std::wstring& dir, const std::wstring& id) {
    const std::wstring path = dir + L"\\" + UG_REQUEST_FILE;
    std::wstring text;
    std::wstring why;
    ug_restore_request on_disk;
    if (!ug_read_file_text(path, UG_HANDSHAKE_MAX_REQUEST_BYTES, text, why)) return false;
    if (!ug_parse_request(text, on_disk, why)) return DeleteFileW(path.c_str()) != FALSE;
    if (on_disk.id != id) return false;
    return DeleteFileW(path.c_str()) != FALSE;
}

inline bool ug_write_ack(const std::wstring& dir, const ug_restore_ack& ack, std::wstring& why) {
    return ug_write_file_text(dir + L"\\" + UG_ACK_FILE, ug_ack_text(ack), &why);
}

inline bool ug_read_ack(const std::wstring& dir, ug_restore_ack& ack, std::wstring& why) {
    std::wstring text;
    if (!ug_read_file_text(dir + L"\\" + UG_ACK_FILE, UG_HANDSHAKE_MAX_ACK_BYTES, text, why)) return false;
    return ug_parse_ack(text, ack, why);
}

inline bool ug_write_progress(const std::wstring& dir, const ug_restore_progress& p, std::wstring* why = nullptr) {
    return ug_write_file_text(dir + L"\\" + UG_PROGRESS_FILE, ug_progress_text(p), why);
}

inline bool ug_read_progress(const std::wstring& dir, ug_restore_progress& p, std::wstring& why) {
    std::wstring text;
    if (!ug_read_file_text(dir + L"\\" + UG_PROGRESS_FILE, UG_HANDSHAKE_MAX_PROGRESS_BYTES, text, why))
        return false;
    return ug_parse_progress(text, p, why);
}

inline void ug_remove_progress(const std::wstring& dir) {
    DeleteFileW((dir + L"\\" + UG_PROGRESS_FILE).c_str());
}

// Called with the guard's latest progress entry while the caller waits. `elapsed_s`
// is how long the caller has waited, so the line reads as a live clock even when
// one step (a protected schtasks change) takes tens of seconds.
typedef void (*ug_progress_cb)(const ug_restore_progress& progress, long long elapsed_s, void* ctx);

// Polls for a verdict that belongs to this request. A verdict left over from an
// earlier request is ignored, so a stale file can never be mistaken for success.
// Progress is read at most once a second and reported when it changed or when
// report_ms has passed, so a caller can show a slow transition is alive.
inline bool ug_wait_for_ack_ex(const std::wstring& dir, const ug_restore_request& req, DWORD timeout_ms,
                               DWORD poll_ms, DWORD report_ms, ug_progress_cb cb, void* ctx,
                               ug_restore_ack& ack, std::wstring& why,
                               ug_restore_progress* last = nullptr) {
    const ULONGLONG started = GetTickCount64();
    long long reported_steps = -1;
    std::wstring reported_phase;
    ULONGLONG last_read = 0;
    ULONGLONG last_report = 0;
    for (;;) {
        std::wstring read_why;
        ug_restore_ack candidate;
        if (ug_read_ack(dir, candidate, read_why) && candidate.id == req.id) {
            ack = candidate;
            return true;
        }
        const ULONGLONG now = GetTickCount64();
        if ((cb || last) && now - last_read >= 1000) {
            last_read = now;
            ug_restore_progress progress;
            if (ug_read_progress(dir, progress, read_why) && progress.id == req.id) {
                if (last) *last = progress;
                const bool changed = progress.steps != reported_steps || progress.phase != reported_phase;
                if (cb && (changed || now - last_report >= report_ms)) {
                    reported_steps = progress.steps;
                    reported_phase = progress.phase;
                    last_report = now;
                    cb(progress, static_cast<long long>((now - started) / 1000), ctx);
                }
            }
        }
        if (now - started >= timeout_ms) {
            why = L"the guard service did not publish a verdict within the wait budget";
            return false;
        }
        Sleep(poll_ms);
    }
}

inline bool ug_wait_for_ack(const std::wstring& dir, const ug_restore_request& req, DWORD timeout_ms,
                            DWORD poll_ms, ug_restore_ack& ack, std::wstring& why) {
    return ug_wait_for_ack_ex(dir, req, timeout_ms, poll_ms, 0, nullptr, nullptr, ack, why);
}

#endif  // UG_RESTORE_HANDSHAKE_H
