// language: C++, file: updategate.cpp, target: Windows 10/11 x64, MSVC
// Two-button Windows Update gate with a resident watchdog service.
#include "aclcheck.h"
#include "autostart.h"
#include "restore_handshake.h"
#include "restore_converge.h"
#include "servicecfg.h"
#include "confirm.h"
#include "log_view.h"
#include "tray_click.h"
#include <windows.h>
#include <windowsx.h>
#include <shlobj.h>
#include <string>
#include <vector>
#include <map>
#include <cstdio>
#include <cstdlib>
#include <cwchar>
#include <cwctype>

#pragma comment(lib, "user32.lib")
#pragma comment(lib, "advapi32.lib")
#pragma comment(lib, "shell32.lib")
// The log viewer's edit control uses a real GDI font, not only GDI+ drawing.
#pragma comment(lib, "gdi32.lib")

#define APP_NAME L"UpdateGate"
#define GUARD_SERVICE L"UpdateGateGuard"

static SERVICE_STATUS_HANDLE g_svc_status = nullptr;
static SERVICE_STATUS g_svc_state = {};
static volatile bool g_svc_stop = false;
static HANDLE g_svc_event = nullptr;  // stop/shutdown
static HANDLE g_svc_wake = nullptr;   // user-defined restore wake-up
static std::wstring g_data_dir;
static std::wstring g_exe_path;

// Guard cadence: services and policies every k_enforce_interval_ms, the full task
// sweep every tenth pass, and a pending restore request is noticed within
// k_idle_poll_ms even when the wake control never arrives.
static const DWORD k_enforce_interval_ms = 30000;
static const DWORD k_idle_poll_ms = 2000;
// The window no longer re-queries the SCM and rereads the whole log every two
// seconds: it takes the last status.ini published by the guard (see
// read_status_file) and falls back to one SCM pass only when that file is stale.
static const DWORD k_ui_refresh_ms = 5000;
// status.ini is rewritten whenever its contents change, and the task measurement
// inside it changes every full guard pass (~5 minutes), so a file younger than
// this still describes the machine. Older than this, the window and --status
// measure instead of trusting it.
static const long long k_status_fresh_s = 600;

struct task_info { std::wstring name; std::wstring status; };

// What Windows reports about update work that is already under way. `pending` is an
// update staged and waiting for a reboot; `active` is servicing an update right now
// (staged packages, files queued for replacement, or a running update task). Both
// make stopping the update services unsafe, but only `active` pauses the guard's
// enforcement: a staged update is done installing and must not leave the gate open
// for as long as the machine stays un-rebooted.
struct update_activity {
    bool pending = false;
    bool active = false;
    std::vector<std::wstring> reasons;
};

#ifdef UPDATEGATE_HARNESS
// Test doubles, present only in a harness build. The shipped binary has none of
// these and always talks to the real SCM, Task Scheduler and registry.
static std::vector<task_info>* g_harness_tasks = nullptr;
static bool (*g_harness_task_apply)(const std::wstring&, bool) = nullptr;
static bool (*g_harness_task_exists)(const std::wstring&) = nullptr;
static bool (*g_harness_activity)(bool, update_activity&) = nullptr;
static DWORD g_harness_launch_level = 0;
static bool g_harness_launch_override = false;
static bool (*g_harness_service_apply)(const wchar_t*, DWORD) = nullptr;
static bool (*g_harness_start_service)(const wchar_t*) = nullptr;
static int g_harness_policy_writes = 0;
static int g_harness_policy_deletes = 0;
static bool g_harness_policy_ok = true;
#endif

// User-defined service control code the app sends after writing a restore request,
// so the guard picks it up immediately instead of at its next poll. The request
// file is still the only thing that authorises the work; this is just a doorbell,
// and a guard that ignores it still finds the request within k_idle_poll_ms.
#define UG_SVC_CONTROL_RESTORE 128

// How long an installed guard is given to reach SERVICE_RUNNING, and how often the
// caller prints the guard's progress. The verdict budget itself lives in
// restore_handshake.h (UG_WAIT_DEFAULT_S): a SYSTEM transition of the protected
// tasks takes minutes, not seconds.
static const DWORD k_guard_start_wait_ms = 8000;
static const DWORD k_progress_print_ms = 5000;
// The window cannot repaint while it waits for a verdict, so it keeps the short
// wait it always had; the command line waits the full budget and shows progress.
static const long long k_window_wait_s = 30;
// A command line this process cannot understand is not a request at all: it gets
// its own code, so it can never be mistaken for a verdict (0/1), a pending
// transition (3) or a refusal by the guard (4).
static const int k_exit_usage = 2;

// ---------------------------------------------------------------- utilities

static std::wstring data_path(const wchar_t* leaf) {
    return g_data_dir + L"\\" + leaf;
}

static bool ensure_data_dir() {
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

static std::wstring read_text(const std::wstring& path) {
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
static std::wstring read_text_tail(const std::wstring& path, DWORD max_bytes) {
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

static long long file_modified_seconds(const std::wstring& path) {
    WIN32_FILE_ATTRIBUTE_DATA fad = {};
    if (!GetFileAttributesExW(path.c_str(), GetFileExInfoStandard, &fad)) return 0;
    ULARGE_INTEGER stamp = {};
    stamp.LowPart = fad.ftLastWriteTime.dwLowDateTime;
    stamp.HighPart = fad.ftLastWriteTime.dwHighDateTime;
    return (long long)(stamp.QuadPart / 10000000ULL) - 11644473600LL;
}

// The last complete line of a log tail. A trailing line without its newline may
// still be in flight from the writer, so it is not shown as the last event.
static std::wstring last_complete_line(const std::wstring& text) {
    const size_t end = text.find_last_of(L'\n');
    if (end == std::wstring::npos) return {};
    const size_t begin = end == 0 ? std::wstring::npos : text.find_last_of(L'\n', end - 1);
    const size_t from = begin == std::wstring::npos ? 0 : begin + 1;
    std::wstring line = text.substr(from, end - from);
    while (!line.empty() && line.back() == L'\r') line.pop_back();
    return line;
}

static bool write_text(const std::wstring& path, const std::wstring& text) {
    // Temp file + atomic replace so readers never observe a truncated state file.
    return ug_write_file_text(path, text);
}

// ---------------------------------------------------------------- transition progress
//
// A transition of the protected tasks takes minutes, and the caller waits for a
// verdict the whole time, so silence is indistinguishable from a hang. While the
// guard works through a request it publishes restore.progress in the same
// administrator-only folder as the request: the guard is the only writer, the
// caller only reads it to print "still working" lines, and it never decides an
// exit code. Every line the operation records becomes one progress step, so the
// caller sees the actual work (a task disabled, a service stopped) instead of a
// budget silently expiring.
static ug_restore_progress g_progress;

static void progress_publish() {
    g_progress.updated = ug_now_seconds();
    // Progress is a courtesy: losing it must never stop the restore.
    ug_write_progress(g_data_dir, g_progress);
}

static void progress_begin(const std::wstring& id, bool allow) {
    g_progress = ug_restore_progress();
    g_progress.id = id;
    g_progress.allow = allow;
    g_progress.phase = L"accepted";
    g_progress.started = ug_now_seconds();
    g_progress.updated = g_progress.started;
    ug_write_progress(g_data_dir, g_progress);
}

static void progress_step(const std::wstring& detail) {
    if (g_progress.id.empty()) return;
    g_progress.phase = L"applying";
    g_progress.steps++;
    g_progress.detail = detail;
    progress_publish();
}

static void progress_phase(const std::wstring& phase) {
    if (g_progress.id.empty()) return;
    g_progress.phase = phase;
    progress_publish();
}

static void progress_end() {
    if (g_progress.id.empty()) return;
    ug_remove_progress(g_data_dir);
    g_progress = ug_restore_progress();
}

// "45s", "4m 33s": the waiting user reads seconds, not a raw count.
static std::wstring elapsed_text(long long seconds) {
    if (seconds < 0) seconds = 0;
    if (seconds < 60) return std::to_wstring(seconds) + L"s";
    return std::to_wstring(seconds / 60) + L"m " + std::to_wstring(seconds % 60) + L"s";
}

// --wait=<seconds>: whole seconds only, bounded so a typo cannot park a prompt for
// a day. Returns false for anything else, and the caller says what it accepts.
static bool parse_wait_seconds(const std::wstring& text, long long& out) {
    long long value = 0;
    if (!ug_parse_seconds(text, value)) return false;
    if (value < UG_WAIT_MIN_S || value > UG_WAIT_MAX_S) return false;
    out = value;
    return true;
}

// The --allow / --block command line, parsed outside wWinMain so the harness runs
// the same code the process does. A bad option is a request the command cannot
// form: it returns ok=false with the sentence to print, and the caller exits 4.
struct gate_args {
    bool allow = true;
    bool force = false;  // --block --force: block while Windows is servicing an update
    long long wait_s = UG_WAIT_DEFAULT_S;
    bool ok = true;
    std::wstring error;
};

static gate_args parse_gate_args(const std::vector<std::wstring>& args) {
    gate_args parsed;
    parsed.allow = args.empty() || args[0] == L"--allow";
    for (size_t i = 1; i < args.size(); ++i) {
        long long requested = 0;
        if (args[i].compare(0, 7, L"--wait=") == 0 && parse_wait_seconds(args[i].substr(7), requested)) {
            parsed.wait_s = requested;
            continue;
        }
        if (args[i] == L"--force") {
            parsed.force = true;
            continue;
        }
        parsed.ok = false;
        parsed.error = args[i].compare(0, 7, L"--wait=") == 0
                           ? L"--wait expects whole seconds from " + std::to_wstring(UG_WAIT_MIN_S) + L" to " +
                                 std::to_wstring(UG_WAIT_MAX_S) + L", for example --wait=900"
                           : L"unknown argument: " + args[i];
        return parsed;
    }
    return parsed;
}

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

static void log_line(const wchar_t* text) {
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

static const DWORD k_run_timeout_ms = 120000;
static const size_t k_run_output_cap = 4u << 20;

static void log_failure(const wchar_t* op, DWORD code) {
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
struct intervention {
    std::wstring kind;
    std::wstring target;
    int count = 0;
    std::wstring when;  // HH:MM:SS from the log prefix
};

static std::wstring intervention_line(const wchar_t* kind, const std::wstring& target, int count) {
    return std::wstring(L"intervention kind=") + kind + L" target=" + target + L" count=" +
           std::to_wstring(count);
}

static int count_interventions(const wchar_t* kind, const std::wstring& target) {
    const std::wstring needle = std::wstring(L"intervention kind=") + kind + L" target=" + target + L" ";
    int count = 0;
    for (const wchar_t* leaf : {L"guard.log", L"guard.log.1"}) {
        for (const auto& line : ug_split_lines(read_text(data_path(leaf)))) {
            if (line.find(needle) != std::wstring::npos) ++count;
        }
    }
    return count;
}

static void log_intervention(const wchar_t* kind, const std::wstring& target) {
    if (!ensure_data_dir()) return;
    const int count = count_interventions(kind, target) + 1;
    log_line(intervention_line(kind, target, count).c_str());
}

// Reads the newest line out of one log text. Kept separate from the file reads so
// the window can reuse the text it already loaded for its log tail.
static bool last_intervention_in(const std::wstring& text, intervention& out) {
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

static bool read_last_intervention(intervention& out) {
    if (last_intervention_in(read_text(data_path(L"guard.log")), out)) return true;
    return last_intervention_in(read_text(data_path(L"guard.log.1")), out);
}

static void drain_pipe(HANDLE rd, std::string& out, size_t& drained) {
    char buf[8192];
    for (;;) {
        DWORD avail = 0;
        if (!PeekNamedPipe(rd, nullptr, 0, nullptr, &avail, nullptr) || avail == 0) return;
        DWORD want = avail < sizeof(buf) ? avail : (DWORD)sizeof(buf);
        DWORD got = 0;
        if (!ReadFile(rd, buf, want, &got, nullptr) || got == 0) return;
        drained += got;
        if (out.size() < k_run_output_cap) out.append(buf, got);
        if (drained >= k_run_output_cap * 2) return;
    }
}

static bool run_capture(const std::wstring& command, std::string& out, DWORD* exit_code = nullptr) {
    if (exit_code) *exit_code = (DWORD)-1;
    SECURITY_ATTRIBUTES sa = {sizeof(sa), nullptr, TRUE};
    HANDLE rd = nullptr, wr = nullptr;
    if (!CreatePipe(&rd, &wr, &sa, 0)) return false;
    SetHandleInformation(rd, HANDLE_FLAG_INHERIT, 0);
    HANDLE job = CreateJobObjectW(nullptr, nullptr);
    if (job) {
        JOBOBJECT_EXTENDED_LIMIT_INFORMATION limits = {};
        limits.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
        if (!SetInformationJobObject(job, JobObjectExtendedLimitInformation, &limits, sizeof(limits))) {
            CloseHandle(job);
            job = nullptr;
        }
    }
    STARTUPINFOW si = {};
    si.cb = sizeof(si);
    si.dwFlags = STARTF_USESTDHANDLES | STARTF_USESHOWWINDOW;
    si.wShowWindow = SW_HIDE;
    si.hStdOutput = wr;
    si.hStdError = wr;
    si.hStdInput = nullptr;
    PROCESS_INFORMATION pi = {};
    std::wstring cmdline = command;
    BOOL ok = CreateProcessW(nullptr, cmdline.data(), nullptr, nullptr, TRUE,
                              CREATE_NO_WINDOW | CREATE_SUSPENDED, nullptr, nullptr, &si, &pi);
    CloseHandle(wr);
    if (!ok) {
        CloseHandle(rd);
        if (job) CloseHandle(job);
        return false;
    }
    if (job) AssignProcessToJobObject(job, pi.hProcess);
    ResumeThread(pi.hThread);
    CloseHandle(pi.hThread);

    std::string captured;
    size_t drained = 0;
    ULONGLONG started = GetTickCount64();
    bool exited = false;
    for (;;) {
        drain_pipe(rd, captured, drained);
        if (WaitForSingleObject(pi.hProcess, 25) == WAIT_OBJECT_0) { exited = true; break; }
        if (g_svc_stop || GetTickCount64() - started > k_run_timeout_ms) break;
    }
    if (!exited) {
        TerminateProcess(pi.hProcess, (UINT)-1);
        WaitForSingleObject(pi.hProcess, 5000);
    }
    drain_pipe(rd, captured, drained);
    DWORD code = (DWORD)-1;
    GetExitCodeProcess(pi.hProcess, &code);
    if (exit_code) *exit_code = exited ? code : (DWORD)-1;
    CloseHandle(pi.hProcess);
    if (job) CloseHandle(job);
    CloseHandle(rd);
    out.swap(captured);
    return exited;
}

static std::wstring ansi_to_wide(const std::string& s) {
    int need = MultiByteToWideChar(CP_OEMCP, 0, s.c_str(), (int)s.size(), nullptr, 0);
    std::wstring out(need, L'\0');
    MultiByteToWideChar(CP_OEMCP, 0, s.c_str(), (int)s.size(), out.data(), need);
    return out;
}

// ---------------------------------------------------------------- services

#ifdef UPDATEGATE_HARNESS
struct harness_service { std::wstring name; DWORD start; };
static std::vector<harness_service>* g_harness_services = nullptr;
#endif

static bool service_start_type(const wchar_t* name, DWORD& start_type) {
#ifdef UPDATEGATE_HARNESS
    if (g_harness_services) {
        for (const auto& svc : *g_harness_services) {
            if (svc.name == name) { start_type = svc.start; return true; }
        }
        return false;
    }
#endif
    SC_HANDLE scm = OpenSCManagerW(nullptr, nullptr, SC_MANAGER_CONNECT);
    if (!scm) return false;
    SC_HANDLE svc = OpenServiceW(scm, name, SERVICE_QUERY_CONFIG);
    bool ok = false;
    if (svc) {
        DWORD bytes = 0;
        QueryServiceConfigW(svc, nullptr, 0, &bytes);
        std::vector<BYTE> raw(bytes + sizeof(QUERY_SERVICE_CONFIGW));
        auto* cfg = reinterpret_cast<QUERY_SERVICE_CONFIGW*>(raw.data());
        if (QueryServiceConfigW(svc, cfg, (DWORD)raw.size(), &bytes)) {
            start_type = cfg->dwStartType;
            ok = true;
        }
        CloseServiceHandle(svc);
    }
    CloseServiceHandle(scm);
    return ok;
}

// One place for the launch-protection query, so a harness can present its own SCM
// world without reading the real one.
static DWORD launch_protected(const wchar_t* name) {
#ifdef UPDATEGATE_HARNESS
    if (g_harness_launch_override) return g_harness_launch_level;
#endif
    return ug_service_launch_protected(name);
}
static bool set_service_start(const wchar_t* name, DWORD start_type, DWORD* error = nullptr) {
    SC_HANDLE scm = OpenSCManagerW(nullptr, nullptr, SC_MANAGER_CONNECT);
    if (!scm) {
        if (error) *error = GetLastError();
        return false;
    }
    SC_HANDLE svc = OpenServiceW(scm, name, SERVICE_CHANGE_CONFIG | SERVICE_STOP | SERVICE_QUERY_STATUS);
    bool ok = false;
    if (!svc) {
        if (error) *error = GetLastError();
    } else {
        SERVICE_STATUS st = {};
        if (QueryServiceStatus(svc, &st) && st.dwCurrentState != SERVICE_STOPPED) {
            ControlService(svc, SERVICE_CONTROL_STOP, &st);
            for (int i = 0; i < 30; i++) {
                if (QueryServiceStatus(svc, &st) && st.dwCurrentState == SERVICE_STOPPED) break;
                Sleep(200);
            }
        }
        ok = ChangeServiceConfigW(svc, SERVICE_NO_CHANGE, start_type, SERVICE_NO_CHANGE, nullptr,
                                  nullptr, nullptr, nullptr, nullptr, nullptr, nullptr) != FALSE;
        if (!ok && error) *error = GetLastError();
        CloseServiceHandle(svc);
    }
    CloseServiceHandle(scm);
    return ok;
}


// Puts a service into the requested start type and verifies the result through the
// SCM. Names come from snapshot.ini when a snapshot is restored, so they are
// filtered before they reach the SCM.
static bool force_service_start(const wchar_t* name, DWORD start, DWORD* error = nullptr) {
    if (!ug_is_safe_service_name(name)) {
        if (error) *error = ERROR_INVALID_NAME;
        return false;
    }
    if (!set_service_start(name, start, error)) return false;
    DWORD actual = 0;
    if (!service_start_type(name, actual)) {
        if (error) *error = GetLastError();
        return false;
    }
    if (actual != start) {
        if (error) *error = ERROR_INVALID_DATA;
        return false;
    }
    return true;
}

static bool start_service(const wchar_t* name) {
    if (!ug_is_safe_service_name(name)) return false;
    SC_HANDLE scm = OpenSCManagerW(nullptr, nullptr, SC_MANAGER_CONNECT);
    if (!scm) return false;
    SC_HANDLE svc = OpenServiceW(scm, name, SERVICE_START);
    bool ok = false;
    if (svc) { ok = StartServiceW(svc, 0, nullptr) != FALSE; CloseServiceHandle(svc); }
    CloseServiceHandle(scm);
    return ok;
}

// The four wrappers below are the only places the engine changes the machine's
// service or task configuration, and a harness build can replace them. A shipped
// build calls straight through.
static bool hx_force_service_start(const wchar_t* name, DWORD start, DWORD* error = nullptr) {
#ifdef UPDATEGATE_HARNESS
    if (g_harness_service_apply) {
        const bool ok = g_harness_service_apply(name, start);
        if (!ok && error) *error = ERROR_ACCESS_DENIED;
        if (ok && g_harness_services) {
            for (auto& svc : *g_harness_services) {
                if (svc.name == name) svc.start = start;
            }
        }
        return ok;
    }
#endif
    return force_service_start(name, start, error);
}

static bool hx_start_service(const wchar_t* name) {
#ifdef UPDATEGATE_HARNESS
    if (g_harness_start_service) return g_harness_start_service(name);
#endif
    return start_service(name);
}

// What one restore attempt achieved for a gated service. A launch-protected
// service (WaaSMedicSvc on Windows 10/11) refuses ChangeServiceConfig with access
// denied even for LocalSystem, so a denial on a protected service is a documented
// limitation to report, not an unexplained failure. Writing the Start value into
// the registry behind the SCM would hide the change from QueryServiceConfig until
// a reboot, which is why that is not done here.
enum class service_restore : int { restored, protected_denied, refused, unverified };

static service_restore classify_service_restore(bool known, DWORD measured, DWORD requested, DWORD error,
                                                DWORD launch_level) {
    if (!known) return service_restore::unverified;
    if (measured == requested) return service_restore::restored;
    if (launch_level != 0 && error == ERROR_ACCESS_DENIED) return service_restore::protected_denied;
    return service_restore::refused;
}

// ---------------------------------------------------------------- tasks

// Folder prefixes that belong to Windows Update. schtasks reports one row per
// trigger, so the folder list is the only thing that decides coverage; the
// enumeration below counts every task name once.
static const wchar_t* const k_tracked_task_folders[] = {
    L"\\Microsoft\\Windows\\UpdateOrchestrator\\",
    L"\\Microsoft\\Windows\\WindowsUpdate\\",
    L"\\Microsoft\\Windows\\WaaSMedic\\",
    L"\\Microsoft\\Windows\\InstallService\\",
};

static bool is_tracked_task(const std::wstring& name) {
    for (const wchar_t* folder : k_tracked_task_folders) {
        if (name.rfind(folder, 0) == 0) return true;
    }
    return false;
}

static std::vector<task_info> enumerate_update_tasks() {
    std::string raw;
    std::vector<task_info> tasks;
    std::map<std::wstring, size_t> seen;
    if (!run_capture(L"schtasks.exe /query /fo csv /nh", raw)) return tasks;
    std::wstring text = ansi_to_wide(raw);
    size_t pos = 0;
    while (pos < text.size()) {
        size_t eol = text.find(L'\n', pos);
        if (eol == std::wstring::npos) eol = text.size();
        std::wstring line = text.substr(pos, eol - pos);
        pos = eol + 1;
        std::vector<std::wstring> fields;
        size_t p = 0;
        while (p < line.size()) {
            if (line[p] == L'"') {
                size_t q = line.find(L'"', p + 1);
                if (q == std::wstring::npos) break;
                fields.push_back(line.substr(p + 1, q - p - 1));
                p = q + 1;
            } else {
                p++;
            }
        }
        if (fields.size() < 3) continue;
        const std::wstring& nm = fields[0];
        if (!is_tracked_task(nm)) continue;
        auto found = seen.find(nm);
        if (found == seen.end()) {
            seen.emplace(nm, tasks.size());
            tasks.push_back({nm, fields[2]});
        } else if (tasks[found->second].status == L"Disabled" && fields[2] != L"Disabled") {
            tasks[found->second].status = fields[2];
        }
    }
    return tasks;
}

// Names restored from snapshot.ini are passed to schtasks.exe as SYSTEM, so only
// the exact task paths Windows Update uses are accepted (no quotes, no %variables%,
// no ".." components, no trailing backslash).
static bool task_set_enabled(const std::wstring& name, bool enabled) {
    if (!ug_is_safe_task_name(name.c_str())) return false;
    std::wstring cmd = L"schtasks.exe /change /tn \"" + name + L"\" " +
                       (enabled ? L"/enable" : L"/disable");
    std::string raw;
    DWORD code = (DWORD)-1;
    if (!run_capture(cmd, raw, &code)) return false;
    return code == 0;
}

// Existence only, no change. Used for a ledger entry that the current enumeration did
// not return: a task can be absent because it no longer exists, or because this
// process cannot see the protected part of the tree. A temporary query tells the two
// apart without guessing from a locale-dependent schtasks message.
static bool task_exists(const std::wstring& name) {
    if (!ug_is_safe_task_name(name.c_str())) return false;
    std::wstring cmd = L"schtasks.exe /query /tn \"" + name + L"\"";
    std::string raw;
    DWORD code = (DWORD)-1;
    if (!run_capture(cmd, raw, &code)) return false;
    return code == 0;
}

static std::vector<task_info> hx_enumerate_tasks() {
#ifdef UPDATEGATE_HARNESS
    if (g_harness_tasks) return *g_harness_tasks;
#endif
    return enumerate_update_tasks();
}

static bool hx_task_set_enabled(const std::wstring& name, bool enabled) {
#ifdef UPDATEGATE_HARNESS
    if (g_harness_task_apply) return g_harness_task_apply(name, enabled);
#endif
    return task_set_enabled(name, enabled);
}

static bool hx_task_exists(const std::wstring& name) {
#ifdef UPDATEGATE_HARNESS
    if (g_harness_task_exists) return g_harness_task_exists(name);
#endif
    return task_exists(name);
}

// ---------------------------------------------------------------- blocked-task ledger

// snapshot.ini remembers what the tracked tasks looked like before the first block.
// That is enough for the tasks Windows had then, but not for a task created or
// renamed while the gate is already blocking: it is not in the snapshot, so a
// restore driven by the snapshot alone would leave it disabled for good. This
// ledger is the exact set of tasks the gate disabled and has not re-enabled yet.
// Restore uses the union of the snapshot and the ledger, plus the tracked-folder
// rule for a task the snapshot never saw; entries are removed only after the task
// was verifiably enabled (or no longer exists).
struct blocked_task {
    std::wstring name;
    long long since = 0;
};

struct blocked_tasks {
    std::vector<blocked_task> entries;
    bool present = false;  // false on a pre-1.2 install that never wrote the ledger
};

static const wchar_t* k_blocked_tasks_leaf = L"blocked_tasks.ini";

static blocked_tasks load_blocked_tasks() {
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

static bool save_blocked_tasks(const blocked_tasks& ledger) {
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

static bool ledger_note_disabled(const std::vector<std::wstring>& names) {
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
static bool ledger_forget_many(const std::vector<std::wstring>& names) {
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

// ---------------------------------------------------------------- registry

static const wchar_t* AU_KEY = L"SOFTWARE\\Policies\\Microsoft\\Windows\\WindowsUpdate\\AU";

struct reg_value { bool exists; DWORD value; };

static reg_value reg_read_dword(HKEY root, const wchar_t* sub, const wchar_t* name) {
    reg_value rv = {false, 0};
    HKEY key = nullptr;
    if (RegOpenKeyExW(root, sub, 0, KEY_QUERY_VALUE, &key) != ERROR_SUCCESS) return rv;
    DWORD value = 0, size = sizeof(value), type = 0;
    if (RegQueryValueExW(key, name, nullptr, &type, reinterpret_cast<LPBYTE>(&value), &size) == ERROR_SUCCESS &&
        type == REG_DWORD) {
        rv.exists = true;
        rv.value = value;
    }
    RegCloseKey(key);
    return rv;
}

[[maybe_unused]] static bool reg_write_dword(HKEY root, const wchar_t* sub, const wchar_t* name, DWORD value) {
    HKEY key = nullptr;
    if (RegCreateKeyExW(root, sub, 0, nullptr, 0, KEY_SET_VALUE, nullptr, &key, nullptr) != ERROR_SUCCESS)
        return false;
    bool ok = RegSetValueExW(key, name, 0, REG_DWORD, reinterpret_cast<const BYTE*>(&value),
                              sizeof(value)) == ERROR_SUCCESS;
    RegCloseKey(key);
    return ok;
}

[[maybe_unused]] static bool reg_delete_value(HKEY root, const wchar_t* sub, const wchar_t* name) {
    HKEY key = nullptr;
    if (RegOpenKeyExW(root, sub, 0, KEY_SET_VALUE, &key) != ERROR_SUCCESS) return false;
    bool ok = RegDeleteValueW(key, name) == ERROR_SUCCESS;
    RegCloseKey(key);
    return ok;
}

// Policy values are never written by this version (B4). These wrappers exist only
// for the one legacy job --allow still has: a snapshot written by a pre-1.2 build
// may record NoAutoUpdate / AUOptions that build itself changed, and restoring that
// snapshot must undo them. A harness can replace the registry calls.
#ifdef UPDATEGATE_HARNESS
static std::map<std::wstring, reg_value>* g_harness_policy_values = nullptr;
#endif

static bool policy_write_dword(const wchar_t* name, DWORD value) {
#ifdef UPDATEGATE_HARNESS
    g_harness_policy_writes++;
    if (g_harness_policy_values) (*g_harness_policy_values)[name] = {true, value};
    return g_harness_policy_ok;
#else
    return reg_write_dword(HKEY_LOCAL_MACHINE, AU_KEY, name, value);
#endif
}

static bool policy_delete_value(const wchar_t* name) {
#ifdef UPDATEGATE_HARNESS
    g_harness_policy_deletes++;
    if (g_harness_policy_values) g_harness_policy_values->erase(name);
    return g_harness_policy_ok;
#else
    return reg_delete_value(HKEY_LOCAL_MACHINE, AU_KEY, name);
#endif
}

static reg_value policy_read(const wchar_t* name) {
#ifdef UPDATEGATE_HARNESS
    if (g_harness_policy_values) {
        const auto found = g_harness_policy_values->find(name);
        if (found != g_harness_policy_values->end()) return found->second;
        return {false, 0};
    }
#endif
    return reg_read_dword(HKEY_LOCAL_MACHINE, AU_KEY, name);
}

// ---------------------------------------------------------------- update activity

// Windows does not expose one "an update is installing" flag, so this reads the
// state Windows itself writes around servicing. Keys are read-only here; nothing is
// changed by asking.
static bool key_exists(HKEY root, const wchar_t* sub) {
    HKEY key = nullptr;
    if (RegOpenKeyExW(root, sub, 0, KEY_QUERY_VALUE, &key) != ERROR_SUCCESS) return false;
    RegCloseKey(key);
    return true;
}

static bool reg_value_text(HKEY root, const wchar_t* sub, const wchar_t* name, std::wstring& out) {
    HKEY key = nullptr;
    if (RegOpenKeyExW(root, sub, 0, KEY_QUERY_VALUE, &key) != ERROR_SUCCESS) return false;
    DWORD bytes = 0, type = 0;
    bool ok = false;
    if (RegQueryValueExW(key, name, nullptr, &type, nullptr, &bytes) == ERROR_SUCCESS &&
        (type == REG_SZ || type == REG_MULTI_SZ) && bytes >= sizeof(wchar_t) && bytes < 65536) {
        std::vector<wchar_t> raw(bytes / sizeof(wchar_t) + 1);
        if (RegQueryValueExW(key, name, nullptr, &type, reinterpret_cast<LPBYTE>(raw.data()), &bytes) ==
            ERROR_SUCCESS) {
            out.assign(raw.data(), bytes / sizeof(wchar_t));
            ok = true;
        }
    }
    RegCloseKey(key);
    while (!out.empty() && out.back() == L'\0') out.pop_back();
    return ok;
}

// PendingFileRenameOperations is also used by ordinary installers (Edge, drivers),
// so it only counts as servicing work when a path belongs to Windows servicing.
static bool servicing_path_listed(const std::wstring& text) {
    static const wchar_t* const k_markers[] = {
        L"\\windows\\", L"$windows", L"\\windowsupdate", L"softwaredistribution", L"\\servicing\\", L"winsxs",
    };
    std::wstring lowered = text;
    for (auto& c : lowered) c = static_cast<wchar_t>(std::towlower(c));
    for (const wchar_t* marker : k_markers) {
        if (lowered.find(marker) != std::wstring::npos) return true;
    }
    return false;
}

static update_activity detect_update_activity(bool include_tasks) {
    update_activity activity;
    if (key_exists(HKEY_LOCAL_MACHINE,
                   L"SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\WindowsUpdate\\Auto Update\\RebootRequired")) {
        activity.pending = true;
        activity.reasons.push_back(
            L"an update is installed and waiting for a reboot (WindowsUpdate\\Auto Update\\RebootRequired)");
    }
    if (key_exists(HKEY_LOCAL_MACHINE,
                   L"SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Component Based Servicing\\RebootPending")) {
        activity.pending = true;
        activity.reasons.push_back(
            L"servicing has a pending reboot (Component Based Servicing\\RebootPending)");
    }
    if (key_exists(HKEY_LOCAL_MACHINE,
                   L"SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Component Based Servicing\\PackagesPending")) {
        activity.active = true;
        activity.reasons.push_back(
            L"servicing has packages waiting to commit (Component Based Servicing\\PackagesPending)");
    }
    std::wstring renames;
    if (reg_value_text(HKEY_LOCAL_MACHINE, L"SYSTEM\\CurrentControlSet\\Control\\Session Manager",
                       L"PendingFileRenameOperations", renames) &&
        servicing_path_listed(renames)) {
        activity.active = true;
        activity.reasons.push_back(
            L"Windows servicing files are queued for replacement at reboot (PendingFileRenameOperations)");
    }
    if (include_tasks) {
        for (const auto& task : hx_enumerate_tasks()) {
            if (task.status != L"Running") continue;
            activity.active = true;
            activity.reasons.push_back(L"update task is running: " + task.name);
            if (activity.reasons.size() >= 6) break;
        }
    }
    return activity;
}

static update_activity hx_detect_update_activity(bool include_tasks) {
#ifdef UPDATEGATE_HARNESS
    if (g_harness_activity) {
        update_activity scripted;
        if (g_harness_activity(include_tasks, scripted)) return scripted;
        return update_activity();
    }
#endif
    return detect_update_activity(include_tasks);
}

// ---------------------------------------------------------------- state

enum class gate_mode { allowed, partial, blocked };

static const wchar_t* mode_text(gate_mode mode) {
    return mode == gate_mode::blocked ? L"blocked" : mode == gate_mode::partial ? L"partial" : L"allowed";
}

static gate_mode read_mode() {
    std::wstring text = read_text(data_path(L"state.ini"));
    if (text.find(L"Mode=blocked") != std::wstring::npos) return gate_mode::blocked;
    if (text.find(L"Mode=partial") != std::wstring::npos) return gate_mode::partial;
    return gate_mode::allowed;
}

static std::vector<std::wstring> read_mode_reasons() {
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
static bool mode_blocked() {
    gate_mode mode = read_mode();
    return mode == gate_mode::blocked || mode == gate_mode::partial;
}

static bool write_mode(gate_mode mode, const std::vector<std::wstring>& reasons) {
    if (!ensure_data_dir()) return false;
    std::wstring text = std::wstring(L"Mode=") + mode_text(mode) + L"\r\n";
    for (const auto& reason : reasons) text += L"Reason=" + reason + L"\r\n";
    return write_text(data_path(L"state.ini"), text);
}

// ---------------------------------------------------------------- snapshot

struct snapshot {
    std::vector<std::pair<std::wstring, DWORD>> services;
    std::vector<std::pair<std::wstring, std::wstring>> tasks;
    reg_value no_auto_update = {false, 0};
    reg_value au_options = {false, 0};
    // A pre-1.2 snapshot recorded the policy values that build itself wrote, and
    // restoring it must undo them. A snapshot this version takes records no policy
    // at all: 1.2 writes none, so there is nothing to put back.
    bool policies_recorded = false;
    bool valid = false;
};

static const wchar_t* k_gated_services[] = {L"wuauserv", L"UsoSvc", L"WaaSMedicSvc"};

struct published_counters {
    bool present = false;
    int disabled = 0;
    int total = 0;
    long long measured_at = 0;
    bool stale = true;
};

// status.ini is the machine-readable picture the guard publishes for other
// processes: the mode it believes in, the start type of each gated service, the
// policy values and the task counters with their measurement time. The window
// reads this file instead of opening the SCM six times per refresh, and --status
// uses the counters while the file is fresh. `modified_at` is the last content
// change, which is also the last full task measurement while the guard runs.
struct status_file {
    bool present = false;
    long long modified_at = 0;
    bool starts_known[3] = {false, false, false};
    DWORD starts[3] = {0, 0, 0};
    bool medic_protected = false;
    published_counters counters;
};

static status_file read_status_file() {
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

static published_counters read_published_counters() {
    return read_status_file().counters;
}

static bool snapshot_complete(const snapshot& s) {
    for (const wchar_t* name : k_gated_services) {
        bool found = false;
        for (const auto& [svc_name, start] : s.services) {
            if (svc_name == name && start <= SERVICE_DISABLED) { found = true; break; }
        }
        if (!found) return false;
    }
    return true;
}

static snapshot load_snapshot_file(const wchar_t* leaf) {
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

static snapshot load_snapshot(std::vector<std::wstring>* notes = nullptr) {
    snapshot s = load_snapshot_file(L"snapshot.ini");
    if (s.valid) return s;
    snapshot backup = load_snapshot_file(L"snapshot.bak");
    if (backup.valid) {
        if (notes) notes->push_back(L"snapshot.ini missing or corrupt; recovered snapshot.bak");
        return backup;
    }
    return s;
}

static bool save_snapshot(const snapshot& s) {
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

static snapshot take_snapshot() {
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

// ---------------------------------------------------------------- engine

struct op_result {
    bool ok = true;
    // The guard is still working: the wait ended without a verdict. This is not a
    // failure, so the window can say "pending" instead of painting the result red.
    bool pending = false;
    std::wstring summary;
    std::vector<std::wstring> notes;
    std::vector<std::wstring> failures;
    std::vector<std::wstring> exceptions;
    // Every recorded line is also one progress step while the guard is running a
    // request, so the caller can watch the transition move instead of guessing.
    void note(const std::wstring& text) {
        notes.push_back(text);
        progress_step(text);
    }
    void fail(const std::wstring& text) {
        ok = false;
        notes.push_back(text);
        failures.push_back(text);
        progress_step(text);
    }
    // A documented limitation: it goes into the notes but does not fail the
    // operation, so the caller can tell "restored" from "restored as far as this
    // machine allows".
    void except(const std::wstring& text) {
        notes.push_back(text);
        exceptions.push_back(text);
        progress_step(text);
    }
};

static int g_tasks_disabled = 0;
static int g_tasks_total = 0;
static long long g_tasks_measured_at = 0;  // unix seconds the counters above were measured at
static bool g_tasks_stale = true;          // counters are not backed by a measurement in this process
static bool refresh_task_counters();
static void write_status_file();

struct assessment {
    gate_mode mode = gate_mode::allowed;
    int services_total = 0;
    int services_disabled = 0;
    // Disabled services that refuse ChangeServiceConfig even for SYSTEM because
    // they are launch-protected: they are counted apart so a machine can be
    // "allowed" when everything Windows lets us restore is restored.
    int services_exempt = 0;
    int tasks_total = 0;
    int tasks_enabled = 0;
    std::vector<std::wstring> reasons;
};

// The mode the gate reports, derived from measurements only. `services_exempt`
// counts disabled services that Windows itself will not let us re-enable, so a
// machine whose only disabled service is launch-protected still reads "allowed".
static gate_mode derive_gate_mode(int services_total, int services_disabled, int services_exempt,
                                  int tasks_total, int tasks_enabled) {
    if (services_total == 3 && services_disabled == 3 && tasks_total > 0 && tasks_enabled == 0)
        return gate_mode::blocked;
    if (services_total == 3 && services_disabled == services_exempt && tasks_total > 0 &&
        tasks_enabled == tasks_total)
        return gate_mode::allowed;
    return gate_mode::partial;
}

// One OpenSCManager for the window's whole refresh: the guard plus, when asked,
// the three service configs and their states. The old refresh opened the SCM six
// times (start type and state, each in its own OpenSCManager call).
struct scm_snapshot {
    bool queried = false;
    bool services_known[3] = {false, false, false};
    DWORD starts[3] = {0, 0, 0};
    DWORD states[3] = {0, 0, 0};
    DWORD launch_level[3] = {0, 0, 0};
    bool guard_installed = false;
    bool guard_running = false;
};

static scm_snapshot query_scm_snapshot(bool include_services) {
    scm_snapshot s;
    SC_HANDLE scm = OpenSCManagerW(nullptr, nullptr, SC_MANAGER_CONNECT);
    if (!scm) return s;
    s.queried = true;
    SC_HANDLE guard = OpenServiceW(scm, GUARD_SERVICE, SERVICE_QUERY_STATUS);
    if (guard) {
        s.guard_installed = true;
        SERVICE_STATUS st = {};
        if (QueryServiceStatus(guard, &st)) s.guard_running = st.dwCurrentState == SERVICE_RUNNING;
        CloseServiceHandle(guard);
    }
    // status.ini is only trustworthy while its writer is alive; a stopped guard
    // makes a fresh-looking file stale, so the caller asks for live data then.
    if (include_services || !s.guard_running) {
        for (int i = 0; i < 3; i++) {
            SC_HANDLE svc = OpenServiceW(scm, k_gated_services[i], SERVICE_QUERY_CONFIG | SERVICE_QUERY_STATUS);
            if (!svc) continue;
            DWORD bytes = 0;
            QueryServiceConfigW(svc, nullptr, 0, &bytes);
            std::vector<BYTE> raw(bytes + sizeof(QUERY_SERVICE_CONFIGW));
            auto* cfg = reinterpret_cast<QUERY_SERVICE_CONFIGW*>(raw.data());
            if (QueryServiceConfigW(svc, cfg, (DWORD)raw.size(), &bytes)) {
                s.starts[i] = cfg->dwStartType;
                s.services_known[i] = true;
            }
            SERVICE_STATUS st = {};
            if (QueryServiceStatus(svc, &st)) s.states[i] = st.dwCurrentState;
            if (s.starts[i] == SERVICE_DISABLED) {
                DWORD level = 0;
                DWORD got = 0;
                if (QueryServiceConfig2W(svc, SERVICE_CONFIG_LAUNCH_PROTECTED,
                                         reinterpret_cast<LPBYTE>(&level), sizeof(level), &got))
                    s.launch_level[i] = level;
            }
            CloseServiceHandle(svc);
        }
    }
    CloseServiceHandle(scm);
    return s;
}

static void add_service_finding(assessment& a, const wchar_t* name, bool known, DWORD start,
                                bool launch_protected) {
    if (!known) {
        a.reasons.push_back(std::wstring(L"service ") + name + L": state unknown");
        return;
    }
    a.services_total++;
    if (start == SERVICE_DISABLED) {
        a.services_disabled++;
        if (launch_protected) a.services_exempt++;
    } else {
        a.reasons.push_back(std::wstring(L"service ") + name + L": start type " + std::to_wstring(start));
    }
}

// The service half of an assessment from one live snapshot, falling back to the
// start types published in a fresh status.ini when the SCM could not be read.
static assessment assess_services(const scm_snapshot& live, const status_file* fallback) {
    assessment a;
    for (int i = 0; i < 3; i++) {
        bool known = live.services_known[i];
        DWORD start = live.starts[i];
        bool exempt = live.launch_level[i] != 0;
        if (!known && fallback && fallback->starts_known[i]) {
            known = true;
            start = fallback->starts[i];
            exempt = i == 2 && fallback->medic_protected;
        }
        add_service_finding(a, k_gated_services[i], known, start, exempt);
    }
    return a;
}

static assessment assess_state(const std::vector<task_info>& tasks) {
    assessment a;
    for (const wchar_t* name : k_gated_services) {
        DWORD start = 0;
        const bool known = service_start_type(name, start);
        add_service_finding(a, name, known, start,
                            known && start == SERVICE_DISABLED && launch_protected(name) != 0);
    }
    a.tasks_total = (int)tasks.size();
    for (const auto& t : tasks) {
        if (t.status == L"Disabled") continue;
        a.tasks_enabled++;
        if (a.reasons.size() < 6) a.reasons.push_back(L"task enabled: " + t.name);
    }
    a.mode = derive_gate_mode(a.services_total, a.services_disabled, a.services_exempt, a.tasks_total,
                              a.tasks_enabled);
    if (a.mode == gate_mode::blocked || a.mode == gate_mode::allowed) {
        a.reasons.clear();
    } else if (a.reasons.empty()) {
        a.reasons.push_back(L"not every gated service or update task could be verified");
    }
    return a;
}

static gate_mode display_mode(const assessment& a) {
    if (a.mode == gate_mode::blocked) return gate_mode::blocked;
    if (read_mode() == gate_mode::allowed && a.services_total == 3 &&
        a.services_disabled == a.services_exempt)
        return gate_mode::allowed;
    return gate_mode::partial;
}

// Refuses the block while Windows is servicing or about to finish an update: the
// update services are stopped and disabled below, and doing that in the middle of an
// install can leave the machine half-serviced. --block --force (Shift+click in the
// window) is the documented override.
static bool block_allowed_by_activity(bool force, op_result& r) {
    const update_activity activity = hx_detect_update_activity(true);
    if (!activity.pending && !activity.active) return true;
    if (force) {
        r.note(L"blocking although Windows reports update work in progress (--force)");
        for (const auto& reason : activity.reasons) r.note(L"in progress: " + reason);
        log_line(L"block forced while update work was pending");
        return true;
    }
    r.note(L"block refused: Windows is in the middle of update work");
    for (const auto& reason : activity.reasons) r.note(L"in progress: " + reason);
    r.note(L"stopping the update services now can break the install. Let it finish (reboot if Windows asks), "
           L"then block again - or use \"UpdateGate.exe --block --force\" (Shift+click the red button) to block anyway");
    log_line(L"block refused: update work is pending or in progress");
    return false;
}

static op_result apply_block(bool force = false) {
    op_result r;
    ensure_data_dir();
    if (!block_allowed_by_activity(force, r)) {
        r.summary = L"block refused: Windows is servicing an update";
        r.ok = false;
        return r;
    }
    snapshot snap = load_snapshot(&r.notes);
    if (!snap.valid) {
        snap = take_snapshot();
        if (!snapshot_complete(snap)) r.note(L"snapshot incomplete - restore will fall back to Windows defaults");
        if (save_snapshot(snap)) r.note(L"snapshot saved");
        else r.note(L"snapshot could not be saved - restore will fall back to Windows defaults");
    }
    for (const wchar_t* name : k_gated_services) {
        DWORD error = 0;
        hx_force_service_start(name, SERVICE_DISABLED, &error);
        DWORD measured = 0;
        bool known = service_start_type(name, measured);
        if (known && measured == SERVICE_DISABLED) {
            r.note(std::wstring(L"service ") + name + L": stopped and disabled");
        } else if (known) {
            wchar_t buf[64];
            swprintf_s(buf, L" (error %lu)", error);
            r.fail(std::wstring(L"service ") + name + L": still start type " + std::to_wstring(measured) + buf);
            log_failure(name, error);
        } else {
            r.fail(std::wstring(L"service ") + name + L": state could not be verified");
        }
    }
    std::vector<std::wstring> disabled_now;
    for (const auto& t : hx_enumerate_tasks()) {
        if (t.status == L"Disabled") continue;
        if (hx_task_set_enabled(t.name, false)) {
            r.note(L"task disabled: " + t.name);
            disabled_now.push_back(t.name);
        } else {
            r.fail(L"task refused: " + t.name);
        }
    }
    if (!ledger_note_disabled(disabled_now)) {
        r.fail(L"blocked-task ledger could not be written - a task created after the snapshot may not be restored");
    } else if (!disabled_now.empty()) {
        r.note(L"blocked-task ledger: " + std::to_wstring(disabled_now.size()) + L" task(s) recorded");
    }
    refresh_task_counters();
#ifdef UPDATEGATE_HARNESS
    r.note(L"guard service: not probed in the harness");
#else
    SC_HANDLE scm = OpenSCManagerW(nullptr, nullptr, SC_MANAGER_CONNECT);
    if (scm) {
        SC_HANDLE svc = OpenServiceW(scm, GUARD_SERVICE, SERVICE_START | SERVICE_QUERY_STATUS);
        if (svc) {
            r.note(L"guard service: enforcing the SYSTEM-owned items");
            StartServiceW(svc, 0, nullptr);
            CloseServiceHandle(svc);
        } else {
            r.note(L"guard service not installed - SYSTEM-owned tasks were refused, install it for full coverage");
        }
        CloseServiceHandle(scm);
    }
#endif
    assessment a = assess_state(hx_enumerate_tasks());
    gate_mode derived = a.mode == gate_mode::blocked ? gate_mode::blocked : gate_mode::partial;
    if (write_mode(derived, a.reasons)) {
        r.summary = std::wstring(L"mode: ") + mode_text(derived);
        r.note(r.summary);
    } else {
        r.fail(L"state file could not be written");
    }
    if (derived != gate_mode::blocked) r.ok = false;
    write_status_file();
    log_line(derived == gate_mode::blocked ? L"block applied" : L"block incomplete");
    return r;
}

static const std::pair<const wchar_t*, DWORD> k_default_starts[] = {
    {L"wuauserv", SERVICE_DEMAND_START},
    {L"UsoSvc", SERVICE_AUTO_START},
    {L"WaaSMedicSvc", SERVICE_DEMAND_START},
};

static bool updates_gated() {
    for (const wchar_t* name : k_gated_services) {
        DWORD start = 0;
        if (service_start_type(name, start) && start == SERVICE_DISABLED) return true;
    }
    return false;
}

static bool recovery_needed() {
    if (read_mode() != gate_mode::allowed) return true;
    if (GetFileAttributesW(data_path(L"snapshot.ini").c_str()) != INVALID_FILE_ATTRIBUTES) return true;
    if (GetFileAttributesW(data_path(L"snapshot.bak").c_str()) != INVALID_FILE_ATTRIBUTES) return true;
    return updates_gated();
}

struct restore_plan {
    std::vector<std::pair<std::wstring, DWORD>> services;
    std::vector<std::pair<std::wstring, std::wstring>> tasks;
    reg_value no_auto_update = {false, 0};
    reg_value au_options = {false, 0};
    bool policies_recorded = false;  // legacy snapshot: undo the values an old build wrote
    bool from_snapshot = false;
};

static restore_plan build_restore_plan(op_result& r) {
    restore_plan plan;
    snapshot snap = load_snapshot(&r.notes);
    if (snap.valid) {
        plan.services = snap.services;
        plan.tasks = snap.tasks;
        plan.no_auto_update = snap.no_auto_update;
        plan.au_options = snap.au_options;
        plan.policies_recorded = snap.policies_recorded;
        plan.from_snapshot = true;
        return plan;
    }
    r.note(L"no valid snapshot - restoring Windows Update defaults (wuauserv=3, UsoSvc=2, WaaSMedicSvc=3)");
    for (const auto& [name, start] : k_default_starts) plan.services.push_back({name, start});
    return plan;
}

struct task_restore_decision {
    std::wstring name;
    bool restore = true;    // every disabled tracked task is restored (see below)
    bool ledgered = false;  // the gate recorded disabling it
    bool recorded = false;  // the snapshot knows this task at all
};

// Restore decision for one disabled tracked task. The tracked folders are exactly
// the Windows Update task set, so every disabled task in them is restored: that
// covers a task created or renamed after the snapshot, which the ledger may or may
// not have seen, and it is the only rule that needs no stable task identity. The
// snapshot and the ledger decide the wording and the retry list, not the direction:
//   - the ledger names a task the enumeration missed: restore it if it still exists;
//   - the snapshot knows the task: say "restored", otherwise "created or renamed
//     after the snapshot".
// A task disabled by the user before the first block is restored too; the README
// says so instead of pretending the snapshot can tell the gate's change from the
// user's.
static std::vector<task_restore_decision> plan_task_restore(const restore_plan& plan,
                                                            const blocked_tasks& ledger,
                                                            const std::vector<task_info>& current) {
    std::vector<task_restore_decision> decisions;
    for (const auto& task : current) {
        if (task.status != L"Disabled") continue;
        task_restore_decision decision;
        decision.name = task.name;
        for (const auto& entry : plan.tasks) {
            if (entry.first == task.name) { decision.recorded = true; break; }
        }
        for (const auto& entry : ledger.entries) {
            if (entry.name == task.name) { decision.ledgered = true; break; }
        }
        decisions.push_back(decision);
    }
    return decisions;
}

#ifdef UPDATEGATE_HARNESS
// A harness compresses the retry wait so the convergence cases run in milliseconds;
// a shipped build always sleeps.
static void (*g_harness_retry_wait)(DWORD) = nullptr;
#endif

static void retry_wait(DWORD ms) {
#ifdef UPDATEGATE_HARNESS
    if (g_harness_retry_wait) {
        g_harness_retry_wait(ms);
        return;
    }
#endif
    Sleep(ms);
}

// One service restore with bounded retries. A launch-protected refusal is not a
// transient state: classify_service_restore() already turns it into the documented
// WaaSMedicSvc exception, so the loop stops instead of retrying a permanent answer.
struct service_restore_attempt {
    service_restore status = service_restore::unverified;
    int attempts = 0;
    DWORD measured = 0;
    DWORD error = 0;
};

static service_restore_attempt restore_service_retry(op_result& r, const std::wstring& name, DWORD start) {
    service_restore_attempt out;
    for (int attempt = 1; attempt <= UG_RESTORE_ATTEMPTS; ++attempt) {
        out.attempts = attempt;
        DWORD error = 0;
        hx_force_service_start(name.c_str(), start, &error);
        DWORD measured = 0;
        const bool known = service_start_type(name.c_str(), measured);
        out.measured = measured;
        out.error = error;
        out.status = classify_service_restore(known, measured, start, error, launch_protected(name.c_str()));
        if (out.status == service_restore::restored || out.status == service_restore::protected_denied) return out;
        if (attempt < UG_RESTORE_ATTEMPTS) {
            const DWORD wait = ug_restore_retry_ms(attempt);
            r.note(L"service " + name + L": restore refused (attempt " + std::to_wstring(attempt) + L" of " +
                   std::to_wstring(UG_RESTORE_ATTEMPTS) + L"), retrying in " + std::to_wstring(wait) + L" ms");
            retry_wait(wait);
        }
    }
    return out;
}

// One task enable with bounded retries. The live refusal of
// \Microsoft\Windows\UpdateOrchestrator\StartOobeAppsScanAfterUpdate happened once,
// and the same change succeeded on the next `--allow`; this loop reproduces that
// second call inside the first one.
static bool enable_task_retry(op_result& r, const std::wstring& name, int* attempts = nullptr) {
    for (int attempt = 1; attempt <= UG_RESTORE_ATTEMPTS; ++attempt) {
        if (hx_task_set_enabled(name, true)) {
            if (attempts) *attempts = attempt;
            return true;
        }
        if (attempt < UG_RESTORE_ATTEMPTS) {
            const DWORD wait = ug_restore_retry_ms(attempt);
            r.note(L"task " + name + L": enable refused (attempt " + std::to_wstring(attempt) + L" of " +
                   std::to_wstring(UG_RESTORE_ATTEMPTS) + L"), retrying in " + std::to_wstring(wait) + L" ms");
            retry_wait(wait);
        }
    }
    if (attempts) *attempts = UG_RESTORE_ATTEMPTS;
    return false;
}

static op_result apply_allow() {
    op_result r;
    ensure_data_dir();
    const std::wstring disabled_text = L"Disabled";
    if (!recovery_needed()) {
        r.note(L"no snapshot found - nothing recorded to restore");
        if (write_mode(gate_mode::allowed, {})) {
            r.summary = L"mode: allowed";
            r.note(r.summary);
        } else {
            r.fail(L"state file could not be written");
        }
        refresh_task_counters();
        write_status_file();
        log_line(L"allow applied (nothing to restore)");
        return r;
    }
    restore_plan plan = build_restore_plan(r);
    // Every item this restore means to change is accounted for, so the transition
    // can end complete, allowed with a named exception list, or back at blocked -
    // never half-restored with the mode file untouched.
    ug_convergence conv;
    std::vector<std::wstring> blocking_failures;
    bool fatal = false;
    for (const auto& [name, start] : plan.services) {
        DWORD before = 0;
        const bool known_before = service_start_type(name.c_str(), before);
        const size_t idx = ug_convergence_add(conv, name, ug_item_kind::service);
        const service_restore_attempt attempt = restore_service_retry(r, name, start);
        switch (attempt.status) {
        case service_restore::restored:
            ug_convergence_record(conv, idx, ug_item_result::restored, attempt.attempts);
            r.note(L"service " + name + L": start type " + std::to_wstring(start));
            if (known_before && before != start) {
                log_intervention(L"re-enable", std::wstring(L"service:") + name);
            }
            break;
        case service_restore::protected_denied:
            // Report the limit instead of failing an otherwise complete restore.
            ug_convergence_record(conv, idx, ug_item_result::excepted, attempt.attempts);
            r.except(L"exception: service " + name + L" is launch-protected (level " +
                     std::to_wstring(launch_protected(name.c_str())) +
                     L"); Windows refuses to change its start type even for LocalSystem, so it stays "
                     L"disabled. Its registry Start value is not rewritten behind the SCM. Windows Update "
                     L"works without this repair service; see README \x2014 Known limitations.");
            log_line(L"restore: launch-protected service left disabled (documented exception)");
            break;
        case service_restore::refused: {
            wchar_t buf[64];
            swprintf_s(buf, L" (error %lu)", attempt.error);
            blocking_failures.push_back(L"service " + name + L": restore failed, start type " +
                                        std::to_wstring(attempt.measured) + buf);
            ug_convergence_record(conv, idx, ug_item_result::refused, attempt.attempts);
            log_failure(name.c_str(), attempt.error);
            break;
        }
        case service_restore::unverified:
            blocking_failures.push_back(L"service " + name + L": state could not be verified");
            ug_convergence_record(conv, idx, ug_item_result::unverified, attempt.attempts);
            break;
        }
    }
    const blocked_tasks ledger = load_blocked_tasks();
    if (!ledger.present) {
        r.note(L"no blocked-task ledger (pre-1.2 state): tasks are restored from the snapshot and the "
               L"tracked folders");
    }
    const std::vector<task_info> current_tasks = hx_enumerate_tasks();
    const std::vector<task_restore_decision> task_plan = plan_task_restore(plan, ledger, current_tasks);
    std::vector<std::wstring> cleared;
    for (const auto& decision : task_plan) {
        if (!decision.restore) continue;
        const size_t idx = ug_convergence_add(conv, decision.name, ug_item_kind::task);
        int attempts = 0;
        if (enable_task_retry(r, decision.name, &attempts)) {
            ug_convergence_record(conv, idx, ug_item_result::restored, attempts);
            cleared.push_back(decision.name);
            if (decision.ledgered) r.note(L"task enabled (recorded as blocked by the gate): " + decision.name);
            else if (decision.recorded) r.note(L"task enabled: " + decision.name);
            else r.note(L"task enabled (created or renamed after the snapshot): " + decision.name);
            log_intervention(L"re-enable", L"task:" + decision.name);
        } else {
            // A task Windows will not let the guard enable is a documented exception,
            // not a failed transition: the update services are what the gate has to
            // open, and this task stays visible in the exception list.
            ug_convergence_record(conv, idx, ug_item_result::refused, attempts);
        }
    }
    // A ledger entry can name a task the enumeration above did not return: the task
    // may be gone, or this process may not see that part of the tree. A query tells
    // the two apart; a task that exists is enabled even when it was not listed, and
    // one that is gone drops out of the ledger with a note instead of failing the
    // restore forever.
    if (!ledger.entries.empty()) {
        std::vector<std::wstring> missing;
        for (const auto& entry : ledger.entries) {
            bool seen = false;
            for (const auto& task : current_tasks) {
                if (task.name == entry.name) { seen = true; break; }
            }
            if (!seen) missing.push_back(entry.name);
        }
        if (!missing.empty() && current_tasks.empty()) {
            fatal = true;
            blocking_failures.push_back(L"task enumeration returned nothing; the blocked-task ledger could not be verified");
        }
        for (const auto& name : missing) {
            if (current_tasks.empty()) break;
            const size_t idx = ug_convergence_add(conv, name, ug_item_kind::task);
            if (hx_task_exists(name)) {
                int attempts = 0;
                if (enable_task_retry(r, name, &attempts)) {
                    ug_convergence_record(conv, idx, ug_item_result::restored, attempts);
                    cleared.push_back(name);
                    r.note(L"task enabled (recorded as blocked by the gate): " + name);
                    log_intervention(L"re-enable", L"task:" + name);
                } else {
                    ug_convergence_record(conv, idx, ug_item_result::refused, attempts);
                }
            } else {
                ug_convergence_record(conv, idx, ug_item_result::restored, 0);
                cleared.push_back(name);
                r.note(L"recorded blocked task no longer exists: " + name);
            }
        }
    }
    if (!cleared.empty() && !ledger_forget_many(cleared)) {
        fatal = true;
        blocking_failures.push_back(L"the blocked-task ledger could not be updated after the restore");
    }
    // Legacy only: a snapshot written before 1.2 may record the two policy values
    // that build wrote, and this restore is the one place they are put back or
    // removed. A 1.2 snapshot records no policy, so nothing here runs.
    if (plan.policies_recorded) {
        auto restore_policy = [&](const wchar_t* name, const reg_value& original) {
            if (original.exists) {
                const reg_value now = policy_read(name);
                const bool changed = !now.exists || now.value != original.value;
                if (!changed) {
                    r.note(std::wstring(L"legacy policy ") + name + L": already " +
                           std::to_wstring(original.value));
                } else if (policy_write_dword(name, original.value)) {
                    r.note(std::wstring(L"legacy policy ") + name + L"=" + std::to_wstring(original.value) +
                           L" restored");
                    log_intervention(L"restore-policy", std::wstring(L"registry:") + name);
                } else {
                    fatal = true;
                    blocking_failures.push_back(std::wstring(L"legacy policy ") + name + L": restore failed");
                }
            } else {
                const reg_value now = policy_read(name);
                if (!now.exists) {
                    r.note(std::wstring(L"legacy policy ") + name + L": absent, nothing to undo");
                } else if (policy_delete_value(name)) {
                    r.note(std::wstring(L"legacy policy ") + name + L": removed");
                    log_intervention(L"restore-policy", std::wstring(L"registry:") + name);
                } else {
                    fatal = true;
                    blocking_failures.push_back(std::wstring(L"legacy policy ") + name + L": could not be removed");
                }
            }
        };
        restore_policy(L"NoAutoUpdate", plan.no_auto_update);
        restore_policy(L"AUOptions", plan.au_options);
    }
    hx_start_service(L"wuauserv");
    hx_start_service(L"UsoSvc");
    // A task that is still disabled after a successful enable did not hold; the
    // measurement, not the return value, decides the exception list.
    for (const auto& task : hx_enumerate_tasks()) {
        if (task.status != disabled_text) continue;
        for (const auto& decision : task_plan) {
            if (decision.name == task.name && decision.restore) {
                ug_convergence_demote(conv, task.name, ug_item_result::unverified);
                break;
            }
        }
    }
    ug_transition_outcome outcome = ug_convergence_outcome(conv);
    if (fatal) outcome = ug_transition_outcome::rollback;
    if (outcome == ug_transition_outcome::rollback) {
        for (const auto& text : blocking_failures) r.fail(text);
        if (blocking_failures.empty()) r.fail(L"the restore did not verify after its retries");
        if (ug_convergence_any_changed(conv)) {
            // Leaving the machine half-restored is the defect this replaced: the mode
            // stays blocked, so the guard re-disables on its next pass, but it must be
            // written now with every item it already opened closed again.
            r.note(L"the restore changed this machine but could not finish; returning the gate to blocked "
                   L"so nothing stays half-open");
            const op_result rollback = apply_block(true);
            for (const auto& note : rollback.notes) r.note(note);
            if (!rollback.ok) r.note(L"the rollback block reported a problem; --status shows the measured state");
            r.summary = std::wstring(L"mode: ") + mode_text(read_mode()) + L" - restore incomplete";
        } else {
            r.summary = L"mode unchanged - restore incomplete";
        }
        r.note(r.summary);
        log_line(L"allow incomplete: restore rolled back so no half-open state is left behind");
    } else {
        if (outcome == ug_transition_outcome::allowed_with_exceptions) {
            for (const auto& name : ug_convergence_task_exceptions(conv)) {
                r.except(L"exception: task " + name + L" stays disabled; Windows refused to enable it after " +
                         std::to_wstring(UG_RESTORE_ATTEMPTS) +
                         L" attempts. It is not required for Windows Update to work; --status and the window keep "
                         L"showing it");
            }
            r.summary = L"mode: allowed (documented exceptions)";
            wchar_t exception_line[160];
            swprintf_s(exception_line,
                       L"allow: Windows refused %d task(s) after retries; they stay disabled as documented exceptions",
                       (int)ug_convergence_task_exceptions(conv).size());
            log_line(exception_line);
        } else {
            r.summary = L"mode: allowed";
        }
        if (write_mode(gate_mode::allowed, {})) {
            r.note(r.summary);
        } else {
            r.fail(L"state file could not be written");
        }
    }
    refresh_task_counters();
    write_status_file();
    log_line(r.ok ? L"allow applied" : L"allow incomplete");
    return r;
}

// Task counters published in status.ini carry the time of the measurement behind
// them, because the app, the guard and the CLI all publish this file and 1.1.0 let
// an older in-memory copy overwrite a fresher measurement (observed: 23/23 while 19
// tasks were disabled). A writer now publishes the freshest measurement it knows
// about and never its own older numbers, and says when the numbers are stale.
// A measurement is fresh while it is younger than the guard's own republish cycle
// and usable while it can still be believed at all. The window shows the age of a
// fresh measurement and refuses to derive "blocked" from an unusable one; 1.1.0
// presented week-old counters as current.
static const long long k_counters_fresh_s = 420;   // the guard republishes every 5 minutes
static const long long k_counters_usable_s = 3600;

struct counter_view {
    long long age_s = -1;  // -1 when there is no measurement at all
    bool fresh = false;
    bool usable = false;
};

static counter_view evaluate_counters(int total, bool stale, long long measured_at, long long now) {
    counter_view view;
    if (total <= 0 || stale || measured_at <= 0) return view;
    view.age_s = now - measured_at;
    if (view.age_s < 0) view.age_s = 0;
    view.fresh = view.age_s <= k_counters_fresh_s;
    view.usable = view.age_s <= k_counters_usable_s;
    return view;
}

static void write_status_file() {
    ensure_data_dir();
    std::wstring text;
    text += std::wstring(L"mode=") + mode_text(read_mode()) + L"\r\n";
    DWORD starts[3] = {0, 0, 0};
    for (int i = 0; i < 3; i++) {
        const bool known = service_start_type(k_gated_services[i], starts[i]);
        text += std::wstring(L"svc=") + k_gated_services[i] + L"=" +
                (known ? std::to_wstring(starts[i]) : L"unknown") + L"\r\n";
    }
    // Published so readers do not have to open the SCM to know whether the Medic
    // service's disabled state is a documented launch-protection exception. The
    // policy values 1.1.x published are gone with the policy layer itself.
    text += std::wstring(L"medic_protected=") +
            (starts[2] == SERVICE_DISABLED && launch_protected(L"WaaSMedicSvc") != 0 ? L"1" : L"0") +
            L"\r\n";
    int disabled = g_tasks_disabled;
    int total = g_tasks_total;
    long long measured_at = g_tasks_measured_at;
    bool stale = g_tasks_stale || g_tasks_measured_at == 0;
    const published_counters published = read_published_counters();
    if (published.present && published.measured_at > measured_at) {
        disabled = published.disabled;
        total = published.total;
        measured_at = published.measured_at;
        stale = published.stale;
    }
    text += std::wstring(L"tasks_disabled=") + std::to_wstring(disabled) + L"\r\n";
    text += std::wstring(L"tasks_total=") + std::to_wstring(total) + L"\r\n";
    text += std::wstring(L"tasks_measured_at=") + std::to_wstring(measured_at) + L"\r\n";
    text += std::wstring(L"tasks_stale=") + (stale ? L"1" : L"0") + L"\r\n";
    static std::wstring last_written;
    if (text == last_written) return;
    std::wstring path = data_path(L"status.ini");
    if (read_text(path) == text) {
        last_written = text;
        return;
    }
    if (write_text(path, text)) last_written = text;
}

static void count_tasks(const std::vector<task_info>& tasks) {
    g_tasks_total = (int)tasks.size();
    g_tasks_disabled = 0;
    for (const auto& t : tasks) {
        if (t.status == L"Disabled") g_tasks_disabled++;
    }
}

// Re-measures the tracked tasks. An empty enumeration counts as a failure (missing
// or refused schtasks), not as a machine without update tasks: the old numbers are
// kept but marked stale so no reader can mistake them for a fresh measurement.
static bool refresh_task_counters() {
    const std::vector<task_info> tasks = hx_enumerate_tasks();
    if (tasks.empty()) {
        g_tasks_stale = true;
        return false;
    }
    count_tasks(tasks);
    g_tasks_measured_at = ug_now_seconds();
    g_tasks_stale = false;
    return true;
}

static bool g_enforce_paused = false;

static void enforce_quiet(bool full) {
    // Stopping a service that is in the middle of an install can break the install.
    // While Windows reports active servicing the guard holds its enforcement back
    // and says so once; a merely staged update (reboot pending) does not pause it,
    // otherwise the gate would stand open until the machine happened to reboot.
    const update_activity activity = hx_detect_update_activity(full);
    if (activity.active) {
        if (!g_enforce_paused) {
            g_enforce_paused = true;
            log_line(L"guard: enforcement paused - Windows is servicing an update");
            if (!activity.reasons.empty()) {
                const std::wstring reason = L"guard: " + activity.reasons.front();
                log_line(reason.c_str());
            }
        }
        return;
    }
    if (g_enforce_paused) {
        g_enforce_paused = false;
        log_line(L"guard: enforcement resumed");
    }
    for (const wchar_t* name : k_gated_services) {
        DWORD start = 0;
        if (service_start_type(name, start) && start != SERVICE_DISABLED) {
            if (hx_force_service_start(name, SERVICE_DISABLED)) {
                log_intervention(L"re-disable", std::wstring(L"service:") + name);
            }
        }
    }
    if (full) {
        std::vector<task_info> tasks = hx_enumerate_tasks();
        std::vector<std::wstring> re_disabled;
        for (auto& t : tasks) {
            if (t.status == L"Disabled") continue;
            if (hx_task_set_enabled(t.name, false)) {
                t.status = L"Disabled";
                re_disabled.push_back(t.name);
                log_intervention(L"re-disable", L"task:" + t.name);
            }
        }
        if (!re_disabled.empty() && !ledger_note_disabled(re_disabled)) {
            log_line(L"guard: re-disabled tasks could not be added to the blocked-task ledger");
        }
        if (tasks.empty()) {
            g_tasks_stale = true;
        } else {
            count_tasks(tasks);
            g_tasks_measured_at = ug_now_seconds();
            g_tasks_stale = false;
        }
    }
    write_status_file();
}

static const long long k_transition_recent_s = 600;

// What --status can say about a transition that is still running or was left
// behind. This is the payoff of the exit-3 message: the caller is told to run
// --status, so --status has to show the transition it was told about.
static std::wstring transition_status_text() {
    const long long now = ug_now_seconds();
    ug_restore_progress progress;
    std::wstring why;
    if (ug_read_progress(g_data_dir, progress, why)) {
        long long age = now - progress.updated;
        if (age < 0) age = 0;
        const std::wstring op = progress.allow ? L"allow" : L"block";
        if (age <= k_transition_recent_s) {
            std::wstring line = L"transition: " + op + L" in progress, " + elapsed_text(now - progress.started) +
                                L" elapsed, " + std::to_wstring(progress.steps) + L" steps";
            if (progress.phase == L"finishing") line += L", writing the verdict";
            line += L", last step " + elapsed_text(age) + L" ago";
            if (!progress.detail.empty()) line += L": " + progress.detail;
            return line + L"\r\n";
        }
        ug_restore_ack ack;
        std::wstring ack_why;
        if (ug_read_ack(g_data_dir, ack, ack_why) && ack.id == progress.id) {
            return L"transition: none (the last " + op + L" finished with status " + ack.status + L")\r\n";
        }
        return L"transition: the last " + op + L" left no verdict " + elapsed_text(age) +
               L" ago; the guard may have stopped while working\r\n";
    }
    if (GetFileAttributesW(data_path(UG_REQUEST_FILE).c_str()) != INVALID_FILE_ATTRIBUTES) {
        return L"transition: a request is queued for the guard service\r\n";
    }
    return L"";
}

static const wchar_t* start_type_text(DWORD start) {
    return start == SERVICE_DISABLED ? L"disabled" :
           start == SERVICE_AUTO_START ? L"auto" :
           start == SERVICE_DEMAND_START ? L"manual" : L"other";
}

static const wchar_t* service_state_text(DWORD state) {
    return state == SERVICE_RUNNING ? L"running" :
           state == SERVICE_STOPPED ? L"stopped" : L"pending";
}

// Fast path: one SCM pass for the services and the guard, and the task counters
// from a fresh status.ini. It is used only when the file is younger than the
// guard's publish cycle and the counters themselves are fresh, so the answer is
// never older than the output says. Anything else measures; --full always does.
static std::wstring status_report(bool compact, bool force_full = false) {
    const long long now = ug_now_seconds();
    const status_file sf = read_status_file();
    const long long status_age = sf.modified_at > 0 ? now - sf.modified_at : -1;
    const bool status_fresh = sf.present && status_age >= 0 && status_age <= k_status_fresh_s;
    const counter_view published_view =
        evaluate_counters(sf.counters.total, sf.counters.stale, sf.counters.measured_at, now);
    const bool fast = !force_full && status_fresh && sf.counters.present && published_view.fresh &&
                      sf.starts_known[0] && sf.starts_known[1] && sf.starts_known[2];

    // Always one OpenSCManager, never six: the guard row and the service rows come
    // from the same pass.
    const scm_snapshot live = query_scm_snapshot(true);
    assessment a;
    if (fast) {
        a = assess_services(live, &sf);
        a.tasks_total = sf.counters.total;
        a.tasks_enabled = sf.counters.total - sf.counters.disabled;
        a.mode = derive_gate_mode(a.services_total, a.services_disabled, a.services_exempt,
                                  a.tasks_total, a.tasks_enabled);
        if (a.mode == gate_mode::blocked || a.mode == gate_mode::allowed) a.reasons.clear();
        else if (a.reasons.empty()) a.reasons.push_back(L"not every gated service or update task could be verified");
    } else {
        a = assess_state(enumerate_update_tasks());
    }

    std::wstring out;
    const gate_mode mode = display_mode(a);
    out += mode == gate_mode::blocked ? L"mode: blocked\r\n"
         : mode == gate_mode::partial ? L"mode: partial\r\n"
         : L"mode: allowed\r\n";
    if (fast) {
        out += L"source: status.ini (" + std::to_wstring(status_age) +
               L" s old) with one live service query\r\n";
    } else if (force_full) {
        out += L"source: measured now (--full)\r\n";
    } else {
        out += L"source: measured now (status.ini missing, incomplete, or older than " +
               std::to_wstring(k_status_fresh_s) + L" s)\r\n";
    }
    if (mode == gate_mode::partial) {
        for (const auto& reason : a.reasons) out += L"reason: " + reason + L"\r\n";
    }
    for (int i = 0; i < 3; i++) {
        const bool live_known = live.services_known[i];
        const bool known = live_known || (fast && sf.starts_known[i]);
        const DWORD start = live_known ? live.starts[i] : sf.starts[i];
        std::wstring line = std::wstring(k_gated_services[i]) + L": ";
        if (!known) {
            line += L"state unknown";
        } else {
            line += start_type_text(start);
            line += L" / ";
            line += live_known ? service_state_text(live.states[i]) : L"state unknown";
        }
        const DWORD launch_level = live_known ? live.launch_level[i] : 0;
        if (launch_level != 0) {
            line += L" (launch-protected, level " + std::to_wstring(launch_level) +
                    L": the service manager refuses to change it, even for SYSTEM)";
        } else if (!live_known && i == 2 && sf.medic_protected) {
            line += L" (launch-protected: the service manager refuses to change it, even for SYSTEM)";
        }
        out += line + L"\r\n";
    }
    out += L"policy: not managed - this version writes no Windows Update policy values\r\n";
    intervention last_intervention;
    if (read_last_intervention(last_intervention)) {
        out += L"intervention: " + last_intervention.kind + L" " + last_intervention.target + L" (" +
               std::to_wstring(last_intervention.count) + L" time(s)" +
               (last_intervention.when.empty() ? L"" : L", last at " + last_intervention.when) + L")\r\n";
    } else {
        out += L"intervention: none recorded\r\n";
    }
    out += L"tasks: " + std::to_wstring(a.tasks_total - a.tasks_enabled) + L"/" +
           std::to_wstring(a.tasks_total) + L" disabled";
    if (fast) {
        long long age = now - sf.counters.measured_at;
        if (age < 0) age = 0;
        out += L" (measured " + std::to_wstring(age) + L" s ago, from status.ini)";
    }
    out += L"\r\n";
    if (!compact) out += transition_status_text();
    if (!compact && !fast && sf.counters.present) {
        // On the measured path, say what the counters the window shows claimed,
        // and how old they are, whenever they disagree with this measurement.
        const counter_view view =
            evaluate_counters(sf.counters.total, sf.counters.stale, sf.counters.measured_at, now);
        long long age = now - sf.counters.measured_at;
        if (age < 0) age = 0;
        if (!view.fresh || sf.counters.disabled != a.tasks_total - a.tasks_enabled ||
            sf.counters.total != a.tasks_total) {
            out += L"published: tasks " + std::to_wstring(sf.counters.disabled) + L"/" +
                   std::to_wstring(sf.counters.total) + L" (measured " + std::to_wstring(age) + L" s ago" +
                   (view.fresh ? L"" : L", stale") + L")\r\n";
        }
    }
    if (!live.queried) {
        out += L"guard service: state unknown\r\n";
    } else if (!live.guard_installed) {
        out += L"guard service: not installed\r\n";
    } else {
        out += live.guard_running ? L"guard service: installed and running\r\n"
                                  : L"guard service: installed but not running\r\n";
    }
    if (!compact) {
        std::wstring log = read_text_tail(data_path(L"guard.log"), 4096);
        if (!log.empty()) {
            size_t begin = log.size() > 2000 ? log.size() - 2000 : 0;
            out += L"\r\n--- log ---\r\n" + log.substr(begin);
        }
    }
    return out;
}
// ---------------------------------------------------------------- gate operations

// True when the guard is installed and running, starting it when asked. The guard
// is the only component that can change the SYSTEM-protected tasks, so both the
// CLI and the window go through it whenever it is there.
#ifdef UPDATEGATE_HARNESS
// Harness build only: never opens the live service manager.
static bool (*g_harness_guard_ready)(bool start) = nullptr;
#endif

static bool guard_service_ready(bool start) {
#ifdef UPDATEGATE_HARNESS
    if (g_harness_guard_ready) return g_harness_guard_ready(start);
#endif
    SC_HANDLE scm = OpenSCManagerW(nullptr, nullptr, SC_MANAGER_CONNECT);
    if (!scm) return false;
    SC_HANDLE svc = OpenServiceW(scm, GUARD_SERVICE, SERVICE_QUERY_STATUS | SERVICE_START);
    bool ready = false;
    if (svc) {
        SERVICE_STATUS st = {};
        bool poll = true;
        if (QueryServiceStatus(svc, &st) && st.dwCurrentState != SERVICE_RUNNING) {
            if (!start) {
                poll = false;
            } else if (StartServiceW(svc, 0, nullptr) == FALSE &&
                       GetLastError() != ERROR_SERVICE_ALREADY_RUNNING) {
                // A disabled guard, or one the SCM refused to start, is not going to
                // answer: return at once instead of polling for the whole window.
                poll = false;
            }
        }
        if (poll) {
            for (DWORD waited = 0;; waited += 200) {
                if (QueryServiceStatus(svc, &st) && st.dwCurrentState == SERVICE_RUNNING) {
                    ready = true;
                    break;
                }
                if (!start || waited >= k_guard_start_wait_ms) break;
                Sleep(200);
            }
        }
        CloseServiceHandle(svc);
    }
    CloseServiceHandle(scm);
    return ready;
}

// Rings the guard's doorbell. The request file is what authorises the work, so a
// failure here only costs latency.
static bool guard_wake() {
    SC_HANDLE scm = OpenSCManagerW(nullptr, nullptr, SC_MANAGER_CONNECT);
    if (!scm) return false;
    SC_HANDLE svc = OpenServiceW(scm, GUARD_SERVICE, SERVICE_USER_DEFINED_CONTROL);
    bool ok = false;
    if (svc) {
        SERVICE_STATUS st = {};
        ok = ControlService(svc, UG_SVC_CONTROL_RESTORE, &st) != FALSE;
        CloseServiceHandle(svc);
    }
    CloseServiceHandle(scm);
    return ok;
}

#ifdef UPDATEGATE_HARNESS
// Harness build only: replaces guard_wake() so a test never opens the live service.
static bool (*g_harness_nudge)() = nullptr;
#endif

static bool nudge_guard() {
#ifdef UPDATEGATE_HARNESS
    if (g_harness_nudge) return g_harness_nudge();
#endif
    return guard_wake();
}

// Guard side of the handshake: consume restore.req if one is pending. Returns true
// when a request was handled, so the caller can skip enforcement for that tick.
// The two ACL facts are computed here, where the state-folder policy lives.
static ug_request_state read_pending_request(ug_restore_request& req, std::wstring& why) {
    const std::wstring path = data_path(UG_REQUEST_FILE);
    if (GetFileAttributesW(path.c_str()) == INVALID_FILE_ATTRIBUTES) return UG_REQUEST_NONE;
    std::wstring text;
    if (!ug_read_request_text(g_data_dir, text, why)) return UG_REQUEST_REJECTED;
    const bool dir_locked = ug_dir_acl_is_locked(g_data_dir);
    const bool file_admin_only = ug_file_is_admin_only(path, why);
    const ug_request_state state = ug_check_request(text, dir_locked, file_admin_only, ug_now_seconds(), req, why);
    return state;
}

// App side: writes the request only if the file the caller created is one no
// unprivileged principal can write to. A request that cannot be authenticated that
// way is deleted instead of being left for the guard to refuse.
static bool write_pending_request(const ug_restore_request& req, std::wstring& why) {
    const std::wstring path = data_path(UG_REQUEST_FILE);
    if (!ug_write_file_text(path, ug_request_text(req), &why)) return false;
    std::wstring acl_why;
    if (!ug_file_is_admin_only(path, acl_why)) {
        DeleteFileW(path.c_str());
        why = L"the request file is not administrator-only: " + acl_why;
        return false;
    }
    return true;
}

#ifdef UPDATEGATE_HARNESS
// Harness build only: collects the progress lines instead of writing to stdout.
static void (*g_harness_progress_out)(const std::wstring&) = nullptr;
#endif

static void out(const std::wstring& text);

// Progress goes to stdout with the rest of the CLI output; the harness captures it
// through the same function, so no test output is redirected around the product.
static void progress_out(const std::wstring& line) {
#ifdef UPDATEGATE_HARNESS
    if (g_harness_progress_out) {
        g_harness_progress_out(line);
        return;
    }
#endif
    out(line);
}

// One line per visible step: the elapsed wait, how many steps the guard has
// recorded, how long ago it last moved (a single protected schtasks change can take
// tens of seconds), and what it did.
static std::wstring progress_line(const ug_restore_progress& p, long long elapsed_s) {
    long long age = ug_now_seconds() - p.updated;
    if (age < 0) age = 0;
    std::wstring line = L"[+" + elapsed_text(elapsed_s) + L"] guard: ";
    line += p.allow ? L"allow" : L"block";
    line += L", " + std::to_wstring(p.steps) + (p.steps == 1 ? L" step" : L" steps");
    if (p.phase == L"finishing") line += L", writing the verdict";
    line += L", last step " + elapsed_text(age) + L" ago";
    if (!p.detail.empty()) line += L": " + p.detail;
    return line + L"\r\n";
}

static void report_progress(const ug_restore_progress& p, long long elapsed_s, void* ctx) {
    (void)ctx;
    progress_out(progress_line(p, elapsed_s));
}

// Why the wait ended without a verdict, in terms a person can act on. The request
// may still be queued, may have expired, or may already be in the guard's hands;
// the three read differently and none of them is a failure. One short line each, so
// the window's result card can show the first four and the CLI can print them all.
static std::vector<std::wstring> pending_lines(const ug_restore_request& req, long long wait_s,
                                               const ug_restore_progress* last) {
    const long long now = ug_now_seconds();
    const std::wstring op = req.allow ? L"allow" : L"block";
    std::vector<std::wstring> lines;
    lines.push_back(L"the guard is still applying the " + op + L" after " + elapsed_text(wait_s) +
                    L": no verdict yet - pending, not failed");
    std::wstring request_text;
    std::wstring why;
    ug_restore_request on_disk;
    if (ug_read_request_text(g_data_dir, request_text, why) && !request_text.empty()) {
        if (ug_parse_request(request_text, on_disk, why) && on_disk.id == req.id) {
            if (now > on_disk.expires) {
                lines.push_back(L"the request expired before the guard started it; re-run the command");
            } else {
                lines.push_back(L"the request is still queued for the guard (expires in " +
                                elapsed_text(on_disk.expires - now) + L")");
            }
        } else {
            lines.push_back(L"another request is on disk now; this command's request is no longer queued");
        }
    } else {
        lines.push_back(L"the request is no longer on disk: the guard has taken it");
    }
    lines.push_back(L"the guard keeps working in the background; run --status in a minute to see the result");
    lines.push_back(L"pass --wait=<seconds> (" + std::to_wstring(UG_WAIT_MIN_S) + L".." +
                    std::to_wstring(UG_WAIT_MAX_S) + L") to wait longer next time");
    if (last && !last->id.empty()) {
        std::wstring trace = L"last progress " + elapsed_text(now - last->updated) + L" ago: " +
                             std::to_wstring(last->steps) + L" steps";
        if (!last->detail.empty()) trace += L" - " + last->detail;
        lines.push_back(trace);
    }
    return lines;
}

// One gate operation for the CLI and both window buttons. With the guard installed
// and reachable the work runs there, as SYSTEM, and this call returns the guard's
// verdict; otherwise the operation runs in this process and says what an
// administrator token cannot change. Returns the process exit code.
//
// wait_s is the whole budget for the verdict. A transition of the protected tasks
// takes minutes, so the caller waits while the guard publishes progress and exits 3
// only when the budget is spent with no verdict - never on the first quiet second.
static int gate_op(bool allow, bool force, op_result& r, long long wait_s) {
    r = op_result();
    // The app checks before it asks anyone, so a refused block is reported at once
    // with exit code 6 instead of travelling to the guard and back. The guard checks
    // again on its own side, because the request file could be older or written by
    // another caller.
    if (!allow && !block_allowed_by_activity(force, r)) {
        r.summary = L"block refused: Windows is servicing an update";
        r.ok = false;
        return UG_EXIT_UPDATE_IN_PROGRESS;
    }
    std::wstring why_here;
    if (guard_service_ready(true)) {
        ug_restore_request req;
        req.id = ug_new_request_id();
        req.allow = allow;
        req.force = force;
        req.created = ug_now_seconds();
        req.expires = req.created + UG_HANDSHAKE_TTL_S;
        std::wstring why;
        if (write_pending_request(req, why)) {
            nudge_guard();
            progress_out(L"[+0s] guard: " + std::wstring(allow ? L"allow" : L"block") +
                         L" request written; waiting up to " + elapsed_text(wait_s) +
                         L" for the verdict (--wait=<seconds> changes that)\r\n");
            ug_restore_ack ack;
            ug_restore_progress last;
            const DWORD budget_ms = static_cast<DWORD>(wait_s > 0 ? wait_s * 1000 : 1000);
            if (ug_wait_for_ack_ex(g_data_dir, req, budget_ms, 250, k_progress_print_ms, report_progress,
                                   nullptr, ack, why, &last)) {
                r.ok = ack.status == L"ok";
                r.summary = L"mode: " + ack.mode;
                r.note(r.summary);
                r.note(L"applied by the guard service, as SYSTEM");
                for (const auto& note : ack.notes) r.notes.push_back(note);
                if (!r.ok) {
                    r.failures.push_back(L"the guard reported: " + ack.status);
                    r.note(r.failures.back());
                }
                return ug_ack_exit_code(ack);
            }
            // The request is left in place: the guard may still be working on it, and
            // removing it would turn a slow restore into a half-done one.
            const std::vector<std::wstring> pending = pending_lines(req, wait_s, &last);
            if (!pending.empty()) {
                r.fail(pending.front());
                for (size_t i = 1; i < pending.size(); ++i) r.note(pending[i]);
            }
            r.pending = true;
            return UG_EXIT_NO_VERDICT;
        }
        why_here = L"the guard service could not be asked (" + why + L")";
    } else {
        why_here = L"the guard service is not installed or not running";
    }
    // No guard: do what an administrator can do here, and name what is out of reach.
    op_result local = allow ? apply_allow() : apply_block(force);
    local.notes.push_back(why_here +
                          L"; this operation ran as an administrator. Tasks Windows protects from "
                          L"administrators and launch-protected services can only be changed by the guard "
                          L"service, so install it (--install-guard) for a complete restore");
    r = local;
    return r.ok ? UG_EXIT_OK : UG_EXIT_INCOMPLETE;
}

// ---------------------------------------------------------------- service

static void svc_report(DWORD state, DWORD exit_code = NO_ERROR, DWORD wait_hint = 0) {
    g_svc_state.dwServiceType = SERVICE_WIN32_OWN_PROCESS;
    g_svc_state.dwCurrentState = state;
    g_svc_state.dwWin32ExitCode = exit_code;
    g_svc_state.dwWaitHint = wait_hint;
    g_svc_state.dwControlsAccepted = state == SERVICE_RUNNING ? SERVICE_ACCEPT_STOP | SERVICE_ACCEPT_SHUTDOWN : 0;
    if (g_svc_status) SetServiceStatus(g_svc_status, &g_svc_state);
}

static DWORD WINAPI svc_control(DWORD control, DWORD, void*, void*) {
    if (control == SERVICE_CONTROL_STOP || control == SERVICE_CONTROL_SHUTDOWN) {
        g_svc_stop = true;
        if (g_svc_event) SetEvent(g_svc_event);
        svc_report(SERVICE_STOP_PENDING, NO_ERROR, 5000);
        return NO_ERROR;
    }
    if (control == SERVICE_CONTROL_INTERROGATE) {
        SERVICE_STATUS current = g_svc_state;
        current.dwServiceType = SERVICE_WIN32_OWN_PROCESS;
        if (g_svc_status) SetServiceStatus(g_svc_status, &current);
        return NO_ERROR;
    }
    if (control == UG_SVC_CONTROL_RESTORE) {
        if (g_svc_wake) SetEvent(g_svc_wake);
        return NO_ERROR;
    }
    return ERROR_CALL_NOT_IMPLEMENTED;
}

// The restore itself, called from the service loop. A harness build can replace it
// so the handshake can be exercised without changing services or tasks.
#ifdef UPDATEGATE_HARNESS
static op_result (*g_harness_gate_op)(bool allow, bool force) = nullptr;
#endif
static op_result svc_gate_op(bool allow, bool force) {
#ifdef UPDATEGATE_HARNESS
    if (g_harness_gate_op) return g_harness_gate_op(allow, force);
#endif
    return allow ? apply_allow() : apply_block(force);
}

static bool svc_process_restore_request() {
    const std::wstring path = data_path(UG_REQUEST_FILE);
    if (GetFileAttributesW(path.c_str()) == INVALID_FILE_ATTRIBUTES) return false;
    if (g_svc_stop) return false;

    ug_restore_request req;
    std::wstring why;
    const ug_request_state state = read_pending_request(req, why);
    if (state == UG_REQUEST_NONE) return false;

    if (state == UG_REQUEST_REJECTED) {
        // Answer a request that names itself, so the caller gets a verdict instead
        // of a timeout, then remove it: a refused request must not linger and be
        // retried on the next tick.
        wchar_t buf[256];
        swprintf_s(buf, L"guard: refused a restore request (%.120s)", why.c_str());
        log_line(buf);
        if (!req.id.empty()) {
            ug_restore_ack ack;
            ack.id = req.id;
            ack.status = L"rejected";
            ack.mode = mode_text(read_mode());
            ack.finished = ug_now_seconds();
            ack.notes.push_back(L"the guard refused the request: " + why);
            std::wstring write_why;
            if (!ug_write_ack(g_data_dir, ack, write_why)) log_line(L"guard: cannot write the verdict");
        }
        // Delete by id so a newer request written in the meantime survives; a request
        // that could not be parsed at all is garbage and is removed outright.
        if (!ug_remove_request(g_data_dir, req.id)) {
            if (req.id.empty()) DeleteFileW(path.c_str());
        }
        return true;
    }

    wchar_t buf[160];
    swprintf_s(buf, L"guard: restore request %s accepted", req.allow ? L"allow" : L"block");
    log_line(buf);
    // Publish progress from here on: the caller is waiting for minutes, and the
    // steps it sees come from the operation itself, not from a guess.
    progress_begin(req.id, req.allow);
    op_result r = svc_gate_op(req.allow, req.force);
    progress_phase(L"finishing");
    ug_restore_ack ack;
    ack.id = req.id;
    ack.status = r.ok ? L"ok" : L"partial";
    ack.mode = mode_text(read_mode());
    ack.finished = ug_now_seconds();
    ack.notes = r.notes;
    std::wstring write_why;
    if (!ug_write_ack(g_data_dir, ack, write_why)) {
        log_line(L"guard: cannot write the verdict");
    }
    ug_remove_request(g_data_dir, req.id);
    progress_end();
    log_line(r.ok ? L"guard: restore request finished" : L"guard: restore request finished incomplete");
    return true;
}

static void WINAPI svc_main(DWORD, LPWSTR*) {
    g_svc_status = RegisterServiceCtrlHandlerExW(GUARD_SERVICE, svc_control, nullptr);
    if (!g_svc_status) return;
    svc_report(SERVICE_START_PENDING);
    svc_report(SERVICE_RUNNING);
    log_line(L"guard service started");
    g_svc_event = CreateEventW(nullptr, TRUE, FALSE, nullptr);
    g_svc_wake = CreateEventW(nullptr, TRUE, FALSE, nullptr);
    // Publish a measurement this process took itself, so status.ini never starts a
    // session with counters from an earlier run that this process cannot stand behind.
    // A failed measurement is published as stale rather than as a fresh 0/0.
    refresh_task_counters();
    write_status_file();
    ULONGLONG next_enforce = 0;
    int tick = 0;
    while (!g_svc_stop) {
        HANDLE waits[2] = {g_svc_event, g_svc_wake};
        const DWORD wait = WaitForMultipleObjects(2, waits, FALSE, k_idle_poll_ms);
        if (g_svc_stop) break;
        if (wait == WAIT_OBJECT_0 + 1) ResetEvent(g_svc_wake);
        if (svc_process_restore_request()) continue;
        const ULONGLONG now = GetTickCount64();
        if (mode_blocked() && now >= next_enforce) {
            enforce_quiet(tick % 10 == 0);
            tick++;
            next_enforce = now + k_enforce_interval_ms;
        }
    }
    if (g_svc_event) CloseHandle(g_svc_event);
    if (g_svc_wake) CloseHandle(g_svc_wake);
    log_line(L"guard service stopped");
    svc_report(SERVICE_STOPPED);
}

static int run_as_service() {
    SERVICE_TABLE_ENTRYW table[] = {{GUARD_SERVICE, svc_main}, {nullptr, nullptr}};
    if (!StartServiceCtrlDispatcherW(table)) return 1;
    return 0;
}

// ---------------------------------------------------------------- guard install

static op_result guard_install() {
    op_result r;
    std::wstring dir = g_exe_path;
    const size_t slash = dir.find_last_of(L'\\');
    if (slash == std::wstring::npos) dir.clear(); else dir.resize(slash);
    const ug_path_verdict verdict = ug_review_install_path(dir);
    if (verdict != UG_PATH_OK) {
        // A LocalSystem service must not run a binary a standard user can replace.
        log_line(verdict == UG_PATH_USER_WRITABLE
                     ? L"guard service refused: the executable is in a folder standard users can write to"
                     : L"guard service refused: the executable path could not be verified as administrator-only");
        r.fail(verdict == UG_PATH_USER_WRITABLE
                   ? L"guard service: refused, UpdateGate.exe is in a folder standard users can write to"
                   : L"guard service: refused, the executable path is not administrator-only");
        r.summary = L"guard service: install failed";
        return r;
    }
    SC_HANDLE scm = OpenSCManagerW(nullptr, nullptr, SC_MANAGER_ALL_ACCESS);
    if (!scm) {
        DWORD error = GetLastError();
        wchar_t buf[160];
        swprintf_s(buf, L"guard service: cannot open the service manager (error %lu)", error);
        log_failure(L"guard install", error);
        r.fail(buf);
        r.summary = L"guard service: install failed";
        return r;
    }
    std::wstring bin = L"\"" + g_exe_path + L"\" --svc";
    SC_HANDLE svc = CreateServiceW(scm, GUARD_SERVICE, L"UpdateGate Update Guard",
                                   SERVICE_ALL_ACCESS, SERVICE_WIN32_OWN_PROCESS,
                                   SERVICE_AUTO_START, SERVICE_ERROR_NORMAL, bin.c_str(),
                                   nullptr, nullptr, nullptr, L"LocalSystem", nullptr);
    DWORD last_error = 0;
    bool configured = true;
    if (!svc) {
        if (GetLastError() == ERROR_SERVICE_EXISTS) {
            svc = OpenServiceW(scm, GUARD_SERVICE, SERVICE_ALL_ACCESS);
            if (svc) {
                configured = ChangeServiceConfigW(svc, SERVICE_NO_CHANGE, SERVICE_AUTO_START, SERVICE_NO_CHANGE,
                                                  bin.c_str(), nullptr, nullptr, nullptr, nullptr, nullptr,
                                                  L"UpdateGate Update Guard") != FALSE;
                if (!configured) last_error = GetLastError();
            } else {
                last_error = GetLastError();
            }
        } else {
            last_error = GetLastError();
        }
    }
    bool ok = false;
    if (svc) {
        SERVICE_DESCRIPTIONW desc = {L"Keeps the Windows Update gate closed while UpdateGate is set to block."};
        ChangeServiceConfig2W(svc, SERVICE_CONFIG_DESCRIPTION, &desc);
        // Same registration function as the installer, and the same verification:
        // the recovery actions matter only if the SCM actually holds them.
        const bool recovery = ug_set_service_recovery(svc);
        if (!recovery) last_error = GetLastError();
        std::wstring recovery_why;
        const bool recovery_ok = recovery && ug_verify_service_recovery(svc, &recovery_why);
        if (!recovery_ok) {
            if (recovery_why.empty()) {
                recovery_why = recovery ? L"the actions were not readable back" : L"ChangeServiceConfig2 failed";
            }
            if (recovery && !last_error) last_error = ERROR_INVALID_DATA;
        }
        const bool started = StartServiceW(svc, 0, nullptr) != FALSE ||
                             GetLastError() == ERROR_SERVICE_ALREADY_RUNNING;
        if (!started) last_error = GetLastError();
        ok = configured && recovery_ok && started;
        if (!recovery_ok) {
            log_line(L"guard service: recovery actions were not registered");
            r.note(L"guard service: recovery actions could not be verified: " + recovery_why);
        }
        CloseServiceHandle(svc);
    }
    CloseServiceHandle(scm);
    if (ok) {
        r.summary = L"guard service: installed and running";
        r.note(r.summary);
        log_line(L"guard service installed");
    } else {
        if (!last_error) last_error = GetLastError();
        wchar_t buf[160];
        swprintf_s(buf, L"guard service: install failed (error %lu)", last_error);
        log_failure(L"guard install", last_error);
        r.fail(buf);
        r.summary = L"guard service: install failed";
    }
    return r;
}

static op_result guard_remove() {
    op_result r;
    SC_HANDLE scm = OpenSCManagerW(nullptr, nullptr, SC_MANAGER_ALL_ACCESS);
    if (!scm) {
        DWORD error = GetLastError();
        wchar_t buf[160];
        swprintf_s(buf, L"guard service: cannot open the service manager (error %lu)", error);
        log_failure(L"guard remove", error);
        r.fail(buf);
        r.summary = L"guard service: remove failed";
        return r;
    }
    SC_HANDLE svc = OpenServiceW(scm, GUARD_SERVICE, SERVICE_ALL_ACCESS);
    bool ok = false;
    DWORD last_error = 0;
    if (svc) {
        SERVICE_STATUS st = {};
        ControlService(svc, SERVICE_CONTROL_STOP, &st);
        for (int i = 0; i < 20; i++) {
            if (QueryServiceStatus(svc, &st) && st.dwCurrentState == SERVICE_STOPPED) break;
            Sleep(200);
        }
        ok = DeleteService(svc) != FALSE;
        if (!ok) last_error = GetLastError();
        CloseServiceHandle(svc);
    } else {
        last_error = GetLastError();
    }
    CloseServiceHandle(scm);
    if (ok) {
        r.summary = L"guard service: removed";
        r.note(r.summary);
        log_line(L"guard service removed");
    } else {
        if (!last_error) last_error = GetLastError();
        wchar_t buf[160];
        swprintf_s(buf, L"guard service: remove failed (error %lu)", last_error);
        log_failure(L"guard remove", last_error);
        r.fail(buf);
        r.summary = L"guard service: remove failed";
    }
    return r;
}

// ---------------------------------------------------------------- UI (custom drawn)

#include <gdiplus.h>
#include <dwmapi.h>
#include <commctrl.h>
#include <cstring>
#include "uiaccess.h"
#pragma comment(lib, "gdiplus.lib")
#pragma comment(lib, "dwmapi.lib")
#pragma comment(lib, "comctl32.lib")

using namespace Gdiplus;

// ---------------------------------------------------------------- run at login

static bool autostart_registered() {
    std::wstring command;
    return ug_autostart::read(HKEY_CURRENT_USER, ug_autostart::k_run_key, ug_autostart::k_run_value, command);
}

static bool autostart_set(bool enabled, std::wstring& why) {
    DWORD error = 0;
    const bool ok = enabled
        ? ug_autostart::write(HKEY_CURRENT_USER, ug_autostart::k_run_key, ug_autostart::k_run_value,
                              ug_autostart::command_for(g_exe_path), &error)
        : ug_autostart::remove(HKEY_CURRENT_USER, ug_autostart::k_run_key, ug_autostart::k_run_value, &error);
    if (!ok) {
        wchar_t buf[64];
        swprintf_s(buf, L"registry error %lu", error);
        why = buf;
    }
    return ok;
}

static ULONG_PTR g_gdi_token = 0;
static float g_scale = 1.0f;

namespace ui {

struct svc_state {
    DWORD start = SERVICE_NO_CHANGE;
    DWORD state = 0;
    bool state_known = false;
    bool ok = false;
};

struct model {
    gate_mode mode = gate_mode::allowed;
    gate_mode intent = gate_mode::allowed;
    svc_state wu, uso, medic;
    int tasks_disabled = 0;
    int tasks_total = 0;
    long long tasks_measured_at = 0;
    bool tasks_stale = true;      // status.ini says the numbers are not a measurement
    bool tasks_fresh = false;     // ...and the measurement is recent enough to show as current
    bool medic_protected = false; // WaaSMedicSvc is launch-protected, so it stays disabled
    bool guard_installed = false;
    bool guard_running = false;
    bool autostart = false;
    bool has_result = false;
    bool last_ok = true;
    bool last_pending = false;  // the last operation is still running in the guard
    std::vector<std::wstring> notes;
    std::wstring clock;
    std::wstring last_log;
    std::wstring last_intervention;
};

static const Color k_bg(0x0B, 0x0D, 0x10);
static const Color k_card(0x12, 0x16, 0x1C);
static const Color k_card_alt(0x17, 0x1C, 0x24);
static const Color k_border(0x24, 0x2A, 0x34);
static const Color k_text(0xE7, 0xEB, 0xF1);
static const Color k_sub(0x8C, 0x95, 0xA4);
static const Color k_green(0x2B, 0xD5, 0x76);
static const Color k_red(0xE5, 0x48, 0x4D);
static const Color k_amber(0xF2, 0xA6, 0x3B);
static const Color k_blue(0x4C, 0x8D, 0xF6);
static const Color k_dim(0x3A, 0x41, 0x4D);
static const Color k_dim_a(0x6C, 0x76, 0x86);

static float S(float v) { return v * g_scale; }
static RectF R(float x, float y, float w, float h) {
    return RectF(S(x), S(y), S(w), S(h));
}

static void round_rect(GraphicsPath& path, const RectF& r, float radius) {
    float d = radius * 2;
    path.AddArc(r.X, r.Y, d, d, 180.0f, 90.0f);
    path.AddArc(r.GetRight() - d, r.Y, d, d, 270.0f, 90.0f);
    path.AddArc(r.GetRight() - d, r.GetBottom() - d, d, d, 0.0f, 90.0f);
    path.AddArc(r.X, r.GetBottom() - d, d, d, 90.0f, 90.0f);
    path.CloseFigure();
}

static void fill_round(Graphics& g, const RectF& r, float radius, const Color& fill, const Color& border) {
    GraphicsPath path;
    round_rect(path, r, radius);
    SolidBrush brush(fill);
    g.FillPath(&brush, &path);
    if (border.GetA() > 0) {
        Pen pen(border, 1.0f);
        g.DrawPath(&pen, &path);
    }
}

static void label(Graphics& g, const std::wstring& text, const RectF& r, float size, const Color& color,
                   bool bold = false, bool rtl = false, StringAlignment align = StringAlignmentNear) {
    FontFamily family(L"Segoe UI");
    Font font(&family, size * g_scale, bold ? FontStyleBold : FontStyleRegular, UnitPixel);
    StringFormat fmt;
    fmt.SetAlignment(align);
    fmt.SetLineAlignment(StringAlignmentNear);
    if (rtl) fmt.SetFormatFlags(StringFormatFlagsDirectionRightToLeft);
    SolidBrush brush(color);
    g.DrawString(text.c_str(), (INT)text.size(), &font, r, &fmt, &brush);
}

static void dot(Graphics& g, float x, float y, float radius, const Color& color) {
    SolidBrush brush(color);
    g.FillEllipse(&brush, S(x) - S(radius), S(y) - S(radius), S(radius * 2), S(radius * 2));
}

// The window does not enumerate tasks on every repaint (one full schtasks pass took
// 2.6 s on the machine this was measured on), so it shows the counters the guard or
// the last operation published, together with their age (see evaluate_counters).

// Everything the window shows is derived from one snapshot instead of being read
// piecemeal: `status` carries the counters and, while fresh, the service start
// types; `live` carries whatever the SCM had to answer. Pure, so a harness can
// feed it fresh, stale and missing files without touching the machine.
static void derive_model(model& m, gate_mode intent, const status_file& status,
                         const scm_snapshot& live, bool status_fresh, long long now) {
    m.intent = intent;
    m.tasks_disabled = status.counters.disabled;
    m.tasks_total = status.counters.total;
    m.tasks_measured_at = status.counters.measured_at;
    m.tasks_stale = status.counters.stale || status.counters.measured_at == 0;
    const counter_view counters =
        evaluate_counters(m.tasks_total, m.tasks_stale, m.tasks_measured_at, now);
    m.tasks_fresh = counters.fresh;
    // Beyond the usable window the counters no longer decide what the machine is doing.
    const bool counters_usable = counters.usable;

    svc_state* rows[3] = {&m.wu, &m.uso, &m.medic};
    for (int i = 0; i < 3; i++) {
        svc_state& row = *rows[i];
        row.start = 0;
        row.state = 0;
        row.state_known = false;
        row.ok = false;
        if (live.services_known[i]) {
            row.start = live.starts[i];
            // The same SCM pass read the running state, so it is shown as measured.
            row.state = live.states[i];
            row.state_known = true;
            row.ok = true;
        } else if (status_fresh && status.starts_known[i]) {
            row.start = status.starts[i];
            row.ok = true;
        }
    }

    bool services_known = m.wu.ok && m.uso.ok && m.medic.ok;
    bool all_disabled = services_known && m.wu.start == SERVICE_DISABLED &&
                        m.uso.start == SERVICE_DISABLED && m.medic.start == SERVICE_DISABLED;
    // A launch-protected service cannot be re-enabled by anybody but Windows itself,
    // so its disabled state does not make the gate "partial" once everything else is
    // restored; it is reported on its own row instead.
    m.medic_protected = m.medic.ok && m.medic.start == SERVICE_DISABLED &&
                        (live.services_known[2] ? live.launch_level[2] != 0 : status.medic_protected);
    const bool any_restorable_disabled = (m.wu.ok && m.wu.start == SERVICE_DISABLED) ||
                                         (m.uso.ok && m.uso.start == SERVICE_DISABLED) ||
                                         (m.medic.ok && m.medic.start == SERVICE_DISABLED && !m.medic_protected);
    // Only a fresh measurement may claim the gate is closed: a stale status.ini can
    // describe a machine whose guard stopped minutes ago, and the services alone do
    // not say whether Windows re-enabled a task behind it.
    bool tasks_all_disabled = counters.fresh && m.tasks_disabled == m.tasks_total;
    if (all_disabled && tasks_all_disabled) m.mode = gate_mode::blocked;
    else if (services_known && !any_restorable_disabled && m.intent == gate_mode::allowed) m.mode = gate_mode::allowed;
    else m.mode = gate_mode::partial;
    if (!m.has_result) {
        m.notes.clear();
        if (m.mode == gate_mode::partial) {
            m.notes = read_mode_reasons();
            if (m.notes.empty()) {
                if (!services_known) m.notes.push_back(L"service state could not be read");
                if (any_restorable_disabled && !all_disabled) m.notes.push_back(L"only some update services are disabled");
                if (m.tasks_total == 0) m.notes.push_back(L"the task counters were never measured");
                else if (!counters_usable) m.notes.push_back(L"the task counters are stale; run --status to measure them");
                else if (!counters.fresh) m.notes.push_back(L"the task counters are old; run --status to measure them");
                else if (m.tasks_disabled < m.tasks_total) m.notes.push_back(L"some tracked update tasks are still enabled");
                if (m.medic_protected && m.intent == gate_mode::allowed)
                    m.notes.push_back(L"WaaSMedicSvc is launch-protected and stays disabled; Windows Update works without it");
            }
        }
    }
    m.guard_installed = live.guard_installed;
    m.guard_running = live.guard_running;
}

static void read_model(model& m) {
    const status_file status = read_status_file();
    const long long now = ug_now_seconds();
    const long long age = status.modified_at > 0 ? now - status.modified_at : -1;
    const bool status_fresh = status.present && age >= 0 && age <= k_status_fresh_s &&
                              status.starts_known[0] && status.starts_known[1] && status.starts_known[2];
    // One SCM pass for the guard always; for the services only when status.ini is
    // stale, incomplete, or its writer is not running to keep it current.
    const scm_snapshot live = query_scm_snapshot(!status_fresh);
    derive_model(m, read_mode(), status, live, status_fresh, now);
    m.autostart = autostart_registered();

    SYSTEMTIME st;
    GetLocalTime(&st);
    wchar_t buf[32];
    swprintf_s(buf, L"%02u:%02u", st.wHour, st.wMinute);
    m.clock = buf;
    // Only the tail of the log is read, and only complete lines are shown, so a
    // repaint does not touch the whole file; the intervention counters need the
    // current log and one rotated file, because a count continues across rotation.
    m.last_log.clear();
    m.last_intervention.clear();
    m.last_log = last_complete_line(read_text_tail(data_path(L"guard.log"), 4096));
    intervention last;
    if (last_intervention_in(read_text(data_path(L"guard.log")), last) ||
        last_intervention_in(read_text(data_path(L"guard.log.1")), last)) {
        m.last_intervention = last.kind + L" " + last.target + L" x" + std::to_wstring(last.count) +
                              (last.when.empty() ? L"" : L"  " + last.when);
    }
}

static std::wstring signature(const model& m) {
    wchar_t buf[300];
    const long long age_min = m.tasks_measured_at > 0 ? (ug_now_seconds() - m.tasks_measured_at) / 60 : -1;
    unsigned intervention_hash = 0;
    for (const wchar_t c : m.last_intervention) intervention_hash = intervention_hash * 31u + (unsigned)c;
    swprintf_s(buf, L"%d|%u|%u|%u|%d|%d|%d|%d|%s|%d|%d|%d|%d|%lld|%d|%d|%u",
               (int)m.mode, m.wu.start, m.uso.start, m.medic.start,
               m.tasks_disabled, m.tasks_total, m.guard_installed ? 1 : 0, m.guard_running ? 1 : 0,
               m.clock.c_str(), m.wu.ok ? 1 : 0, (int)m.notes.size(), m.tasks_stale ? 1 : 0,
               m.medic_protected ? 1 : 0, age_min, m.autostart ? 1 : 0, m.last_pending ? 1 : 0,
               intervention_hash);
    return buf;
}

// Painted regions that accept input. The ids are shared by hit testing, the
// focus order and the accessibility annotations, so all three address the same
// control.
enum {
    id_none = 0,
    id_block = 1,
    id_allow = 2,
    id_copy = 3,
    id_log = 4,
    id_guard = 6,
    id_login = 7,
};

// Tab/arrow order: the two gate buttons, the guard action, the run-at-login
// toggle, then the two inspection actions in the last-event card.
static const int k_focus_ids[] = {id_block, id_allow, id_guard, id_login, id_copy, id_log};
static const int k_focus_count = 6;

static const float k_min_w = 600;   // logical px: two Persian button captions per row
static const float k_min_h = 636;   // logical px: every card at its own minimum height

struct geometry {
    RectF hero, list, event, notes;
    RectF block, allow, guard_btn, login, copy, open_log;
};

// Everything is laid out in logical (96-DPI) pixels and only converted to device
// pixels while painting, so a resize and a DPI change move the same rectangles.
// Widths stretch with the window; heights do too, except the fixed header, hero
// and button rows. The notes card takes all remaining height, so the layout
// fills the window instead of leaving a dead strip at the bottom.
static geometry layout(float w, float h) {
    float pad = w < 680 ? 20.0f : 28.0f;
    float card_w = w - pad * 2;
    float gap = 12.0f;
    float bw = (card_w - gap) / 2;
    geometry geo;
    geo.hero = RectF(pad, 74, card_w, 98);
    geo.block = RectF(pad, 184, bw, 56);
    geo.allow = RectF(pad + bw + gap, 184, bw, 56);
    geo.list = RectF(pad, 252, card_w, 128);
    geo.guard_btn = RectF(pad, 392, 170, 32);
    geo.login = RectF(pad + 182, 392, 196, 32);
    geo.event = RectF(pad, 428, card_w, 86);
    geo.copy = RectF(pad + card_w - 212, 445, 98, 30);
    geo.open_log = RectF(pad + card_w - 108, 445, 98, 30);
    float notes_h = h - 522 - 18;
    if (notes_h < 96) notes_h = 96;
    geo.notes = RectF(pad, 522, card_w, notes_h);
    return geo;
}

static RectF control_rect(const geometry& geo, int id) {
    switch (id) {
    case id_block: return geo.block;
    case id_allow: return geo.allow;
    case id_guard: return geo.guard_btn;
    case id_login: return geo.login;
    case id_copy: return geo.copy;
    case id_log: return geo.open_log;
    default: return RectF(0, 0, 0, 0);
    }
}

static int focus_index(int id) {
    for (int i = 0; i < k_focus_count; i++)
        if (k_focus_ids[i] == id) return i;
    return -1;
}

// Wraps around the focus order. An id outside the order (0 at startup, or a
// control that just disappeared) starts at the first control going forward and
// at the last one going backward, which is what a first Tab or Shift+Tab should
// do.
static int focus_move(int id, int delta) {
    int i = focus_index(id);
    if (i < 0) return delta >= 0 ? k_focus_ids[0] : k_focus_ids[k_focus_count - 1];
    int next = (i + delta) % k_focus_count;
    if (next < 0) next += k_focus_count;
    return k_focus_ids[next];
}

static int focus_first() { return k_focus_ids[0]; }
static int focus_last() { return k_focus_ids[k_focus_count - 1]; }

enum ui_event {
    event_none = 0,
    event_activate,
    event_hide,
};

struct key_result {
    int focus;
    ui_event event;
};

// The keyboard state machine: Tab/Shift+Tab and the arrows move the focus
// target, Enter/Space activate it, Escape hides the window back to the tray.
// Pure, so a harness can drive it without a window or any system state.
static key_result key_handle(int focus, UINT vk, bool shift, bool repeat) {
    key_result r = {focus, event_none};
    switch (vk) {
    case VK_TAB: r.focus = focus_move(focus, shift ? -1 : 1); break;
    case VK_LEFT:
    case VK_UP: r.focus = focus_move(focus, -1); break;
    case VK_RIGHT:
    case VK_DOWN: r.focus = focus_move(focus, 1); break;
    case VK_HOME: r.focus = focus_first(); break;
    case VK_END: r.focus = focus_last(); break;
    case VK_RETURN:
    case VK_SPACE:
        if (!repeat && focus != id_none) r.event = event_activate;
        break;
    case VK_ESCAPE: r.event = event_hide; break;
    default: break;
    }
    return r;
}

static const wchar_t* control_name(int id, const model& m) {
    switch (id) {
    case id_block: return L"غیرفعال کردن آپدیت‌ها";
    case id_allow: return L"فعال کردن آپدیت‌ها";
    case id_guard: return m.guard_installed ? L"حذف سرویس نگهبان" : L"نصب سرویس نگهبان";
    case id_login: return m.autostart ? L"اجرا در ورود: روشن" : L"اجرا در ورود: خاموش";
    case id_copy: return L"کپی وضعیت";
    case id_log: return L"بازکردن لاگ";
    default: return L"";
    }
}

static std::wstring start_phrase(const svc_state& s) {
    if (!s.ok) return L"ناشناخته";
    if (s.start == SERVICE_DISABLED) return L"غیرفعال";
    if (s.start == SERVICE_AUTO_START) return L"خودکار";
    if (s.start == SERVICE_DEMAND_START) return L"دستی";
    return L"دیگر";
}

static std::wstring state_phrase(const svc_state& s) {
    if (!s.ok) return L"ناشناخته";
    if (s.state == SERVICE_RUNNING) return L"در حال اجرا";
    if (s.state == SERVICE_STOPPED) return L"متوقف";
    return L"در حال تغییر";
}

static std::wstring tasks_line(const model& m) {
    if (m.tasks_total <= 0) return L"آمار تسک‌ها هنوز خوانده نشده است";
    std::wstring text = std::to_wstring(m.tasks_disabled) + L" از " + std::to_wstring(m.tasks_total) +
                        L" تسک غیرفعال";
    if (m.tasks_fresh) {
        long long minutes = 0;
        if (m.tasks_measured_at > 0) {
            minutes = (ug_now_seconds() - m.tasks_measured_at) / 60;
            if (minutes < 0) minutes = 0;
        }
        text += minutes <= 0 ? L" — همین حالا سنجیده شد"
                             : L" — سنجیده‌شده " + std::to_wstring(minutes) + L" دقیقه پیش";
    } else {
        text += L" — این آمار کهنه است";
    }
    return text;
}

// The text the "copy status" action puts on the clipboard: exactly what the
// window shows, with the full last event and the log path, built from the model
// it already has instead of running a fresh task sweep on the UI thread.
static std::wstring status_text(const model& m) {
    const wchar_t* mode_fa = m.mode == gate_mode::blocked ? L"قفل" :
                             m.mode == gate_mode::allowed ? L"آزاد" : L"ناقص";
    std::wstring out = L"UpdateGate — وضعیت\r\n";
    out += L"حالت: " + std::wstring(mode_fa) + L"\r\n";
    out += L"wuauserv: " + start_phrase(m.wu) + L" / " + state_phrase(m.wu) + L"\r\n";
    out += L"UsoSvc: " + start_phrase(m.uso) + L" / " + state_phrase(m.uso) + L"\r\n";
    out += L"WaaSMedicSvc: " + start_phrase(m.medic) + L" / " + state_phrase(m.medic);
    if (m.medic_protected) out += L" (محافظت‌شده)";
    out += L"\r\n";
    out += L"تسک‌ها: " + tasks_line(m) + L"\r\n";
    out += L"نگهبان: " + (m.guard_running ? std::wstring(L"نصب و در حال اجرا") :
                          m.guard_installed ? std::wstring(L"نصب، اجرا نمی‌شود") : std::wstring(L"نصب نیست")) +
           L"\r\n";
    out += L"آخرین رویداد: " + (m.last_log.empty() ? std::wstring(L"ثبت نشده") : m.last_log) + L"\r\n";
    out += L"لاگ: " + data_path(L"guard.log") + L"\r\n";
    return out;
}

static void focus_ring(Graphics& g, const RectF& r) {
    float inset = 3.0f * g_scale;
    RectF ring(r.X - inset, r.Y - inset, r.Width + inset * 2, r.Height + inset * 2);
    GraphicsPath path;
    round_rect(path, ring, 15 * g_scale);
    Pen pen(k_blue, 2.0f * g_scale);
    g.DrawPath(&pen, &path);
}

static void draw(Graphics& g, float w, float h, const model& m, int hover, int focus, ug_confirm_action confirm) {
    g.Clear(k_bg);
    g.SetSmoothingMode(SmoothingModeAntiAlias);
    g.SetTextRenderingHint(TextRenderingHintClearTypeGridFit);

    float pad = w < 680 ? 20.0f : 28.0f;
    float card_w = w - pad * 2;
    geometry geo = layout(w, h);
    bool locked = m.mode == gate_mode::blocked;
    bool open = m.mode == gate_mode::allowed;

    label(g, L"UpdateGate", R(pad, 14, 300, 36), 25, k_text, true);
    label(g, L"کنترل آپدیت ویندوز", R(pad, 50, card_w, 18), 12, k_sub, false, true);

    RectF hero = R(geo.hero.X, geo.hero.Y, geo.hero.Width, geo.hero.Height);
    fill_round(g, hero, 12 * g_scale, k_card, k_border);
    const wchar_t* hero_title = locked ? L"آپدیت‌های ویندوز قفل است" :
                                open ? L"آپدیت‌های ویندوز باز است" :
                                (m.has_result && !m.last_ok) ? L"عملیات کامل نشد" :
                                (m.intent == gate_mode::allowed ? L"بخشی از آپدیت‌ها غیرفعال است" : L"قفل به‌طور کامل اعمال نشد");
    const wchar_t* hero_body = locked ? L"ویندوز نمی‌تواند به‌روزرسانی نصب کند. برای اجازه دادن، دکمه‌ی سبز را بزن." :
                               open ? L"ویندوز می‌تواند به‌روزرسانی نصب کند. برای بستن، دکمه‌ی قرمز را بزن." :
                               L"وضعیت ناقص است؛ بخشی از سرویس‌ها یا تسک‌های آپدیت در وضعیت مورد انتظار نیستند.";
    Color hero_color = locked ? k_red : open ? k_green : k_amber;
    label(g, hero_title, R(pad + 24, geo.hero.Y + 22, card_w - 48, 32), 20, hero_color, true, true);
    label(g, hero_body, R(pad + 24, geo.hero.Y + 62, card_w - 48, 20), 12, k_sub, false, true);

    auto button = [&](const RectF& lr, const std::wstring& text, const Color& fill, int id) {
        RectF r = R(lr.X, lr.Y, lr.Width, lr.Height);
        Color c = fill;
        if (hover == id)
            c = Color(min(255, fill.GetR() + 20), min(255, fill.GetG() + 20), min(255, fill.GetB() + 20));
        fill_round(g, r, 12 * g_scale, c, Color(0, 0, 0, 0));
        if (focus == id) focus_ring(g, r);
        label(g, text, RectF(r.X, r.Y + S(14), r.Width, S(30)), 15, Color(255, 255, 255), true, true,
              StringAlignmentCenter);
    };
    const bool confirming = confirm != ug_confirm_action::none;
    std::wstring block_text = confirm == ug_confirm_action::block ? ug_confirm_armed_label(confirm)
                                                                  : std::wstring(L"غیرفعال کردن آپدیت‌ها");
    std::wstring allow_text = confirming ? std::wstring(L"لغو") : std::wstring(L"فعال کردن آپدیت‌ها");
    button(geo.block, block_text, k_red, id_block);
    button(geo.allow, allow_text, confirming ? k_card_alt : k_green, id_allow);

    RectF list = R(geo.list.X, geo.list.Y, geo.list.Width, geo.list.Height);
    fill_round(g, list, 12 * g_scale, k_card, k_border);
    struct row { const wchar_t* fa; const wchar_t* en; const svc_state* st; };
    row rows[3] = {
        {L"سرویس به‌روزرسانی ویندوز", L"wuauserv", &m.wu},
        {L"زمان‌بند به‌روزرسانی", L"UsoSvc", &m.uso},
        {L"سرویس محافظ به‌روزرسانی", L"WaaSMedicSvc", &m.medic},
    };
    for (int i = 0; i < 3; i++) {
        float y = geo.list.Y + 12.0f + (float)i * 30.0f;
        bool enabled = rows[i].st->ok && rows[i].st->start != SERVICE_DISABLED;
        // A launch-protected service that Windows refuses to re-enable is shown as a
        // limitation, not as a red "off" that contradicts an open gate.
        const bool exempt = !enabled && rows[i].st->ok && rows[i].st == &m.medic && m.medic_protected;
        dot(g, pad + 24, y + 8, 5,
            !rows[i].st->ok ? k_dim : enabled ? k_green : exempt ? k_amber : k_red);
        label(g, rows[i].fa, R(pad + 40, y, 260, 20), 13, k_text, false, true, StringAlignmentFar);
        const wchar_t* row_text = enabled ? L"فعال" : exempt ? L"غیرفعال (محافظت‌شده)" : L"غیرفعال";
        label(g, row_text, R(pad + card_w - 190, y, 160, 20), 12, enabled ? k_green : exempt ? k_amber : k_red,
              false, true, StringAlignmentFar);
    }
    label(g, tasks_line(m), R(pad + 24, geo.list.Y + 102, card_w - 48, 18), 11, m.tasks_fresh ? k_sub : k_amber,
          false, true);

    RectF guard_btn = R(geo.guard_btn.X, geo.guard_btn.Y, geo.guard_btn.Width, geo.guard_btn.Height);
    fill_round(g, guard_btn, 8 * g_scale, hover == id_guard ? k_card_alt : k_bg, k_border);
    if (focus == id_guard) focus_ring(g, guard_btn);
    label(g, m.guard_installed ? L"حذف سرویس نگهبان" : L"نصب سرویس نگهبان",
          RectF(guard_btn.X, guard_btn.Y + S(6), guard_btn.Width, S(18)), 11, k_sub, false, true,
          StringAlignmentCenter);
    float guard_x = geo.guard_btn.X + geo.guard_btn.Width + 16;
    dot(g, guard_x, geo.guard_btn.Y + 16, 5, m.guard_running ? k_green : k_dim);
    label(g, m.guard_running ? L"نگهبان فعال است و قفل را نگه می‌دارد"
                             : (m.guard_installed ? L"نگهبان نصب است ولی اجرا نمی‌شود" : L"نگهبان نصب نیست"),
          R(guard_x + 16, geo.guard_btn.Y + 8, card_w - (guard_x - pad) - 32, 18), 11, k_sub, false, true);

    RectF login_btn = R(geo.login.X, geo.login.Y, geo.login.Width, geo.login.Height);
    fill_round(g, login_btn, 8 * g_scale, hover == id_login ? k_card_alt : k_bg, k_border);
    if (focus == id_login) focus_ring(g, login_btn);
    dot(g, geo.login.X + 16, geo.login.Y + 16, 5, m.autostart ? k_green : k_dim);
    label(g, m.autostart ? L"اجرا در ورود: روشن" : L"اجرا در ورود: خاموش",
          RectF(login_btn.X + S(26), login_btn.Y + S(6), login_btn.Width - S(36), S(18)), 11, k_sub, false, true,
          StringAlignmentCenter);

    RectF event = R(geo.event.X, geo.event.Y, geo.event.Width, geo.event.Height);
    fill_round(g, event, 10 * g_scale, k_card, k_border);
    float event_text_w = geo.event.Width - 238;
    label(g, L"آخرین رویداد", R(geo.event.X + 14, geo.event.Y + 8, event_text_w, 16), 10, k_dim_a, false, true,
          StringAlignmentFar);
    std::wstring detail = m.last_log.empty() ? std::wstring(L"رویدادی در لاگ ثبت نشده است") : m.last_log;
    if (detail.size() > 360) detail = detail.substr(0, 357) + L"...";
    label(g, detail, R(geo.event.X + 14, geo.event.Y + 24, event_text_w, 34), 10.5f, k_sub, false, false);
    // The last corrective change gets its own row: a re-disable here means something
    // put an update service or task back while the gate was blocking.
    std::wstring intervention_text = m.last_intervention.empty() ? std::wstring(L"مداخله‌ای ثبت نشده است")
                                                                 : L"آخرین مداخله: " + m.last_intervention;
    label(g, intervention_text, R(geo.event.X + 14, geo.event.Y + 64, geo.event.Width - 28, 16), 10, k_dim_a,
          false, true);

    auto ghost = [&](const RectF& lr, const wchar_t* text, int id) {
        RectF r = R(lr.X, lr.Y, lr.Width, lr.Height);
        fill_round(g, r, 9 * g_scale, hover == id ? k_card_alt : k_card, k_border);
        if (focus == id) focus_ring(g, r);
        label(g, text, RectF(r.X, r.Y + S(8), r.Width, S(18)), 11, k_sub, false, true, StringAlignmentCenter);
    };
    ghost(geo.copy, L"کپی وضعیت", id_copy);
    ghost(geo.open_log, L"بازکردن لاگ", id_log);

    RectF notes_card = R(geo.notes.X, geo.notes.Y, geo.notes.Width, geo.notes.Height);
    fill_round(g, notes_card, 10 * g_scale, k_card, k_border);
    if (confirming) {
        // A confirmation, not a dialog: the consequences and the way back take over
        // the notes card, the armed button says what its second click does, and the
        // green button becomes the cancel.
        label(g, ug_confirm_title(confirm), R(geo.notes.X + 16, geo.notes.Y + 8, geo.notes.Width - 32, 18), 11,
              k_amber, true, true, StringAlignmentFar);
        label(g, ug_confirm_body(confirm) + L"\n" + ug_confirm_undo(confirm),
              R(geo.notes.X + 16, geo.notes.Y + 28, geo.notes.Width - 32, geo.notes.Height - 36), 10.5f, k_text, false,
              true, StringAlignmentFar);
    } else {
        bool failed = m.has_result && !m.last_ok;
        // A transition the guard is still working on is not a failure: the card says
        // it is pending instead of painting it red.
        bool pending = m.has_result && m.last_pending && !m.last_ok;
        const wchar_t* notes_title = pending ? L"نتیجه‌ی آخرین عملیات: در انتظار داوری" :
                                     failed ? L"نتیجه‌ی آخرین عملیات: ناقص" :
                                     m.has_result ? L"نتیجه‌ی آخرین عملیات: موفق" :
                                     m.mode == gate_mode::partial ? L"دلیل وضعیت ناقص" : L"گزارش وضعیت";
        Color title_color = pending   ? k_amber
                            : failed  ? k_red
                            : (!m.has_result && m.mode == gate_mode::partial) ? k_amber
                                                                             : k_sub;
        label(g, notes_title, R(geo.notes.X + 16, geo.notes.Y + 8, geo.notes.Width - 32, 18), 11, title_color, true,
              true, StringAlignmentFar);
        int capacity = (int)((geo.notes.Height - 28) / 17);
        if (capacity < 0) capacity = 0;
        int shown = (int)m.notes.size();
        if (shown > capacity) shown = capacity;
        for (int i = 0; i < shown; i++) {
            std::wstring line = m.notes[i];
            if (line.size() > 108) line = line.substr(0, 105) + L"...";
            label(g, line, R(geo.notes.X + 16, geo.notes.Y + 28.0f + (float)i * 17.0f, geo.notes.Width - 32, 16),
                  10.5f, k_dim_a, false, false);
        }
        if (shown == 0) {
            label(g, L"خطا یا هشداری ثبت نشده است.", R(geo.notes.X + 16, geo.notes.Y + 28, geo.notes.Width - 32, 16),
                  10.5f, k_dim_a, false, true, StringAlignmentFar);
        }
    }
}
static int hit_test(const geometry& geo, float x, float y) {
    for (int i = 0; i < k_focus_count; i++) {
        RectF r = control_rect(geo, k_focus_ids[i]);
        if (x >= r.X && x <= r.GetRight() && y >= r.Y && y <= r.GetBottom()) return k_focus_ids[i];
    }
    return id_none;
}

} // namespace ui

static ui::model g_model;
static int g_hover = 0;
static int g_focus = 0;         // id of the keyboard focus target, 0 when none
static bool g_has_focus = false;
static std::wstring g_sig;
// Destructive clicks are armed here first; see confirm.h for the transitions.
static ug_confirmer g_confirmer;
static HWND g_tip = nullptr;
static std::wstring g_tip_text;

static void record_result(const op_result& r) {
    g_model.has_result = true;
    g_model.last_ok = r.ok;
    g_model.last_pending = r.pending;
    g_model.notes.clear();
    if (!r.summary.empty()) g_model.notes.push_back(r.summary);
    // A documented exception (a launch-protected service that stays disabled) is
    // part of the result even when the operation succeeded, so the card must show it.
    for (const auto& exception : r.exceptions) {
        if (g_model.notes.size() >= 4) break;
        g_model.notes.push_back(exception);
    }
    if (!r.ok) {
        for (const auto& failure : r.failures) {
            if (g_model.notes.size() >= 4) break;
            g_model.notes.push_back(failure);
        }
    }
}

// Screen readers get a name and a role per painted region. Nothing else uses the
// annotations; the window stays a single owner-drawn client area.
static void annotate_controls(HWND hwnd) {
    ug_acc_region regions[6] = {
        {ui::id_block, ui::control_name(ui::id_block, g_model), ROLE_SYSTEM_PUSHBUTTON},
        {ui::id_allow, ui::control_name(ui::id_allow, g_model), ROLE_SYSTEM_PUSHBUTTON},
        {ui::id_guard, ui::control_name(ui::id_guard, g_model), ROLE_SYSTEM_PUSHBUTTON},
        {ui::id_login, ui::control_name(ui::id_login, g_model), ROLE_SYSTEM_PUSHBUTTON},
        {ui::id_copy, ui::control_name(ui::id_copy, g_model), ROLE_SYSTEM_PUSHBUTTON},
        {ui::id_log, ui::control_name(ui::id_log, g_model), ROLE_SYSTEM_PUSHBUTTON},
    };
    ug_acc_annotate(hwnd, regions, 6);
}

// The last-event card is one line plus a wrapped detail row, which still cannot
// show an arbitrarily long line; the tooltip carries it untruncated.
static std::wstring event_tooltip() {
    if (g_model.last_log.empty()) return L"رویدادی در لاگ ثبت نشده است.";
    return L"آخرین رویداد: " + g_model.last_log + L"  —  لاگ: " + data_path(L"guard.log");
}

static void tip_sync(HWND hwnd, bool add) {
    if (!g_tip) return;
    RECT client = {};
    GetClientRect(hwnd, &client);
    ui::geometry geo = ui::layout((float)client.right / g_scale, (float)client.bottom / g_scale);
    TOOLINFOW ti = {};
    ti.cbSize = sizeof(ti);
    ti.uFlags = TTF_SUBCLASS;
    ti.hwnd = hwnd;
    ti.uId = 1;
    ti.rect.left = (LONG)(geo.event.X * g_scale);
    ti.rect.top = (LONG)(geo.event.Y * g_scale);
    ti.rect.right = (LONG)(geo.event.GetRight() * g_scale);
    ti.rect.bottom = (LONG)(geo.event.GetBottom() * g_scale);
    g_tip_text = event_tooltip();
    ti.lpszText = const_cast<wchar_t*>(g_tip_text.c_str());
    if (add) SendMessageW(g_tip, TTM_ADDTOOLW, 0, (LPARAM)&ti);
    else SendMessageW(g_tip, TTM_NEWTOOLRECTW, 0, (LPARAM)&ti);
    SendMessageW(g_tip, TTM_UPDATETIPTEXTW, 0, (LPARAM)&ti);
}

static void tip_create(HWND hwnd) {
    if (g_tip) return;
    INITCOMMONCONTROLSEX icc = {sizeof(icc), ICC_WIN95_CLASSES};
    InitCommonControlsEx(&icc);
    g_tip = CreateWindowExW(WS_EX_TOPMOST, TOOLTIPS_CLASSW, nullptr, WS_POPUP | TTS_NOPREFIX | TTS_ALWAYSTIP,
                             0, 0, 0, 0, hwnd, nullptr, GetModuleHandleW(nullptr), nullptr);
    if (!g_tip) return;
    SetWindowPos(g_tip, HWND_TOPMOST, 0, 0, 0, 0, SWP_NOMOVE | SWP_NOSIZE | SWP_NOACTIVATE);
    SendMessageW(g_tip, TTM_SETMAXTIPWIDTH, 0, (LPARAM)(int)(520 * g_scale));
    tip_sync(hwnd, true);
}

static void copy_status(HWND hwnd) {
    std::wstring text = ui::status_text(g_model);
    if (!OpenClipboard(hwnd)) return;
    EmptyClipboard();
    size_t bytes = (text.size() + 1) * sizeof(wchar_t);
    HGLOBAL mem = GlobalAlloc(GMEM_MOVEABLE, bytes);
    if (mem) {
        void* dst = GlobalLock(mem);
        if (dst) {
            memcpy(dst, text.c_str(), bytes);
            GlobalUnlock(mem);
            if (!SetClipboardData(CF_UNICODETEXT, mem)) GlobalFree(mem);
        } else {
            GlobalFree(mem);
        }
    }
    CloseClipboard();
}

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

static void log_show(HWND owner) {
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

static void open_log(HWND hwnd) {
    log_show(hwnd);
}

// One activation path for the mouse, Tab+Enter and Space.
static void activate(HWND hwnd, int id) {
    if (id == ui::id_copy) {
        copy_status(hwnd);
        return;
    }
    if (id == ui::id_log) {
        open_log(hwnd);
        return;
    }
    // The red button and the guard's remove button change the whole machine, so
    // they are armed first: one click shows the consequences and the way back, the
    // second runs it. The green button is the cancel while anything is armed, and
    // any other click only cancels. The CLI keeps its single-step behaviour, and the
    // keyboard goes through this same function.
    const ug_confirm_action action = id == ui::id_block ? ug_confirm_action::block
                                      : (id == ui::id_guard && g_model.guard_installed)
                                            ? ug_confirm_action::guard_remove
                                            : ug_confirm_action::none;
    const ug_confirm_event event = g_confirmer.click(action, static_cast<long long>(GetTickCount64()));
    if (event == ug_confirm_event::armed || event == ug_confirm_event::disarmed) {
        InvalidateRect(hwnd, nullptr, FALSE);
        return;
    }
    if (id == ui::id_block || id == ui::id_allow) {
        // Shift+click on the red button is the window's --block --force: the refusal
        // note tells the operator about it when Windows is servicing.
        const bool force = id == ui::id_block && (GetKeyState(VK_SHIFT) & 0x8000) != 0;
        op_result r;
        // The window cannot repaint while it waits, so it keeps its short wait and
        // reports a still-running transition as pending; the guard carries on.
        gate_op(id == ui::id_allow, force, r, k_window_wait_s);
        record_result(r);
    } else if (id == ui::id_guard) {
        record_result(g_model.guard_installed ? guard_remove() : guard_install());
    } else if (id == ui::id_login) {
        op_result r;
        std::wstring why;
        const bool want = !g_model.autostart;
        if (autostart_set(want, why)) {
            r.summary = want ? L"run at login: on" : L"run at login: off";
            r.note(r.summary);
            log_line(want ? L"run at login enabled" : L"run at login disabled");
        } else {
            std::wstring message = L"run at login: " + why;
            r.fail(message);
            r.summary = L"run at login: not changed";
        }
        record_result(r);
    } else {
        return;
    }
    ui::read_model(g_model);
    g_sig = ui::signature(g_model);
    annotate_controls(hwnd);
    tip_sync(hwnd, false);
    InvalidateRect(hwnd, nullptr, FALSE);
}

#define WM_TRAY_MSG (WM_APP + 10)
#define WM_SHOW_APP (WM_APP + 11)

static NOTIFYICONDATAW g_nid;
static bool g_tray_added = false;
static int g_tray_attempts = 0;

static void tray_init(HWND hwnd) {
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

static bool tray_try_add() {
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
static void tray_add(HWND hwnd) {
    if (g_tray_added) return;
    tray_init(hwnd);
    if (tray_try_add()) return;
    g_tray_attempts = 0;
    SetTimer(hwnd, 2, 500, nullptr);
}

static void tray_remove() {
    if (!g_tray_added) return;
    Shell_NotifyIconW(NIM_DELETE, &g_nid);
    g_tray_added = false;
}

static void hide_to_tray(HWND hwnd) {
    tray_add(hwnd);
    // The viewer is owned by this window; leaving it on screen for an app that is
    // now hidden in the tray would be the only visible thing left of it.
    if (g_log_hwnd && IsWindow(g_log_hwnd)) DestroyWindow(g_log_hwnd);
    ShowWindow(hwnd, SW_HIDE);
    KillTimer(hwnd, 1);
}

static void restore_from_tray(HWND hwnd) {
    tray_remove();
    ShowWindow(hwnd, SW_SHOW);
    SetForegroundWindow(hwnd);
    SetFocus(hwnd);
    ui::read_model(g_model);
    g_sig = ui::signature(g_model);
    annotate_controls(hwnd);
    tip_sync(hwnd, false);
    SetTimer(hwnd, 1, k_ui_refresh_ms, nullptr);
    InvalidateRect(hwnd, nullptr, FALSE);
}

static void tray_menu(HWND hwnd) {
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
        restore_from_tray(hwnd);
    } else if (cmd == 2) {
        tray_remove();
        DestroyWindow(hwnd);
    }
}

static int hit_test_at(HWND hwnd, LPARAM lp) {
    RECT client = {};
    GetClientRect(hwnd, &client);
    float x = (float)GET_X_LPARAM(lp) / g_scale;
    float y = (float)GET_Y_LPARAM(lp) / g_scale;
    return ui::hit_test(ui::layout((float)client.right / g_scale, (float)client.bottom / g_scale), x, y);
}

static LRESULT WINAPI ui_proc(HWND hwnd, UINT msg, WPARAM wp, LPARAM lp) {
    switch (msg) {
    case WM_CREATE:
        SetTimer(hwnd, 1, k_ui_refresh_ms, nullptr);
        ui::read_model(g_model);
        g_sig = ui::signature(g_model);
        annotate_controls(hwnd);
        tip_create(hwnd);
        return 0;
    case WM_TIMER: {
        if (wp == 2) {
            if (tray_try_add()) {
                KillTimer(hwnd, 2);
            } else if (++g_tray_attempts >= 6) {
                log_line(L"tray icon could not be added");
                KillTimer(hwnd, 2);
            }
            return 0;
        }
        // The confirmation expires on its own even if the state never changes.
        const bool expired = g_confirmer.expired(static_cast<long long>(GetTickCount64()));
        ui::read_model(g_model);
        std::wstring sig = ui::signature(g_model);
        if (sig != g_sig || expired) {
            g_sig = sig;
            annotate_controls(hwnd);
            tip_sync(hwnd, false);
            InvalidateRect(hwnd, nullptr, FALSE);
        }
        return 0;
    }
    case WM_ERASEBKGND:
        return 1;
    case WM_PAINT: {
        PAINTSTRUCT ps;
        HDC dc = BeginPaint(hwnd, &ps);
        RECT client = {};
        GetClientRect(hwnd, &client);
        Graphics g(dc);
        ui::draw(g, (float)client.right / g_scale, (float)client.bottom / g_scale, g_model, g_hover,
                 g_has_focus ? g_focus : 0, g_confirmer.armed);
        EndPaint(hwnd, &ps);
        return 0;
    }
    case WM_SIZE:
        tip_sync(hwnd, false);
        InvalidateRect(hwnd, nullptr, FALSE);
        return 0;
    // The window handles its own Tab/arrow/Enter navigation, so the dialog
    // manager (if this window is ever placed in one) must not consume them.
    case WM_GETDLGCODE:
        return DLGC_WANTALLKEYS | DLGC_WANTARROWS | DLGC_WANTTAB;
    case WM_SETFOCUS:
        if (g_focus == ui::id_none) g_focus = ui::focus_first();
        g_has_focus = true;
        InvalidateRect(hwnd, nullptr, FALSE);
        return 0;
    case WM_KILLFOCUS:
        g_has_focus = false;
        InvalidateRect(hwnd, nullptr, FALSE);
        return 0;
    case WM_KEYDOWN: {
        ui::key_result key = ui::key_handle(g_focus, (UINT)wp, (GetKeyState(VK_SHIFT) & 0x8000) != 0,
                                           (lp & 0x40000000) != 0);
        if (key.event == ui::event_activate) activate(hwnd, g_focus);
        else if (key.event == ui::event_hide) hide_to_tray(hwnd);
        if (key.focus != g_focus) {
            g_focus = key.focus;
            InvalidateRect(hwnd, nullptr, FALSE);
        }
        return 0;
    }
    case WM_MOUSEMOVE: {
        int id = hit_test_at(hwnd, lp);
        if (id != g_hover) {
            g_hover = id;
            InvalidateRect(hwnd, nullptr, FALSE);
        }
        return 0;
    }
    case WM_LBUTTONUP: {
        int id = hit_test_at(hwnd, lp);
        if (id == ui::id_none) return 0;
        g_focus = id;
        activate(hwnd, id);
        return 0;
    }
    case WM_TRAY_MSG:
        ug_tray_dispatch(lp, [hwnd] { restore_from_tray(hwnd); }, [hwnd] { tray_menu(hwnd); });
        return 0;
    case WM_SHOW_APP:
        restore_from_tray(hwnd);
        return 0;
    case WM_DPICHANGED: {
        g_scale = (float)LOWORD(wp) / 96.0f;
        const RECT* suggested = reinterpret_cast<const RECT*>(lp);
        SetWindowPos(hwnd, nullptr, suggested->left, suggested->top, suggested->right - suggested->left,
                     suggested->bottom - suggested->top, SWP_NOZORDER | SWP_NOACTIVATE);
        SendMessageW(g_tip, TTM_SETMAXTIPWIDTH, 0, (LPARAM)(int)(520 * g_scale));
        tip_sync(hwnd, false);
        InvalidateRect(hwnd, nullptr, FALSE);
        return 0;
    }
    case WM_CLOSE:
        hide_to_tray(hwnd);
        return 0;
    case WM_DESTROY:
        if (g_tip) {
            DestroyWindow(g_tip);
            g_tip = nullptr;
        }
        ug_acc_shutdown();
        tray_remove();
        PostQuitMessage(0);
        return 0;
    case WM_GETMINMAXINFO: {
        auto* mmi = reinterpret_cast<MINMAXINFO*>(lp);
        // The window may now resize; only the minimum is imposed, and it is the
        // size at which layout() still keeps every card inside the client area.
        mmi->ptMinTrackSize.x = (LONG)(ui::k_min_w * g_scale);
        mmi->ptMinTrackSize.y = (LONG)(ui::k_min_h * g_scale);
        return 0;
    }
    }
    return DefWindowProcW(hwnd, msg, wp, lp);
}

static int run_gui(bool start_in_tray = false) {
    CreateMutexW(nullptr, FALSE, L"Local\\UpdateGateUI");
    if (GetLastError() == ERROR_ALREADY_EXISTS) {
        HWND existing = FindWindowW(L"UpdateGateWindow", nullptr);
        if (existing) PostMessageW(existing, WM_SHOW_APP, 0, 0);
        return 0;
    }
    GdiplusStartupInput gdi_input;
    if (GdiplusStartup(&g_gdi_token, &gdi_input, nullptr) != Status::Ok) return 1;
    CoInitializeEx(nullptr, COINIT_APARTMENTTHREADED);

    WNDCLASSEXW wc = {};
    wc.cbSize = sizeof(wc);
    wc.style = CS_HREDRAW | CS_VREDRAW;
    wc.lpfnWndProc = ui_proc;
    wc.hInstance = GetModuleHandleW(nullptr);
    wc.hCursor = LoadCursorW(nullptr, IDC_ARROW);
    wc.hbrBackground = nullptr;
    wc.hIcon = LoadIconW(wc.hInstance, MAKEINTRESOURCEW(100));
    wc.hIconSm = wc.hIcon;
    wc.lpszClassName = L"UpdateGateWindow";
    RegisterClassExW(&wc);

    // Compute the whole frame for the system DPI before the window exists. The old
    // code sized it with the DPI-unaware AdjustWindowRectEx and then resized it with
    // GetDpiForWindow + SetWindowPos after creation, which showed as a first-paint
    // jump on non-100% displays.
    const DWORD style = WS_CAPTION | WS_SYSMENU | WS_MINIMIZEBOX | WS_MAXIMIZEBOX | WS_THICKFRAME | WS_POPUP;
    const UINT dpi = GetDpiForSystem();
    g_scale = dpi / 96.0f;
    RECT rc = {0, 0, (LONG)(720 * g_scale), (LONG)(660 * g_scale)};
    AdjustWindowRectExForDpi(&rc, style, FALSE, 0, dpi);
    HWND hwnd = CreateWindowExW(0, L"UpdateGateWindow", L"UpdateGate", style,
                                CW_USEDEFAULT, CW_USEDEFAULT, rc.right - rc.left, rc.bottom - rc.top,
                                nullptr, nullptr, wc.hInstance, nullptr);
    if (!hwnd) return 1;

    // CW_USEDEFAULT places the window on the primary monitor, which is the monitor
    // GetDpiForSystem describes; a different window DPI is therefore a real
    // difference (a policy or a monitor change), fixed before the first paint.
    const UINT window_dpi = GetDpiForWindow(hwnd);
    if (window_dpi != 0 && window_dpi != dpi) {
        g_scale = window_dpi / 96.0f;
        RECT fixed = {0, 0, (LONG)(720 * g_scale), (LONG)(660 * g_scale)};
        AdjustWindowRectExForDpi(&fixed, style, FALSE, 0, window_dpi);
        SetWindowPos(hwnd, nullptr, 0, 0, fixed.right - fixed.left, fixed.bottom - fixed.top,
                     SWP_NOMOVE | SWP_NOZORDER | SWP_NOACTIVATE);
    }

    BOOL dark = TRUE;
    DwmSetWindowAttribute(hwnd, 20, &dark, sizeof(dark));
    DWORD corners = 2;
    DwmSetWindowAttribute(hwnd, 33, &corners, sizeof(corners));

    if (start_in_tray) {
        tray_add(hwnd);
        ShowWindow(hwnd, SW_HIDE);
        KillTimer(hwnd, 1);
    } else {
        ShowWindow(hwnd, SW_SHOWDEFAULT);
        UpdateWindow(hwnd);
        SetFocus(hwnd);
    }

    MSG msg;
    while (GetMessageW(&msg, nullptr, 0, 0) > 0) {
        TranslateMessage(&msg);
        DispatchMessageW(&msg);
    }
    ug_acc_shutdown();
    CoUninitialize();
    GdiplusShutdown(g_gdi_token);
    return 0;
}

static void out(const std::wstring& text) {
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

int WINAPI wWinMain(HINSTANCE, HINSTANCE, PWSTR, int) {
    wchar_t path[MAX_PATH] = {};
    GetModuleFileNameW(nullptr, path, MAX_PATH);
    g_exe_path = path;
    ensure_data_dir();

    int argc = 0;
    LPWSTR* argv = CommandLineToArgvW(GetCommandLineW(), &argc);
    std::vector<std::wstring> args;
    if (argv) {
        for (int i = 1; i < argc; i++) args.emplace_back(argv[i]);
        LocalFree(argv);
    }
    const std::wstring arg = args.empty() ? L"" : args[0];
    // --status is fast by default and measures only when status.ini cannot be
    // trusted; --full forces the measurement, and the output says which happened.
    const bool full_status = args.size() > 1 && args[1] == L"--full";

    if (arg == L"--svc") return run_as_service();
    if (arg == L"--status") { out(status_report(false, full_status)); return 0; }
    if (arg == L"--block" || arg == L"--allow") {
        // A malformed option is a request this command cannot form; say so instead
        // of falling through to the window with a typo in hand.
        const gate_args parsed = parse_gate_args(args);
        if (!parsed.ok) {
            out(parsed.error + L"\r\n");
            out(L"usage: UpdateGate.exe --allow|--block [--wait=<seconds>] [--force]\r\n");
            return k_exit_usage;
        }
        op_result r;
        const int code = gate_op(parsed.allow, parsed.force, r, parsed.wait_s);
        for (const auto& n : r.notes) out(n + L"\r\n");
        out(status_report(true));
        return code;
    }
    if (arg == L"--install-guard") {
        op_result r = guard_install();
        for (const auto& n : r.notes) out(n + L"\r\n");
        return r.ok ? 0 : 1;
    }
    if (arg == L"--remove-guard") {
        op_result r = guard_remove();
        for (const auto& n : r.notes) out(n + L"\r\n");
        return r.ok ? 0 : 1;
    }
    if (arg == L"--enforce") { enforce_quiet(true); return 0; }
    if (arg == L"--tray") return run_gui(true);
    if (arg.compare(0, 2, L"--") == 0) {
        out(L"unknown option: " + arg + L"\r\n");
        out(L"usage: UpdateGate.exe --status|--allow|--block|--install-guard|--remove-guard|--enforce|--tray\r\n");
        out(L"       UpdateGate.exe --allow|--block [--wait=<seconds>] [--force]\r\n");
        return k_exit_usage;
    }
    return run_gui();
}

