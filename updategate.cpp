// language: C++, file: updategate.cpp, target: Windows 10/11 x64, MSVC
// Two-button Windows Update gate with a resident watchdog service.
#include <windows.h>
#include <windowsx.h>
#include <shlobj.h>
#include <string>
#include <vector>
#include <map>
#include <cstdio>
#include <cwchar>

#pragma comment(lib, "user32.lib")
#pragma comment(lib, "advapi32.lib")
#pragma comment(lib, "shell32.lib")

#define APP_NAME L"UpdateGate"
#define GUARD_SERVICE L"UpdateGateGuard"
#define IDD_MAIN 101
#define IDC_STATUS 1001
#define IDC_BLOCK 1002
#define IDC_ALLOW 1003
#define IDC_INSTALL 1004
#define IDC_REMOVE 1005
#define IDC_LOG 1006
#define IDC_GUARD 1007

static SERVICE_STATUS_HANDLE g_svc_status = nullptr;
static SERVICE_STATUS g_svc_state = {};
static volatile bool g_svc_stop = false;
static HANDLE g_svc_event = nullptr;
static std::wstring g_data_dir;
static std::wstring g_exe_path;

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
    if (!CreateDirectoryW(g_data_dir.c_str(), nullptr) && GetLastError() != ERROR_ALREADY_EXISTS) return false;
    return true;
}

static std::wstring read_text(const std::wstring& path) {
    HANDLE h = CreateFileW(path.c_str(), GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE, nullptr,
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

static bool write_text(const std::wstring& path, const std::wstring& text) {
    HANDLE h = CreateFileW(path.c_str(), GENERIC_WRITE, 0, nullptr, CREATE_ALWAYS,
                            FILE_ATTRIBUTE_NORMAL, nullptr);
    if (h == INVALID_HANDLE_VALUE) return false;
    int need = WideCharToMultiByte(CP_UTF8, 0, text.c_str(), (int)text.size(), nullptr, 0, nullptr, nullptr);
    std::string data(need, '\0');
    WideCharToMultiByte(CP_UTF8, 0, text.c_str(), (int)text.size(), data.data(), need, nullptr, nullptr);
    DWORD wrote = 0;
    BOOL ok = WriteFile(h, data.data(), (DWORD)data.size(), &wrote, nullptr);
    CloseHandle(h);
    return ok == TRUE;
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

static bool service_start_type(const wchar_t* name, DWORD& start_type) {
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

static bool service_state(const wchar_t* name, DWORD& state) {
    SC_HANDLE scm = OpenSCManagerW(nullptr, nullptr, SC_MANAGER_CONNECT);
    if (!scm) return false;
    SC_HANDLE svc = OpenServiceW(scm, name, SERVICE_QUERY_STATUS);
    bool ok = false;
    if (svc) {
        SERVICE_STATUS st = {};
        if (QueryServiceStatus(svc, &st)) { state = st.dwCurrentState; ok = true; }
        CloseServiceHandle(svc);
    }
    CloseServiceHandle(scm);
    return ok;
}

static bool set_service_start(const wchar_t* name, DWORD start_type) {
    SC_HANDLE scm = OpenSCManagerW(nullptr, nullptr, SC_MANAGER_CONNECT);
    if (!scm) return false;
    SC_HANDLE svc = OpenServiceW(scm, name, SERVICE_CHANGE_CONFIG | SERVICE_STOP | SERVICE_QUERY_STATUS);
    bool ok = false;
    if (svc) {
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
        CloseServiceHandle(svc);
    }
    CloseServiceHandle(scm);
    return ok;
}


static bool force_service_start(const wchar_t* name, DWORD start) {
    if (!set_service_start(name, start)) return false;
    DWORD actual = 0;
    return service_start_type(name, actual) && actual == start;
}

static bool start_service(const wchar_t* name) {
    SC_HANDLE scm = OpenSCManagerW(nullptr, nullptr, SC_MANAGER_CONNECT);
    if (!scm) return false;
    SC_HANDLE svc = OpenServiceW(scm, name, SERVICE_START);
    bool ok = false;
    if (svc) { ok = StartServiceW(svc, 0, nullptr) != FALSE; CloseServiceHandle(svc); }
    CloseServiceHandle(scm);
    return ok;
}

// ---------------------------------------------------------------- tasks

struct task_info { std::wstring name; std::wstring status; };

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

static bool task_set_enabled(const std::wstring& name, bool enabled) {
    std::wstring cmd = L"schtasks.exe /change /tn \"" + name + L"\" " +
                       (enabled ? L"/enable" : L"/disable");
    std::string raw;
    DWORD code = (DWORD)-1;
    if (!run_capture(cmd, raw, &code)) return false;
    return code == 0;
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

static bool reg_write_dword(HKEY root, const wchar_t* sub, const wchar_t* name, DWORD value) {
    HKEY key = nullptr;
    if (RegCreateKeyExW(root, sub, 0, nullptr, 0, KEY_SET_VALUE, nullptr, &key, nullptr) != ERROR_SUCCESS)
        return false;
    bool ok = RegSetValueExW(key, name, 0, REG_DWORD, reinterpret_cast<const BYTE*>(&value),
                              sizeof(value)) == ERROR_SUCCESS;
    RegCloseKey(key);
    return ok;
}

static bool reg_delete_value(HKEY root, const wchar_t* sub, const wchar_t* name) {
    HKEY key = nullptr;
    if (RegOpenKeyExW(root, sub, 0, KEY_SET_VALUE, &key) != ERROR_SUCCESS) return false;
    bool ok = RegDeleteValueW(key, name) == ERROR_SUCCESS;
    RegCloseKey(key);
    return ok;
}

// ---------------------------------------------------------------- state

static bool mode_blocked() {
    std::wstring text = read_text(data_path(L"state.ini"));
    return text.find(L"Mode=blocked") != std::wstring::npos;
}

static void set_mode(bool blocked) {
    ensure_data_dir();
    write_text(data_path(L"state.ini"), blocked ? L"Mode=blocked\n" : L"Mode=allowed\n");
}

// ---------------------------------------------------------------- snapshot

struct snapshot {
    std::vector<std::pair<std::wstring, DWORD>> services;
    std::vector<std::pair<std::wstring, std::wstring>> tasks;
    reg_value no_auto_update = {false, 0};
    reg_value au_options = {false, 0};
    bool valid = false;
};

static const wchar_t* k_gated_services[] = {L"wuauserv", L"UsoSvc", L"WaaSMedicSvc"};

static snapshot load_snapshot() {
    snapshot s;
    std::wstring text = read_text(data_path(L"snapshot.ini"));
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
        } else if (line.rfind(L"reg_auoptions=", 0) == 0) {
            std::wstring v = line.substr(14);
            s.au_options.exists = v.rfind(L"absent", 0) != 0;
            s.au_options.value = (DWORD)_wtoi(v.c_str());
        }
    }
    s.valid = !s.services.empty();
    return s;
}

static void save_snapshot(const snapshot& s) {
    std::wstring text = L"# UpdateGate snapshot - original state before the first block\r\n";
    for (const auto& [name, start] : s.services) {
        text += L"svc=" + name + L"=" + std::to_wstring(start) + L"\r\n";
    }
    for (const auto& [name, status] : s.tasks) {
        text += L"task=" + name + L"=" + status + L"\r\n";
    }
    text += std::wstring(L"reg_noautoupdate=") +
            (s.no_auto_update.exists ? std::to_wstring(s.no_auto_update.value) : L"absent") + L"\r\n";
    text += std::wstring(L"reg_auoptions=") +
            (s.au_options.exists ? std::to_wstring(s.au_options.value) : L"absent") + L"\r\n";
    write_text(data_path(L"snapshot.ini"), text);
}

static snapshot take_snapshot() {
    snapshot s;
    for (const wchar_t* name : k_gated_services) {
        DWORD start = 0;
        if (service_start_type(name, start)) s.services.push_back({name, start});
    }
    for (const auto& t : enumerate_update_tasks()) s.tasks.push_back({t.name, t.status});
    s.no_auto_update = reg_read_dword(HKEY_LOCAL_MACHINE, AU_KEY, L"NoAutoUpdate");
    s.au_options = reg_read_dword(HKEY_LOCAL_MACHINE, AU_KEY, L"AUOptions");
    s.valid = true;
    return s;
}

// ---------------------------------------------------------------- engine

struct op_result {
    bool ok = true;
    std::vector<std::wstring> notes;
};

static int g_tasks_disabled = 0;
static int g_tasks_total = 0;
static void refresh_task_counters();
static void write_status_file();

static op_result apply_block() {
    op_result r;
    ensure_data_dir();
    snapshot snap = load_snapshot();
    if (!snap.valid) {
        snap = take_snapshot();
        save_snapshot(snap);
        r.notes.push_back(L"snapshot saved");
    }
    for (const wchar_t* name : k_gated_services) {
        if (!force_service_start(name, SERVICE_DISABLED)) {
            r.notes.push_back(std::wstring(L"service ") + name + L": change refused (protected?)");
        } else {
            r.notes.push_back(std::wstring(L"service ") + name + L": stopped and disabled");
        }
    }
    for (const auto& t : enumerate_update_tasks()) {
        if (t.status == L"Disabled") continue;
        if (task_set_enabled(t.name, false)) r.notes.push_back(L"task disabled: " + t.name);
        else r.notes.push_back(L"task refused: " + t.name);
    }
    if (reg_write_dword(HKEY_LOCAL_MACHINE, AU_KEY, L"NoAutoUpdate", 1)) r.notes.push_back(L"policy NoAutoUpdate=1");
    if (reg_write_dword(HKEY_LOCAL_MACHINE, AU_KEY, L"AUOptions", 1)) r.notes.push_back(L"policy AUOptions=1");
    set_mode(true);
    refresh_task_counters();
    write_status_file();
    SC_HANDLE scm = OpenSCManagerW(nullptr, nullptr, SC_MANAGER_CONNECT);
    if (scm) {
        SC_HANDLE svc = OpenServiceW(scm, GUARD_SERVICE, SERVICE_START | SERVICE_QUERY_STATUS);
        if (svc) {
            r.notes.push_back(L"guard service: enforcing the SYSTEM-owned items");
            StartServiceW(svc, 0, nullptr);
            CloseServiceHandle(svc);
        } else {
            r.notes.push_back(L"guard service not installed - SYSTEM-owned tasks were refused, install it for full coverage");
        }
        CloseServiceHandle(scm);
    }
    log_line(L"block applied");
    return r;
}

static op_result apply_allow() {
    op_result r;
    set_mode(false);
    snapshot snap = load_snapshot();
    if (!snap.valid) {
        r.notes.push_back(L"no snapshot found - nothing recorded to restore");
    } else {
        for (const auto& [name, start] : snap.services) {
            if (force_service_start(name.c_str(), start)) r.notes.push_back(L"service " + name + L": start type " + std::to_wstring(start));
            else r.notes.push_back(L"service " + name + L": restore refused");
        }
        for (const auto& [name, status] : snap.tasks) {
            bool was_enabled = status != L"Disabled";
            if (was_enabled && task_set_enabled(name, true)) r.notes.push_back(L"task enabled: " + name);
        }
        if (snap.no_auto_update.exists)
            reg_write_dword(HKEY_LOCAL_MACHINE, AU_KEY, L"NoAutoUpdate", snap.no_auto_update.value);
        else
            reg_delete_value(HKEY_LOCAL_MACHINE, AU_KEY, L"NoAutoUpdate");
        if (snap.au_options.exists)
            reg_write_dword(HKEY_LOCAL_MACHINE, AU_KEY, L"AUOptions", snap.au_options.value);
        else
            reg_delete_value(HKEY_LOCAL_MACHINE, AU_KEY, L"AUOptions");
        r.notes.push_back(L"policies restored");
    }
    start_service(L"wuauserv");
    start_service(L"UsoSvc");
    refresh_task_counters();
    write_status_file();
    log_line(L"allow applied");
    return r;
}



static void refresh_task_counters();
static void write_status_file();

static void write_status_file() {
    ensure_data_dir();
    std::wstring text;
    text += std::wstring(L"mode=") + (mode_blocked() ? L"blocked" : L"allowed") + L"\r\n";
    for (const wchar_t* name : k_gated_services) {
        DWORD start = 0;
        service_start_type(name, start);
        text += std::wstring(L"svc=") + name + L"=" + std::to_wstring(start) + L"\r\n";
    }
    reg_value nau = reg_read_dword(HKEY_LOCAL_MACHINE, AU_KEY, L"NoAutoUpdate");
    reg_value auo = reg_read_dword(HKEY_LOCAL_MACHINE, AU_KEY, L"AUOptions");
    text += std::wstring(L"noautoupdate=") + (nau.exists ? std::to_wstring(nau.value) : L"absent") + L"\r\n";
    text += std::wstring(L"auoptions=") + (auo.exists ? std::to_wstring(auo.value) : L"absent") + L"\r\n";
    text += std::wstring(L"tasks_disabled=") + std::to_wstring(g_tasks_disabled) + L"\r\n";
    text += std::wstring(L"tasks_total=") + std::to_wstring(g_tasks_total) + L"\r\n";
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

static void refresh_task_counters() {
    count_tasks(enumerate_update_tasks());
}

static void enforce_quiet(bool full) {
    for (const wchar_t* name : k_gated_services) {
        DWORD start = 0;
        if (service_start_type(name, start) && start != SERVICE_DISABLED) {
            if (force_service_start(name, SERVICE_DISABLED)) log_line(L"guard: re-disabled a service");
        }
    }
    if (full) {
        std::vector<task_info> tasks = enumerate_update_tasks();
        for (auto& t : tasks) {
            if (t.status == L"Disabled") continue;
            if (task_set_enabled(t.name, false)) {
                t.status = L"Disabled";
                log_line(L"guard: re-disabled a task");
            }
        }
        count_tasks(tasks);
    }
    reg_value nau = reg_read_dword(HKEY_LOCAL_MACHINE, AU_KEY, L"NoAutoUpdate");
    if (!nau.exists || nau.value != 1) reg_write_dword(HKEY_LOCAL_MACHINE, AU_KEY, L"NoAutoUpdate", 1);
    reg_value auo = reg_read_dword(HKEY_LOCAL_MACHINE, AU_KEY, L"AUOptions");
    if (!auo.exists || auo.value != 1) reg_write_dword(HKEY_LOCAL_MACHINE, AU_KEY, L"AUOptions", 1);
    write_status_file();
}

static std::wstring status_report(bool compact, bool persian = false) {
    std::wstring out;
    bool blocked = mode_blocked();
    out += persian ? (blocked ? L"حالت: قفل\r\n" : L"حالت: آزاد\r\n")
                    : (blocked ? L"mode: blocked\r\n" : L"mode: allowed\r\n");
    for (const wchar_t* name : k_gated_services) {
        DWORD start = 0, state = 0;
        service_start_type(name, start);
        service_state(name, state);
        const wchar_t* start_text = start == SERVICE_DISABLED ? L"disabled" :
                                    start == SERVICE_AUTO_START ? L"auto" :
                                    start == SERVICE_DEMAND_START ? L"manual" : L"other";
        const wchar_t* state_text = state == SERVICE_RUNNING ? L"running" :
                                    state == SERVICE_STOPPED ? L"stopped" : L"pending";
        out += std::wstring(name) + L": " + start_text + L" / " + state_text + L"\r\n";
    }
    reg_value nau = reg_read_dword(HKEY_LOCAL_MACHINE, AU_KEY, L"NoAutoUpdate");
    reg_value auo = reg_read_dword(HKEY_LOCAL_MACHINE, AU_KEY, L"AUOptions");
    out += std::wstring(L"policy NoAutoUpdate: ") + (nau.exists ? std::to_wstring(nau.value) : L"absent") + L"\r\n";
    out += std::wstring(L"policy AUOptions: ") + (auo.exists ? std::to_wstring(auo.value) : L"absent") + L"\r\n";
    int disabled = 0, total = 0;
    for (const auto& t : enumerate_update_tasks()) { total++; if (t.status == L"Disabled") disabled++; }
    out += L"tasks: " + std::to_wstring(disabled) + L"/" + std::to_wstring(total) + L" disabled\r\n";
    SC_HANDLE scm = OpenSCManagerW(nullptr, nullptr, SC_MANAGER_CONNECT);
    if (scm) {
        SC_HANDLE svc = OpenServiceW(scm, GUARD_SERVICE, SERVICE_QUERY_STATUS);
        out += svc ? L"guard service: installed\r\n" : L"guard service: not installed\r\n";
        if (svc) CloseServiceHandle(svc);
        CloseServiceHandle(scm);
    }
    if (!compact) {
        std::wstring log = read_text(data_path(L"guard.log"));
        if (!log.empty()) {
            size_t begin = log.size() > 2000 ? log.size() - 2000 : 0;
            out += L"\r\n--- log ---\r\n" + log.substr(begin);
        }
    }
    return out;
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
    return ERROR_CALL_NOT_IMPLEMENTED;
}

static void WINAPI svc_main(DWORD, LPWSTR*) {
    g_svc_status = RegisterServiceCtrlHandlerExW(GUARD_SERVICE, svc_control, nullptr);
    if (!g_svc_status) return;
    svc_report(SERVICE_START_PENDING);
    svc_report(SERVICE_RUNNING);
    log_line(L"guard service started");
    g_svc_event = CreateEventW(nullptr, TRUE, FALSE, nullptr);
    int tick = 0;
    while (!g_svc_stop) {
        if (mode_blocked()) {
            enforce_quiet(tick % 10 == 0);
            tick++;
        }
        if (!g_svc_event) { Sleep(30000); continue; }
        if (WaitForSingleObject(g_svc_event, 30000) == WAIT_OBJECT_0) break;
    }
    if (g_svc_event) CloseHandle(g_svc_event);
    log_line(L"guard service stopped");
    svc_report(SERVICE_STOPPED);
}

static int run_as_service() {
    SERVICE_TABLE_ENTRYW table[] = {{GUARD_SERVICE, svc_main}, {nullptr, nullptr}};
    if (!StartServiceCtrlDispatcherW(table)) return 1;
    return 0;
}

// ---------------------------------------------------------------- guard install

static bool set_service_recovery(SC_HANDLE svc) {
    SC_ACTION actions[3] = {
        {SC_ACTION_RESTART, 5000},
        {SC_ACTION_RESTART, 60000},
        {SC_ACTION_RESTART, 300000},
    };
    SERVICE_FAILURE_ACTIONSW failure = {};
    failure.dwResetPeriod = 24 * 60 * 60;
    failure.lpsaActions = actions;
    failure.cActions = (DWORD)(sizeof(actions) / sizeof(actions[0]));
    return ChangeServiceConfig2W(svc, SERVICE_CONFIG_FAILURE_ACTIONS, &failure) != FALSE;
}

static bool guard_install() {
    SC_HANDLE scm = OpenSCManagerW(nullptr, nullptr, SC_MANAGER_ALL_ACCESS);
    if (!scm) return false;
    std::wstring bin = L"\"" + g_exe_path + L"\" --svc";
    SC_HANDLE svc = CreateServiceW(scm, GUARD_SERVICE, L"UpdateGate Update Guard",
                                   SERVICE_ALL_ACCESS, SERVICE_WIN32_OWN_PROCESS,
                                   SERVICE_AUTO_START, SERVICE_ERROR_NORMAL, bin.c_str(),
                                   nullptr, nullptr, nullptr, L"LocalSystem", nullptr);
    bool configured = false;
    if (svc) {
        configured = true;
    } else if (GetLastError() == ERROR_SERVICE_EXISTS) {
        svc = OpenServiceW(scm, GUARD_SERVICE, SERVICE_ALL_ACCESS);
        if (svc) {
            configured = ChangeServiceConfigW(svc, SERVICE_NO_CHANGE, SERVICE_AUTO_START, SERVICE_NO_CHANGE,
                                              bin.c_str(), nullptr, nullptr, nullptr, nullptr, nullptr,
                                              L"UpdateGate Update Guard") != FALSE;
        }
    }
    bool ok = false;
    if (svc) {
        SERVICE_DESCRIPTIONW desc = {L"Keeps the Windows Update gate closed while UpdateGate is set to block."};
        ChangeServiceConfig2W(svc, SERVICE_CONFIG_DESCRIPTION, &desc);
        bool recovery = set_service_recovery(svc);
        bool started = StartServiceW(svc, 0, nullptr) != FALSE || GetLastError() == ERROR_SERVICE_ALREADY_RUNNING;
        ok = configured && recovery && started;
        CloseServiceHandle(svc);
    }
    CloseServiceHandle(scm);
    log_line(ok ? L"guard service installed" : L"guard service install failed");
    return ok;
}

static bool guard_remove() {
    SC_HANDLE scm = OpenSCManagerW(nullptr, nullptr, SC_MANAGER_ALL_ACCESS);
    if (!scm) return false;
    SC_HANDLE svc = OpenServiceW(scm, GUARD_SERVICE, SERVICE_ALL_ACCESS);
    bool ok = false;
    if (svc) {
        SERVICE_STATUS st = {};
        ControlService(svc, SERVICE_CONTROL_STOP, &st);
        for (int i = 0; i < 20; i++) {
            if (QueryServiceStatus(svc, &st) && st.dwCurrentState == SERVICE_STOPPED) break;
            Sleep(200);
        }
        ok = DeleteService(svc) != FALSE;
        CloseServiceHandle(svc);
    }
    CloseServiceHandle(scm);
    log_line(ok ? L"guard service removed" : L"guard service remove failed");
    return ok;
}

// ---------------------------------------------------------------- UI (custom drawn)

#include <gdiplus.h>
#include <dwmapi.h>
#pragma comment(lib, "gdiplus.lib")
#pragma comment(lib, "dwmapi.lib")

using namespace Gdiplus;

static ULONG_PTR g_gdi_token = 0;
static float g_scale = 1.0f;

namespace ui {

struct svc_state {
    DWORD start = SERVICE_NO_CHANGE;
    DWORD state = 0;
    bool ok = false;
};

struct model {
    bool blocked = false;
    svc_state wu, uso, medic;
    int tasks_disabled = 0;
    int tasks_total = 0;
    bool guard_installed = false;
    bool guard_running = false;
    std::wstring clock;
    std::wstring last_update;
    std::wstring last_log;
};

static const Color k_bg(0x0B, 0x0D, 0x10);
static const Color k_card(0x12, 0x16, 0x1C);
static const Color k_card_alt(0x17, 0x1C, 0x24);
static const Color k_border(0x24, 0x2A, 0x34);
static const Color k_text(0xE7, 0xEB, 0xF1);
static const Color k_sub(0x8C, 0x95, 0xA4);
static const Color k_green(0x2B, 0xD5, 0x76);
static const Color k_red(0xE5, 0x48, 0x4D);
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

static std::wstring service_phrase(const svc_state& s) {
    if (!s.ok) return L"نامشخص";
    if (s.start == SERVICE_DISABLED || s.state == SERVICE_STOPPED) return L"غیرفعال";
    return L"فعال";
}

static Color service_dot(const svc_state& s) {
    if (!s.ok) return k_dim;
    return s.start == SERVICE_DISABLED ? k_red : k_green;
}


static std::wstring last_successful_update() {
    std::wstring out;
    HKEY key = nullptr;
    if (RegOpenKeyExW(HKEY_LOCAL_MACHINE,
                      L"SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\WindowsUpdate\\Auto Update\\Results\\Install",
                      0, KEY_QUERY_VALUE, &key) == ERROR_SUCCESS) {
        wchar_t buf[160] = {};
        DWORD size = sizeof(buf), type = 0;
        if (RegQueryValueExW(key, L"LastSuccessTime", nullptr, &type,
                             reinterpret_cast<LPBYTE>(buf), &size) == ERROR_SUCCESS && type == REG_SZ)
            out = buf;
        RegCloseKey(key);
    }
    return out;
}

static void read_model(model& m) {
    m.blocked = mode_blocked();
    m.wu.start = 0; m.wu.state = 0;
    m.wu.ok = service_start_type(L"wuauserv", m.wu.start) && service_state(L"wuauserv", m.wu.state);
    m.uso.ok = service_start_type(L"UsoSvc", m.uso.start) && service_state(L"UsoSvc", m.uso.state);
    m.medic.ok = service_start_type(L"WaaSMedicSvc", m.medic.start) && service_state(L"WaaSMedicSvc", m.medic.state);
    m.tasks_disabled = 0;
    m.tasks_total = 0;
    {
        std::wstring st = read_text(data_path(L"status.ini"));
        size_t pos = 0;
        while (pos < st.size()) {
            size_t eol = st.find(L'\n', pos);
            if (eol == std::wstring::npos) eol = st.size();
            std::wstring line = st.substr(pos, eol - pos);
            pos = eol + 1;
            if (line.rfind(L"tasks_disabled=", 0) == 0) m.tasks_disabled = _wtoi(line.c_str() + 15);
            else if (line.rfind(L"tasks_total=", 0) == 0) m.tasks_total = _wtoi(line.c_str() + 12);
        }
    }
    m.guard_installed = false;
    m.guard_running = false;
    SC_HANDLE scm = OpenSCManagerW(nullptr, nullptr, SC_MANAGER_CONNECT);
    if (scm) {
        SC_HANDLE svc = OpenServiceW(scm, GUARD_SERVICE, SERVICE_QUERY_STATUS);
        if (svc) {
            m.guard_installed = true;
            SERVICE_STATUS st = {};
            if (QueryServiceStatus(svc, &st)) m.guard_running = st.dwCurrentState == SERVICE_RUNNING;
            CloseServiceHandle(svc);
        }
        CloseServiceHandle(scm);
    }
    SYSTEMTIME st;
    GetLocalTime(&st);
    wchar_t buf[32];
    swprintf_s(buf, L"%02u:%02u", st.wHour, st.wMinute);
    m.clock = buf;
    m.last_update = last_successful_update();
    m.last_log.clear();
    std::wstring log = read_text(data_path(L"guard.log"));
    size_t pos = log.find_last_of(L'\n', log.size() ? log.size() - 2 : 0);
    if (!log.empty()) {
        size_t end = log.find_last_of(L'\n');
        size_t begin = end == std::wstring::npos ? 0 : log.find_last_of(L'\n', end ? end - 1 : 0);
        if (begin == std::wstring::npos) begin = 0; else begin += 1;
        size_t stop = end == std::wstring::npos ? log.size() : end;
        m.last_log = log.substr(begin, stop - begin);
    }
}

struct hit {
    int id = 0;
};

static std::wstring signature(const model& m) {
    wchar_t buf[192];
    swprintf_s(buf, L"%d|%u|%u|%u|%d|%d|%d|%d|%s|%s",
               m.blocked ? 1 : 0, m.wu.start, m.uso.start, m.medic.start,
               m.tasks_disabled, m.tasks_total, m.guard_installed ? 1 : 0, m.guard_running ? 1 : 0,
               m.clock.c_str(), m.wu.ok ? L"1" : L"0");
    return buf;
}

static void draw(Graphics& g, float w, float h, const model& m, int hover) {
    g.Clear(k_bg);
    g.SetSmoothingMode(SmoothingModeAntiAlias);
    g.SetTextRenderingHint(TextRenderingHintClearTypeGridFit);

    float pad = 28;
    float card_w = w - pad * 2;
    bool wu_blocked = m.wu.ok && m.wu.start == SERVICE_DISABLED;
    bool locked = m.blocked;

    label(g, L"UpdateGate", R(pad, 14, 300, 36), 25, k_text, true);
    label(g, L"کنترل آپدیت ویندوز", R(pad, 50, card_w, 18), 12, k_sub, false, true);


    RectF hero = R(pad, 76, card_w, 104);
    fill_round(g, hero, 12 * g_scale, k_card, k_border);
    label(g, locked ? L"آپدیت‌های ویندوز قفل است" : L"آپدیت‌های ویندوز باز است",
          R(pad + 24, 100, card_w - 48, 32), 20, locked ? k_red : k_green, true, true);
    label(g, locked ? L"ویندوز نمی‌تواند به‌روزرسانی نصب کند. برای اجازه دادن، دکمه‌ی سبز را بزن."
                     : L"ویندوز می‌تواند به‌روزرسانی نصب کند. برای بستن، دکمه‌ی قرمز را بزن.",
          R(pad + 24, 140, card_w - 48, 20), 12, k_sub, false, true);

    float half = (card_w - 14) / 2;
    auto button = [&](float x, float y, float w_, float h_, const std::wstring& text, const Color& fill, int id) {
        RectF r = R(x, y, w_, h_);
        Color c = fill;
        if (hover == id)
            c = Color(min(255, fill.GetR() + 20), min(255, fill.GetG() + 20), min(255, fill.GetB() + 20));
        fill_round(g, r, 12 * g_scale, c, Color(0, 0, 0, 0));
        label(g, text, RectF(r.X, r.Y + S(14), r.Width, S(30)), 15, Color(255, 255, 255), true, true,
              StringAlignmentCenter);
    };
    button(pad, 196, half, 58, L"غیرفعال کردن آپدیت‌ها", k_red, 1);
    button(pad + half + 14, 196, half, 58, L"فعال کردن آپدیت‌ها", k_green, 2);

    RectF list = R(pad, 270, card_w, 128);
    fill_round(g, list, 12 * g_scale, k_card, k_border);
    struct row { const wchar_t* fa; const wchar_t* en; const svc_state* st; };
    row rows[3] = {
        {L"سرویس به‌روزرسانی ویندوز", L"wuauserv", &m.wu},
        {L"زمان‌بند به‌روزرسانی", L"UsoSvc", &m.uso},
        {L"سرویس محافظ به‌روزرسانی", L"WaaSMedicSvc", &m.medic},
    };
    for (int i = 0; i < 3; i++) {
        float y = 282 + i * 30;
        dot(g, pad + 24, y + 8, 5, service_dot(*rows[i].st));
        label(g, rows[i].fa, R(pad + 40, y, 260, 20), 13, k_text, false, true, StringAlignmentFar);
        bool enabled = rows[i].st->ok && rows[i].st->start != SERVICE_DISABLED;
        label(g, enabled ? L"فعال" : L"غیرفعال", R(pad + card_w - 130, y, 100, 20), 12,
              enabled ? k_green : k_red, false, true, StringAlignmentFar);
    }
    std::wstring tasks = std::to_wstring(m.tasks_disabled) + L" تسک زمان‌بندی غیرفعال شده";
    label(g, tasks, R(pad + 24, 372, card_w - 48, 18), 11, k_sub, false, true);

    RectF guard_btn = R(pad, 414, 180, 32);
    fill_round(g, guard_btn, 8 * g_scale, hover == 6 ? k_card_alt : k_bg, k_border);
    label(g, m.guard_installed ? L"حذف سرویس نگهبان" : L"نصب سرویس نگهبان",
          RectF(guard_btn.X, guard_btn.Y + S(6), guard_btn.Width, S(18)), 11, k_sub, false, true,
          StringAlignmentCenter);
    dot(g, pad + 210, 430, 5, m.guard_running ? k_green : k_dim);
    label(g, m.guard_running ? L"نگهبان فعال است و قفل را نگه می‌دارد"
                             : (m.guard_installed ? L"نگهبان نصب است ولی اجرا نمی‌شود" : L"نگهبان نصب نیست"),
          R(pad + 226, 420, card_w - 240, 18), 11, k_sub, false, true);

    RectF log_card = R(pad, 462, card_w, 34);
    fill_round(g, log_card, 10 * g_scale, k_card, Color(0, 0, 0, 0));
    std::wstring tail = m.last_log;
    label(g, tail.empty() ? L"رویدادی ثبت نشده" : tail, R(pad + 14, 470, card_w - 28, 18), 11, k_dim_a, false);
}

struct geometry {
    RectF block, allow, install, remove;
};

static geometry layout(const model& m) {
    float pad = 28;
    float card_w = 720 - pad * 2;
    float half = (card_w - 14) / 2;
    geometry geo;
    geo.block = R(pad, 196, half, 58);
    geo.allow = R(pad + half + 14, 196, half, 58);
    geo.install = R(pad, 414, 180, 32);
    geo.remove = geo.install;
    return geo;
}

static int hit_test(const geometry& geo, float x, float y) {
    auto inside = [&](const RectF& r) {
        return x >= r.X && x <= r.GetRight() && y >= r.Y && y <= r.GetBottom();
    };
    if (inside(geo.block)) return 1;
    if (inside(geo.allow)) return 2;
    if (inside(geo.install)) return 6;
    return 0;
}

} // namespace ui

static ui::model g_model;
static int g_hover = 0;
static std::wstring g_sig;

#define WM_TRAY_MSG (WM_APP + 10)
#define WM_SHOW_APP (WM_APP + 11)

static NOTIFYICONDATAW g_nid;
static bool g_tray_added = false;

static void tray_add(HWND hwnd) {
    if (g_tray_added) return;
    ZeroMemory(&g_nid, sizeof(g_nid));
    g_nid.cbSize = sizeof(g_nid);
    g_nid.hWnd = hwnd;
    g_nid.uID = 1;
    g_nid.uFlags = NIF_ICON | NIF_MESSAGE | NIF_TIP | NIF_STATE;
    g_nid.dwState = 0;
    g_nid.dwStateMask = NIS_HIDDEN;
    g_nid.uCallbackMessage = WM_TRAY_MSG;
    g_nid.hIcon = LoadIconW(GetModuleHandleW(nullptr), MAKEINTRESOURCEW(101));
    lstrcpynW(g_nid.szTip, L"UpdateGate - کنترل آپدیت ویندوز", 128);
    g_tray_added = Shell_NotifyIconW(NIM_ADD, &g_nid) != FALSE;
    if (!g_tray_added) {
        Sleep(250);
        g_tray_added = Shell_NotifyIconW(NIM_ADD, &g_nid) != FALSE;
        if (!g_tray_added) log_line(L"tray icon could not be added");
    }
}

static void tray_remove() {
    if (!g_tray_added) return;
    Shell_NotifyIconW(NIM_DELETE, &g_nid);
    g_tray_added = false;
}

static void hide_to_tray(HWND hwnd) {
    tray_add(hwnd);
    ShowWindow(hwnd, SW_HIDE);
    KillTimer(hwnd, 1);
}

static void restore_from_tray(HWND hwnd) {
    tray_remove();
    ShowWindow(hwnd, SW_SHOW);
    SetForegroundWindow(hwnd);
    ui::read_model(g_model);
    g_sig = ui::signature(g_model);
    SetTimer(hwnd, 1, 2000, nullptr);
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
    if (cmd == 1) {
        restore_from_tray(hwnd);
    } else if (cmd == 2) {
        tray_remove();
        DestroyWindow(hwnd);
    }
}

static LRESULT WINAPI ui_proc(HWND hwnd, UINT msg, WPARAM wp, LPARAM lp) {
    switch (msg) {
    case WM_CREATE:
        SetTimer(hwnd, 1, 2000, nullptr);
        ui::read_model(g_model);
        g_sig = ui::signature(g_model);
        return 0;
    case WM_TIMER: {
        ui::read_model(g_model);
        std::wstring sig = ui::signature(g_model);
        if (sig != g_sig) {
            g_sig = sig;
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
        ui::draw(g, (float)client.right / g_scale, (float)client.bottom / g_scale, g_model, g_hover);
        EndPaint(hwnd, &ps);
        return 0;
    }
    case WM_MOUSEMOVE: {
        float x = (float)GET_X_LPARAM(lp) / g_scale, y = (float)GET_Y_LPARAM(lp) / g_scale;
        int id = ui::hit_test(ui::layout(g_model), x, y);
        if (id != g_hover) {
            g_hover = id;
            InvalidateRect(hwnd, nullptr, FALSE);
        }
        return 0;
    }
    case WM_LBUTTONUP: {
        float x = (float)GET_X_LPARAM(lp) / g_scale, y = (float)GET_Y_LPARAM(lp) / g_scale;
        int id = ui::hit_test(ui::layout(g_model), x, y);
        if (id == 1) { apply_block(); }
        else if (id == 2) { apply_allow(); }
        else if (id == 6) {
            if (g_model.guard_installed) guard_remove(); else guard_install();
        }
        ui::read_model(g_model);
        g_sig = ui::signature(g_model);
        InvalidateRect(hwnd, nullptr, FALSE);
        return 0;
    }
    case WM_TRAY_MSG:
        if (lp == WM_LBUTTONUP || lp == WM_LBUTTONDBLCLK) restore_from_tray(hwnd);
        else if (lp == WM_RBUTTONUP || lp == WM_CONTEXTMENU) tray_menu(hwnd);
        return 0;
    case WM_SHOW_APP:
        restore_from_tray(hwnd);
        return 0;
    case WM_CLOSE:
        hide_to_tray(hwnd);
        return 0;
    case WM_DESTROY:
        tray_remove();
        PostQuitMessage(0);
        return 0;
    case WM_GETMINMAXINFO: {
        auto* mmi = reinterpret_cast<MINMAXINFO*>(lp);
        mmi->ptMinTrackSize.x = (LONG)(720 * g_scale);
        mmi->ptMinTrackSize.y = (LONG)(556 * g_scale);
        mmi->ptMaxTrackSize.x = (LONG)(720 * g_scale);
        mmi->ptMaxTrackSize.y = (LONG)(556 * g_scale);
        return 0;
    }
    }
    return DefWindowProcW(hwnd, msg, wp, lp);
}

static int run_gui() {
    CreateMutexW(nullptr, FALSE, L"Local\\UpdateGateUI");
    if (GetLastError() == ERROR_ALREADY_EXISTS) {
        HWND existing = FindWindowW(L"UpdateGateWindow", nullptr);
        if (existing) PostMessageW(existing, WM_SHOW_APP, 0, 0);
        return 0;
    }
    GdiplusStartupInput gdi_input;
    if (GdiplusStartup(&g_gdi_token, &gdi_input, nullptr) != Status::Ok) return 1;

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

    g_scale = GetDpiForSystem() / 96.0f;
    RECT rc = {0, 0, (LONG)(720 * g_scale), (LONG)(556 * g_scale)};
    AdjustWindowRectEx(&rc, WS_CAPTION | WS_SYSMENU | WS_MINIMIZEBOX | WS_POPUP, FALSE, 0);
    HWND hwnd = CreateWindowExW(0, L"UpdateGateWindow", L"UpdateGate", WS_CAPTION | WS_SYSMENU | WS_MINIMIZEBOX | WS_POPUP,
                                CW_USEDEFAULT, CW_USEDEFAULT, rc.right - rc.left, rc.bottom - rc.top,
                                nullptr, nullptr, wc.hInstance, nullptr);
    if (!hwnd) return 1;

    g_scale = GetDpiForWindow(hwnd) / 96.0f;
    SetWindowPos(hwnd, nullptr, 0, 0, (int)(720 * g_scale), (int)(556 * g_scale), SWP_NOMOVE | SWP_NOZORDER);

    BOOL dark = TRUE;
    DwmSetWindowAttribute(hwnd, 20, &dark, sizeof(dark));
    DWORD corners = 2;
    DwmSetWindowAttribute(hwnd, 33, &corners, sizeof(corners));

    ShowWindow(hwnd, SW_SHOWDEFAULT);
    UpdateWindow(hwnd);

    MSG msg;
    while (GetMessageW(&msg, nullptr, 0, 0) > 0) {
        TranslateMessage(&msg);
        DispatchMessageW(&msg);
    }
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
    std::wstring arg = (argv && argc > 1) ? std::wstring(argv[1]) : L"";
    if (argv) LocalFree(argv);

    if (arg == L"--svc") return run_as_service();
    if (arg == L"--status") { out(status_report(false)); return 0; }
    if (arg == L"--block") {
        op_result r = apply_block();
        for (const auto& n : r.notes) out(n + L"\r\n");
        out(status_report(true));
        return r.ok ? 0 : 1;
    }
    if (arg == L"--allow") {
        op_result r = apply_allow();
        for (const auto& n : r.notes) out(n + L"\r\n");
        out(status_report(true));
        return r.ok ? 0 : 1;
    }
    if (arg == L"--install-guard") return guard_install() ? 0 : 1;
    if (arg == L"--remove-guard") return guard_remove() ? 0 : 1;
    if (arg == L"--enforce") { enforce_quiet(true); return 0; }
    return run_gui();
}

