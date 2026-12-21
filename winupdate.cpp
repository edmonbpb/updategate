// language: C++, file: winupdate.cpp, target: Windows 10/11 x64, MSVC
// The machine's Windows Update configuration: services through the SCM, tracked
// tasks through schtasks.exe, the legacy policy values, and the read-only probes
// that tell whether Windows is servicing an update right now.
#include "winupdate.h"

#include "aclcheck.h"
#include "log.h"
#include "proc.h"
#include "servicecfg.h"

#include <cwctype>
#include <map>
#include <string>
#include <vector>

#pragma comment(lib, "advapi32.lib")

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
// Makes the SCM refuse a config change with ERROR_ACCESS_DENIED, the answer a
// launch-protected service gives even to LocalSystem, so the registry fallback
// can be exercised against a real service without a protected one.
static bool g_harness_scm_denied = false;
static int g_harness_policy_writes = 0;
static int g_harness_policy_deletes = 0;
static bool g_harness_policy_ok = true;
#endif

// ---------------------------------------------------------------- services

#ifdef UPDATEGATE_HARNESS
struct harness_service { std::wstring name; DWORD start; };
static std::vector<harness_service>* g_harness_services = nullptr;
#endif

bool service_start_type(const wchar_t* name, DWORD& start_type) {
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
DWORD launch_protected(const wchar_t* name) {
#ifdef UPDATEGATE_HARNESS
    if (g_harness_launch_override) return g_harness_launch_level;
#endif
    return ug_service_launch_protected(name);
}
// The registry key the SCM reads a service's configuration from. Only a name
// that passed ug_is_safe_service_name() ever reaches it.
static std::wstring service_key_path(const wchar_t* name) {
    return std::wstring(L"SYSTEM\\CurrentControlSet\\Services\\") + name;
}

// How long the SCM is given to answer with the value just written, and how often
// it is asked. A direct registry write is visible to QueryServiceConfig at once on
// the machines this was measured on; the poll is there for the ones where it is not.
static const DWORD k_registry_verify_wait_ms = 100;
static const int k_registry_verify_polls = 5;

// Writes Start for a service the SCM refuses to change, then proves the write
// twice: the value in the key, and the SCM's own answer after a short delay. The
// second check is what makes this an intervention rather than a guess - a value
// the SCM does not report back is reported as unverified, and the guard's next
// pass tries again.
static bool registry_set_service_start(const wchar_t* name, DWORD start_type, DWORD* error) {
    if (!ug_is_safe_service_name(name)) {
        if (error) *error = ERROR_INVALID_NAME;
        return false;
    }
    if (!reg_write_dword(HKEY_LOCAL_MACHINE, service_key_path(name).c_str(), L"Start", start_type)) {
        if (error) *error = GetLastError();
        return false;
    }
    const reg_value written = reg_read_dword(HKEY_LOCAL_MACHINE, service_key_path(name).c_str(), L"Start");
    if (!written.exists || written.value != start_type) {
        if (error) *error = ERROR_INVALID_DATA;
        return false;
    }
    for (int poll = 0; poll < k_registry_verify_polls; poll++) {
        DWORD measured = 0;
        if (service_start_type(name, measured) && measured == start_type) return true;
        if (poll + 1 < k_registry_verify_polls) Sleep(k_registry_verify_wait_ms);
    }
    if (error) *error = ERROR_INVALID_DATA;
    return false;
}

// The one documented refusal: a launch-protected service answers access denied
// even for LocalSystem. Disabling it is the only change the gate needs there, and
// Start is the value the SCM reads at boot, so it is written directly and then
// verified. A restore (start type 2 or 3) keeps the SCM-only path, so the
// documented --allow exception for a protected service is unchanged.
static bool registry_fallback(const wchar_t* name, DWORD start_type, DWORD* error) {
    DWORD write_error = 0;
    const bool verified = registry_set_service_start(name, start_type, &write_error);
    const std::wstring target = std::wstring(L"service:") + name +
                                (verified ? L"/registry-verified" : L"/registry-unverified");
    log_intervention(L"registry", target);
    if (!verified) {
        if (error) *error = write_error;
        return false;
    }
    return true;
}

bool set_service_start(const wchar_t* name, DWORD start_type, DWORD* error) {
    SC_HANDLE scm = OpenSCManagerW(nullptr, nullptr, SC_MANAGER_CONNECT);
    if (!scm) {
        if (error) *error = GetLastError();
        return false;
    }
    SC_HANDLE svc = OpenServiceW(scm, name, SERVICE_CHANGE_CONFIG | SERVICE_STOP | SERVICE_QUERY_STATUS);
    bool ok = false;
    DWORD scm_error = 0;
    if (!svc) {
        scm_error = GetLastError();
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
#ifdef UPDATEGATE_HARNESS
        if (g_harness_scm_denied) {
            ok = false;
            SetLastError(ERROR_ACCESS_DENIED);
        }
#endif
        if (!ok) scm_error = GetLastError();
        CloseServiceHandle(svc);
    }
    CloseServiceHandle(scm);
    if (ok) return true;
    if (scm_error == ERROR_ACCESS_DENIED && start_type == SERVICE_DISABLED && launch_protected(name) != 0) {
        return registry_fallback(name, start_type, error);
    }
    if (error) *error = scm_error;
    return false;
}


// Puts a service into the requested start type and verifies the result through the
// SCM. Names come from snapshot.ini when a snapshot is restored, so they are
// filtered before they reach the SCM.
bool force_service_start(const wchar_t* name, DWORD start, DWORD* error) {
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

bool start_service(const wchar_t* name) {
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
bool hx_force_service_start(const wchar_t* name, DWORD start, DWORD* error) {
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

bool hx_start_service(const wchar_t* name) {
#ifdef UPDATEGATE_HARNESS
    if (g_harness_start_service) return g_harness_start_service(name);
#endif
    return start_service(name);
}

service_restore classify_service_restore(bool known, DWORD measured, DWORD requested, DWORD error,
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

bool is_tracked_task(const std::wstring& name) {
    for (const wchar_t* folder : k_tracked_task_folders) {
        if (name.rfind(folder, 0) == 0) return true;
    }
    return false;
}

// Parses the CSV schtasks.exe prints for `/query /fo csv /nh`: one row per trigger,
// quoted fields, the task path first and its status third. Rows outside the tracked
// folders are dropped, and a task that appears more than once is counted once - with
// "Disabled" only when every row says so. Pure, so the parser is testable without a
// task scheduler.
std::vector<task_info> parse_task_csv(const std::wstring& text) {
    std::vector<task_info> tasks;
    std::map<std::wstring, size_t> seen;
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

std::vector<task_info> enumerate_update_tasks() {
    std::string raw;
    if (!run_capture(L"schtasks.exe /query /fo csv /nh", raw)) return {};
    return parse_task_csv(ansi_to_wide(raw));
}

// Names restored from snapshot.ini are passed to schtasks.exe as SYSTEM, so only
// the exact task paths Windows Update uses are accepted (no quotes, no %variables%,
// no ".." components, no trailing backslash).
bool task_set_enabled(const std::wstring& name, bool enabled) {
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
bool task_exists(const std::wstring& name) {
    if (!ug_is_safe_task_name(name.c_str())) return false;
    std::wstring cmd = L"schtasks.exe /query /tn \"" + name + L"\"";
    std::string raw;
    DWORD code = (DWORD)-1;
    if (!run_capture(cmd, raw, &code)) return false;
    return code == 0;
}

std::vector<task_info> hx_enumerate_tasks() {
#ifdef UPDATEGATE_HARNESS
    if (g_harness_tasks) return *g_harness_tasks;
#endif
    return enumerate_update_tasks();
}

bool hx_task_set_enabled(const std::wstring& name, bool enabled) {
#ifdef UPDATEGATE_HARNESS
    if (g_harness_task_apply) return g_harness_task_apply(name, enabled);
#endif
    return task_set_enabled(name, enabled);
}

bool hx_task_exists(const std::wstring& name) {
#ifdef UPDATEGATE_HARNESS
    if (g_harness_task_exists) return g_harness_task_exists(name);
#endif
    return task_exists(name);
}


// ---------------------------------------------------------------- registry

static const wchar_t* AU_KEY = L"SOFTWARE\\Policies\\Microsoft\\Windows\\WindowsUpdate\\AU";

reg_value reg_read_dword(HKEY root, const wchar_t* sub, const wchar_t* name) {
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

bool reg_write_dword(HKEY root, const wchar_t* sub, const wchar_t* name, DWORD value) {
    HKEY key = nullptr;
    if (RegCreateKeyExW(root, sub, 0, nullptr, 0, KEY_SET_VALUE, nullptr, &key, nullptr) != ERROR_SUCCESS)
        return false;
    bool ok = RegSetValueExW(key, name, 0, REG_DWORD, reinterpret_cast<const BYTE*>(&value),
                              sizeof(value)) == ERROR_SUCCESS;
    RegCloseKey(key);
    return ok;
}

[[maybe_unused]] bool reg_delete_value(HKEY root, const wchar_t* sub, const wchar_t* name) {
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

bool policy_write_dword(const wchar_t* name, DWORD value) {
#ifdef UPDATEGATE_HARNESS
    g_harness_policy_writes++;
    if (g_harness_policy_values) (*g_harness_policy_values)[name] = {true, value};
    return g_harness_policy_ok;
#else
    return reg_write_dword(HKEY_LOCAL_MACHINE, AU_KEY, name, value);
#endif
}

bool policy_delete_value(const wchar_t* name) {
#ifdef UPDATEGATE_HARNESS
    g_harness_policy_deletes++;
    if (g_harness_policy_values) g_harness_policy_values->erase(name);
    return g_harness_policy_ok;
#else
    return reg_delete_value(HKEY_LOCAL_MACHINE, AU_KEY, name);
#endif
}

reg_value policy_read(const wchar_t* name) {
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
bool key_exists(HKEY root, const wchar_t* sub) {
    HKEY key = nullptr;
    if (RegOpenKeyExW(root, sub, 0, KEY_QUERY_VALUE, &key) != ERROR_SUCCESS) return false;
    RegCloseKey(key);
    return true;
}

bool reg_value_text(HKEY root, const wchar_t* sub, const wchar_t* name, std::wstring& out) {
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
bool servicing_path_listed(const std::wstring& text) {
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

update_activity detect_update_activity(bool include_tasks) {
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

update_activity hx_detect_update_activity(bool include_tasks) {
#ifdef UPDATEGATE_HARNESS
    if (g_harness_activity) {
        update_activity scripted;
        if (g_harness_activity(include_tasks, scripted)) return scripted;
        return update_activity();
    }
#endif
    return detect_update_activity(include_tasks);
}


const wchar_t* const k_gated_services[3] = {L"wuauserv", L"UsoSvc", L"WaaSMedicSvc"};

scm_snapshot query_scm_snapshot(bool include_services) {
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
