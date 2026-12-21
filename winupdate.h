// language: C++, file: winupdate.h, target: Windows 10/11 x64, MSVC
// Everything that reads or changes the machine's Windows Update configuration:
// the three gated services through the SCM, the tracked scheduled tasks through
// schtasks.exe, the legacy policy values in the registry, and the read-only
// probes that tell whether Windows is servicing an update right now.
#pragma once

#include "gated.h"

#include <windows.h>
#include <map>
#include <string>
#include <vector>

#define GUARD_SERVICE L"UpdateGateGuard"

// The services the gate owns and the task folders it tracks are one table in
// gated.h; gated_service(i) is the service at index i, in the order --status and the
// window show them.

struct task_info {
    std::wstring name;
    std::wstring status;
};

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

struct reg_value {
    bool exists;
    DWORD value;
};

// One OpenSCManager for the window's whole refresh: the guard plus, when asked,
// the three service configs and their states.
struct scm_snapshot {
    bool queried = false;
    bool services_known[k_gated_service_count] = {false, false, false};
    DWORD starts[k_gated_service_count] = {0, 0, 0};
    DWORD states[k_gated_service_count] = {0, 0, 0};
    DWORD launch_level[k_gated_service_count] = {0, 0, 0};
    bool guard_installed = false;
    bool guard_running = false;
};

// What one restore attempt achieved for a gated service. A launch-protected
// service (WaaSMedicSvc on Windows 10/11) refuses ChangeServiceConfig with access
// denied even for LocalSystem, so a denial on a protected service is a documented
// limitation to report, not an unexplained failure.
enum class service_restore : int { restored, protected_denied, refused, unverified };

bool service_start_type(const wchar_t* name, DWORD& start_type);
DWORD launch_protected(const wchar_t* name);
bool set_service_start(const wchar_t* name, DWORD start_type, DWORD* error = nullptr);
bool force_service_start(const wchar_t* name, DWORD start, DWORD* error = nullptr);
bool start_service(const wchar_t* name);
service_restore classify_service_restore(bool known, DWORD measured, DWORD requested, DWORD error,
                                         DWORD launch_level);

bool is_tracked_task(const std::wstring& name);
// The pure half of the task enumeration: schtasks' CSV in, the tracked tasks out.
std::vector<task_info> parse_task_csv(const std::wstring& text);
std::vector<task_info> enumerate_update_tasks();
bool task_set_enabled(const std::wstring& name, bool enabled);
bool task_exists(const std::wstring& name);

// The four wrappers below are the only places the engine changes the machine's
// service or task configuration, and a harness build can replace them. A shipped
// build calls straight through.
bool hx_force_service_start(const wchar_t* name, DWORD start, DWORD* error = nullptr);
bool hx_start_service(const wchar_t* name);
std::vector<task_info> hx_enumerate_tasks();
bool hx_task_set_enabled(const std::wstring& name, bool enabled);
bool hx_task_exists(const std::wstring& name);

reg_value reg_read_dword(HKEY root, const wchar_t* sub, const wchar_t* name);
bool reg_write_dword(HKEY root, const wchar_t* sub, const wchar_t* name, DWORD value);
bool reg_delete_value(HKEY root, const wchar_t* sub, const wchar_t* name);

// Policy values are never written by this version (B4). These wrappers exist only
// for the one legacy job --allow still has: a snapshot written by a pre-1.2 build
// may record NoAutoUpdate / AUOptions that build itself changed, and restoring that
// snapshot must undo them. A harness can replace the registry calls.
bool policy_write_dword(const wchar_t* name, DWORD value);
bool policy_delete_value(const wchar_t* name);
reg_value policy_read(const wchar_t* name);

bool key_exists(HKEY root, const wchar_t* sub);
bool reg_value_text(HKEY root, const wchar_t* sub, const wchar_t* name, std::wstring& out);
bool servicing_path_listed(const std::wstring& text);
update_activity detect_update_activity(bool include_tasks);
update_activity hx_detect_update_activity(bool include_tasks);

scm_snapshot query_scm_snapshot(bool include_services);
