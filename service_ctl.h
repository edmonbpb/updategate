// language: C++, file: service_ctl.h, target: Windows 10/11 x64, MSVC
// The guard service's SCM lifecycle in one place: create-or-reconfigure, register
// and verify the recovery actions, start, stop, delete, and the small queries around
// them. The app's --install-guard / --remove-guard (guard_service.cpp) and the
// installer (installer.cpp) both drive this; each keeps its own wording, logging and
// verdict, which is why the results below report what happened instead of a sentence.
//
// Header-only, like servicecfg.h: the installer image does not link winupdate.cpp, so
// the SCM calls it needs have to be inline.
#pragma once

#include "servicecfg.h"
#include "unique_handle.h"

#include <functional>
#include <string>
#include <vector>
#include <windows.h>

namespace ug_service_ctl {

struct install_request {
    const wchar_t* name = nullptr;
    const wchar_t* display_name = nullptr;
    const wchar_t* description = nullptr;
    std::wstring bin_path;
    // The app re-asserts the display name when it reconfigures an existing service;
    // the installer leaves whatever the existing entry says. Both end with the name
    // the service was created with, so this only keeps the two SCM calls as they were.
    bool reconfigure_display_name = true;
};

// Which step decided the outcome, so each caller can keep the sentence it logged.
// `created` and `exists` are not failures: they say which path the install took, and
// they are reported as they happen so a caller's log keeps its original order.
enum class install_stage { none, open_scm, created, exists, create, open_existing, configure, recovery, start };

struct install_result {
    bool created = false;     // the service was created rather than reconfigured
    bool configured = true;   // the service holds the requested binary and start type
    bool recovery_attempted = false;  // the service handle was open, so recovery was tried
    bool recovery = false;    // the failure actions were registered and read back
    bool started = false;     // the service is running, or already was
    DWORD error = 0;          // the error behind the last false field
    std::wstring recovery_why;
    install_stage stage = install_stage::none;
    bool ok() const { return configured && recovery && started; }
};

// `on_stage` is called at every step with the result as it stands, so a caller that
// logs each step keeps the order it always had. The app passes nothing.
using stage_sink = std::function<void(const install_result&)>;

inline install_result install(const install_request& request, const stage_sink& on_stage = {}) {
    install_result result;
    ug::unique_sc_handle scm(OpenSCManagerW(nullptr, nullptr, SC_MANAGER_ALL_ACCESS));
    if (!scm) {
        result.error = GetLastError();
        result.configured = false;
        result.stage = install_stage::open_scm;
        if (on_stage) on_stage(result);
        return result;
    }
    ug::unique_sc_handle svc(CreateServiceW(scm.get(), request.name, request.display_name, SERVICE_ALL_ACCESS,
                                            SERVICE_WIN32_OWN_PROCESS, SERVICE_AUTO_START, SERVICE_ERROR_NORMAL,
                                            request.bin_path.c_str(), nullptr, nullptr, nullptr, L"LocalSystem",
                                            nullptr));
    if (svc) {
        result.created = true;
        result.stage = install_stage::created;
        if (on_stage) on_stage(result);
    } else if (GetLastError() != ERROR_SERVICE_EXISTS) {
        result.error = GetLastError();
        result.configured = false;
        result.stage = install_stage::create;
        if (on_stage) on_stage(result);
        return result;
    } else {
        result.stage = install_stage::exists;
        if (on_stage) on_stage(result);
        svc.reset(OpenServiceW(scm.get(), request.name, SERVICE_ALL_ACCESS));
        if (!svc) {
            result.error = GetLastError();
            result.configured = false;
            result.stage = install_stage::open_existing;
            if (on_stage) on_stage(result);
            return result;
        }
        result.configured =
            ChangeServiceConfigW(svc.get(), SERVICE_NO_CHANGE, SERVICE_AUTO_START, SERVICE_NO_CHANGE,
                                 request.bin_path.c_str(), nullptr, nullptr, nullptr, nullptr, nullptr,
                                 request.reconfigure_display_name ? request.display_name : nullptr) != FALSE;
        if (!result.configured) {
            result.error = GetLastError();
            result.stage = install_stage::configure;
            if (on_stage) on_stage(result);
        }
    }
    SERVICE_DESCRIPTIONW description = {const_cast<wchar_t*>(request.description)};
    ChangeServiceConfig2W(svc.get(), SERVICE_CONFIG_DESCRIPTION, &description);
    // Same registration function as before, and the same verification: the recovery
    // actions matter only if the SCM actually holds them.
    result.recovery_attempted = true;
    result.recovery = ug_set_service_recovery(svc.get());
    if (!result.recovery) result.error = GetLastError();
    const bool verified = result.recovery && ug_verify_service_recovery(svc.get(), &result.recovery_why);
    if (!verified) {
        if (result.recovery_why.empty()) {
            result.recovery_why =
                result.recovery ? L"the actions were not readable back" : L"ChangeServiceConfig2 failed";
        }
        if (result.recovery && !result.error) result.error = ERROR_INVALID_DATA;
        result.stage = install_stage::recovery;
        if (on_stage) on_stage(result);
    }
    result.recovery = verified;
    result.started = StartServiceW(svc.get(), 0, nullptr) != FALSE ||
                     GetLastError() == ERROR_SERVICE_ALREADY_RUNNING;
    if (!result.started) {
        result.error = GetLastError();
        result.stage = install_stage::start;
        if (on_stage) on_stage(result);
    }
    return result;
}

struct remove_result {
    bool ok = false;
    bool scm_opened = false;  // false: the service manager itself could not be opened
    DWORD error = 0;
};

// Stops the service (bounded wait) and deletes it. `stop_first` is false for the
// installer, whose uninstall sequence already stopped it in its own reported step.
inline remove_result remove(const wchar_t* name, bool stop_first = true) {
    remove_result result;
    ug::unique_sc_handle scm(OpenSCManagerW(nullptr, nullptr, SC_MANAGER_ALL_ACCESS));
    if (!scm) {
        result.error = GetLastError();
        return result;
    }
    result.scm_opened = true;
    ug::unique_sc_handle svc(OpenServiceW(scm.get(), name, DELETE | SERVICE_STOP | SERVICE_QUERY_STATUS));
    if (!svc) {
        result.error = GetLastError();
        return result;
    }
    if (stop_first) {
        SERVICE_STATUS status = {};
        ControlService(svc.get(), SERVICE_CONTROL_STOP, &status);
        for (int i = 0; i < UG_GUARD_REMOVE_POLLS; i++) {
            if (QueryServiceStatus(svc.get(), &status) && status.dwCurrentState == SERVICE_STOPPED) break;
            Sleep(UG_SERVICE_POLL_MS);
        }
    }
    result.ok = DeleteService(svc.get()) != FALSE;
    if (!result.ok) result.error = GetLastError();
    return result;
}

// Stops the service and waits for SERVICE_STOPPED. True when it is stopped.
inline bool stop(const wchar_t* name, int polls) {
    ug::unique_sc_handle scm(OpenSCManagerW(nullptr, nullptr, SC_MANAGER_CONNECT));
    if (!scm) return false;
    ug::unique_sc_handle svc(OpenServiceW(scm.get(), name, SERVICE_STOP | SERVICE_QUERY_STATUS));
    if (!svc) return false;
    SERVICE_STATUS status = {};
    ControlService(svc.get(), SERVICE_CONTROL_STOP, &status);
    for (int i = 0; i < polls; i++) {
        if (QueryServiceStatus(svc.get(), &status) && status.dwCurrentState == SERVICE_STOPPED) break;
        Sleep(UG_SERVICE_POLL_MS);
    }
    return QueryServiceStatus(svc.get(), &status) && status.dwCurrentState == SERVICE_STOPPED;
}

inline bool exists(const wchar_t* name) {
    ug::unique_sc_handle scm(OpenSCManagerW(nullptr, nullptr, SC_MANAGER_CONNECT));
    if (!scm) return false;
    ug::unique_sc_handle svc(OpenServiceW(scm.get(), name, SERVICE_QUERY_STATUS));
    return static_cast<bool>(svc);
}

inline bool running(const wchar_t* name) {
    ug::unique_sc_handle scm(OpenSCManagerW(nullptr, nullptr, SC_MANAGER_CONNECT));
    if (!scm) return false;
    ug::unique_sc_handle svc(OpenServiceW(scm.get(), name, SERVICE_QUERY_STATUS));
    if (!svc) return false;
    SERVICE_STATUS status = {};
    return QueryServiceStatus(svc.get(), &status) && status.dwCurrentState == SERVICE_RUNNING;
}

inline bool wait_running(const wchar_t* name, int polls) {
    for (int i = 0; i < polls; i++) {
        if (running(name)) return true;
        Sleep(UG_SERVICE_POLL_MS);
    }
    return false;
}

// The start type the SCM holds for one service. The engine's service_start_type()
// delegates here, so there is one query implementation for both images.
inline bool start_type(const wchar_t* name, DWORD& start) {
    ug::unique_sc_handle scm(OpenSCManagerW(nullptr, nullptr, SC_MANAGER_CONNECT));
    if (!scm) return false;
    ug::unique_sc_handle svc(OpenServiceW(scm.get(), name, SERVICE_QUERY_CONFIG));
    if (!svc) return false;
    DWORD bytes = 0;
    QueryServiceConfigW(svc.get(), nullptr, 0, &bytes);
    std::vector<BYTE> raw(bytes + sizeof(QUERY_SERVICE_CONFIGW));
    auto* config = reinterpret_cast<QUERY_SERVICE_CONFIGW*>(raw.data());
    if (!QueryServiceConfigW(svc.get(), config, (DWORD)raw.size(), &bytes)) return false;
    start = config->dwStartType;
    return true;
}

// PID of the running service, 0 when it is not running.
inline DWORD process_id(const wchar_t* name) {
    ug::unique_sc_handle scm(OpenSCManagerW(nullptr, nullptr, SC_MANAGER_CONNECT));
    if (!scm) return 0;
    ug::unique_sc_handle svc(OpenServiceW(scm.get(), name, SERVICE_QUERY_STATUS));
    if (!svc) return 0;
    SERVICE_STATUS_PROCESS info = {};
    DWORD bytes = 0;
    if (!QueryServiceStatusEx(svc.get(), SC_STATUS_PROCESS_INFO, reinterpret_cast<LPBYTE>(&info), sizeof(info),
                              &bytes))
        return 0;
    return info.dwProcessId;
}

} // namespace ug_service_ctl
