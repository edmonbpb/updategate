// language: C++, file: servicecfg.h, target: Windows 10/11 x64, MSVC
// The guard service's SCM configuration, in one place so the app (--install-guard)
// and the installer (install_service) register exactly the same recovery actions
// and verify them the same way. 1.1.0 registered them only from --install-guard,
// so a machine that was set up with UpdateGateSetup.exe --install had no failure
// actions until someone ran the app's guard command.
//
// Verify by hand with:
//   sc qfailure UpdateGateGuard   -> RESET_PERIOD 86400 + three RESTART actions
//
// Launch protection is queried here as well: a launch-protected service
// (WaaSMedicSvc on Windows 10/11, LaunchProtected=2) refuses ChangeServiceConfig
// even for LocalSystem, and the restore path has to report that instead of
// retrying forever or writing the Start value into the registry behind the SCM.
#ifndef UG_SERVICECFG_H
#define UG_SERVICECFG_H

#include "unique_handle.h"

#include <windows.h>
#include <string>
#include <vector>

// QueryServiceConfig2 option for the launch-protection level; spelled here so an
// older SDK still compiles.
#ifndef SERVICE_CONFIG_LAUNCH_PROTECTED
#define SERVICE_CONFIG_LAUNCH_PROTECTED 12
#endif

// Restart 5 s, 60 s and 300 s after a failure, resetting the failure counter once
// a day. The order is what the SCM applies: first failure -> 5 s, then 60 s, then
// 300 s for every later failure inside the reset period.
inline const SC_ACTION* ug_recovery_actions() {
    static const SC_ACTION actions[3] = {
        {SC_ACTION_RESTART, 5000},
        {SC_ACTION_RESTART, 60000},
        {SC_ACTION_RESTART, 300000},
    };
    return actions;
}

inline constexpr DWORD UG_RECOVERY_ACTION_COUNT = 3;
inline constexpr DWORD UG_RECOVERY_RESET_PERIOD_S = 24 * 60 * 60;

// How often a service state is polled, and how long each caller waits. The numbers
// were inline in three modules before; they live here because every one of them is
// an SCM wait.
inline constexpr DWORD UG_SERVICE_POLL_MS = 200;
inline constexpr int UG_SERVICE_STOP_POLLS = 30;    // a gated service stopped for a config change: 6 s
inline constexpr int UG_GUARD_REMOVE_POLLS = 20;    // the app's guard removal: 4 s
inline constexpr int UG_UNINSTALL_STOP_POLLS = 50;  // the installer's stop step: 10 s
inline constexpr int UG_SERVICE_START_POLLS = 10;   // the installer's wait for RUNNING: 2 s
inline constexpr DWORD UG_GUARD_START_WAIT_MS = 8000;  // the guard's own start wait

// Registers the recovery actions on an open service handle (needs
// SERVICE_CHANGE_CONFIG). Returns false and leaves GetLastError() set on failure.
inline bool ug_set_service_recovery(SC_HANDLE svc) {
    if (!svc) return false;
    SERVICE_FAILURE_ACTIONSW failure = {};
    failure.dwResetPeriod = UG_RECOVERY_RESET_PERIOD_S;
    failure.lpsaActions = const_cast<SC_ACTION*>(ug_recovery_actions());
    failure.cActions = UG_RECOVERY_ACTION_COUNT;
    return ChangeServiceConfig2W(svc, SERVICE_CONFIG_FAILURE_ACTIONS, &failure) != FALSE;
}

// Pure check of what the SCM holds against what ug_set_service_recovery writes,
// usable on a block that was queried rather than set.
inline bool ug_recovery_actions_ok(const SERVICE_FAILURE_ACTIONSW* failure) {
    if (!failure) return false;
    if (failure->dwResetPeriod != UG_RECOVERY_RESET_PERIOD_S) return false;
    if (failure->cActions != UG_RECOVERY_ACTION_COUNT) return false;
    if (!failure->lpsaActions) return false;
    const SC_ACTION* want = ug_recovery_actions();
    for (DWORD i = 0; i < UG_RECOVERY_ACTION_COUNT; ++i) {
        if (failure->lpsaActions[i].Type != want[i].Type) return false;
        if (failure->lpsaActions[i].Delay != want[i].Delay) return false;
    }
    return true;
}

// Queries the service and applies ug_recovery_actions_ok. `why` receives a short
// reason on failure so the installer and the app can log the same sentence.
inline bool ug_verify_service_recovery(SC_HANDLE svc, std::wstring* why = nullptr) {
    if (!svc) {
        if (why) *why = L"no service handle";
        return false;
    }
    DWORD bytes = 0;
    QueryServiceConfig2W(svc, SERVICE_CONFIG_FAILURE_ACTIONS, nullptr, 0, &bytes);
    if (bytes <= sizeof(SERVICE_FAILURE_ACTIONSW)) bytes = sizeof(SERVICE_FAILURE_ACTIONSW) + 4 * sizeof(SC_ACTION);
    std::vector<BYTE> raw(bytes);
    auto* failure = reinterpret_cast<SERVICE_FAILURE_ACTIONSW*>(raw.data());
    if (!QueryServiceConfig2W(svc, SERVICE_CONFIG_FAILURE_ACTIONS, raw.data(), (DWORD)raw.size(), &bytes)) {
        if (why) *why = L"failure actions could not be queried (error " + std::to_wstring(GetLastError()) + L")";
        return false;
    }
    if (!ug_recovery_actions_ok(failure)) {
        if (why) *why = L"failure actions are not the expected three restarts";
        return false;
    }
    return true;
}

// Launch protection level of one service: 0 when it is not protected, otherwise
// SERVICE_LAUNCH_PROTECTED_WINDOWS (1), _WINDOWS_LIGHT (2), _ANTIMALWARE_LIGHT (3)
// or _LSA_LIGHT (4). Read-only: the SCM query is preferred, the registry value is
// only read as a fallback for a protected service whose config the SCM refuses to
// hand to an unprotected caller.
inline DWORD ug_service_launch_protected(const wchar_t* name) {
    if (!name || !*name) return 0;
    DWORD level = 0;
    ug::unique_sc_handle scm(OpenSCManagerW(nullptr, nullptr, SC_MANAGER_CONNECT));
    if (scm) {
        ug::unique_sc_handle svc(OpenServiceW(scm.get(), name, SERVICE_QUERY_CONFIG));
        if (svc) {
            // SERVICE_LAUNCH_PROTECTED_INFO holds one DWORD, so a DWORD buffer is
            // the same shape and does not depend on the SDK spelling the struct.
            DWORD value = 0;
            DWORD bytes = 0;
            if (QueryServiceConfig2W(svc.get(), SERVICE_CONFIG_LAUNCH_PROTECTED,
                                     reinterpret_cast<LPBYTE>(&value), sizeof(value), &bytes)) {
                level = value;
            }
        }
    }
    if (level == 0) {
        const std::wstring sub = std::wstring(L"SYSTEM\\CurrentControlSet\\Services\\") + name;
        ug::unique_reg_key key;
        if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, sub.c_str(), 0, KEY_QUERY_VALUE, key.put()) == ERROR_SUCCESS) {
            DWORD value = 0;
            DWORD size = sizeof(value);
            DWORD type = 0;
            if (RegQueryValueExW(key.get(), L"LaunchProtected", nullptr, &type, reinterpret_cast<LPBYTE>(&value),
                                 &size) == ERROR_SUCCESS &&
                type == REG_DWORD) {
                level = value;
            }
        }
    }
    return level;
}

#endif  // UG_SERVICECFG_H
