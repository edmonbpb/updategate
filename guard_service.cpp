// language: C++, file: guard_service.cpp, target: Windows 10/11 x64, MSVC
// The resident watchdog: its service loop, the recovery actions it registers, the
// enforcement pass, and the install/remove the app and the installer share.
#include "guard_service.h"

#include "aclcheck.h"
#include "alert.h"
#include "log.h"
#include "proc.h"
#include "restore.h"
#include "servicecfg.h"
#include "state.h"

#include <cstdio>
#include <string>
#include <vector>

#pragma comment(lib, "advapi32.lib")

static SERVICE_STATUS_HANDLE g_svc_status = nullptr;
static SERVICE_STATUS g_svc_state = {};

static HANDLE g_svc_event = nullptr;  // stop/shutdown
static HANDLE g_svc_wake = nullptr;   // user-defined restore wake-up

// Guard cadence: services and policies every k_enforce_interval_ms, the full task
// sweep every tenth pass, and a pending restore request is noticed within
// k_idle_poll_ms even when the wake control never arrives.
static const DWORD k_enforce_interval_ms = 30000;
static const DWORD k_idle_poll_ms = 2000;

static const DWORD k_guard_start_wait_ms = 8000;

static bool g_enforce_paused = false;

void enforce_quiet(bool full) {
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
        publish_task_measurement(tasks);
    }
    // One measurement per pass decides both what status.ini publishes and whether
    // the partial state has outlived its settling time. The alert is an episode, not
    // a per-pass event: it opens once, names what is wrong, and closes when the
    // measurement is complete again.
    const gate_measurement measured = measure_gate_now();
    partial_alert_state alert = load_partial_alert();
    const partial_alert_decision step = partial_alert_step(
        alert, measured.mode.mode == gate_mode::partial, measured.mode.items, ug_now_seconds());
    if (step.changed && !save_partial_alert(alert)) {
        log_line(L"guard: the partial-state alert could not be recorded");
    }
    if (step.opened) {
        log_intervention(L"partial-alert", L"mode:partial");
        std::wstring detail = L"guard: partial state persisted for " + std::to_wstring(alert.consecutive) +
                              L" enforcement passes:";
        for (const auto& item : alert.items) detail += L" " + item;
        log_line(detail.c_str());
    }
    if (step.cleared) log_line(L"guard: partial state cleared; the alert episode is over");
    write_status_file(measured);
}

// True when the guard is installed and running, starting it when asked. The guard
// is the only component that can change the SYSTEM-protected tasks, so both the
// CLI and the window go through it whenever it is there.
#ifdef UPDATEGATE_HARNESS
// Harness build only: never opens the live service manager.
static bool (*g_harness_guard_ready)(bool start) = nullptr;
#endif

bool guard_service_ready(bool start) {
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
bool guard_wake() {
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

bool nudge_guard() {
#ifdef UPDATEGATE_HARNESS
    if (g_harness_nudge) return g_harness_nudge();
#endif
    return guard_wake();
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

int run_as_service() {
    SERVICE_TABLE_ENTRYW table[] = {{GUARD_SERVICE, svc_main}, {nullptr, nullptr}};
    if (!StartServiceCtrlDispatcherW(table)) return 1;
    return 0;
}

// ---------------------------------------------------------------- guard install

op_result guard_install() {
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

op_result guard_remove() {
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

