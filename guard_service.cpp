// language: C++, file: guard_service.cpp, target: Windows 10/11 x64, MSVC
// The resident watchdog: its service loop, the recovery actions it registers, the
// enforcement pass, and the install/remove the app and the installer share.
#include "guard_service.h"

#include "aclcheck.h"
#include "alert.h"
#include "log.h"
#include "proc.h"
#include "restore.h"
#include "service_ctl.h"
#include "servicecfg.h"
#include "state.h"
#include "unique_handle.h"

#include <cstdio>
#include <string>
#include <vector>

#pragma comment(lib, "advapi32.lib")

static SERVICE_STATUS_HANDLE g_svc_status = nullptr;
static SERVICE_STATUS g_svc_state = {};

static ug::unique_handle g_svc_event;  // stop/shutdown
static ug::unique_handle g_svc_wake;   // user-defined restore wake-up

// Guard cadence: services and policies every k_enforce_interval_ms, the full task
// sweep every tenth pass, and a pending restore request is noticed within
// k_idle_poll_ms even when the wake control never arrives.
static const DWORD k_enforce_interval_ms = 30000;
static const DWORD k_idle_poll_ms = 2000;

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
    for (int i = 0; i < k_gated_service_count; i++) {
        const wchar_t* name = gated_service(i);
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
    // measurement is complete again. The pass itself lives in alert.cpp so the
    // load -> step -> save cycle is the one the regression harness drives.
    const gate_measurement measured = measure_gate_now();
    partial_alert_pass(measured.mode.mode == gate_mode::partial, measured.mode.items, ug_now_seconds());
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
    ug::unique_sc_handle scm(OpenSCManagerW(nullptr, nullptr, SC_MANAGER_CONNECT));
    if (!scm) return false;
    ug::unique_sc_handle svc(OpenServiceW(scm.get(), GUARD_SERVICE, SERVICE_QUERY_STATUS | SERVICE_START));
    bool ready = false;
    if (svc) {
        SERVICE_STATUS st = {};
        bool poll = true;
        if (QueryServiceStatus(svc.get(), &st) && st.dwCurrentState != SERVICE_RUNNING) {
            if (!start) {
                poll = false;
            } else if (StartServiceW(svc.get(), 0, nullptr) == FALSE &&
                       GetLastError() != ERROR_SERVICE_ALREADY_RUNNING) {
                // A disabled guard, or one the SCM refused to start, is not going to
                // answer: return at once instead of polling for the whole window.
                poll = false;
            }
        }
        if (poll) {
            for (DWORD waited = 0;; waited += UG_SERVICE_POLL_MS) {
                if (QueryServiceStatus(svc.get(), &st) && st.dwCurrentState == SERVICE_RUNNING) {
                    ready = true;
                    break;
                }
                if (!start || waited >= UG_GUARD_START_WAIT_MS) break;
                Sleep(UG_SERVICE_POLL_MS);
            }
        }
    }
    return ready;
}

// Rings the guard's doorbell. The request file is what authorises the work, so a
// failure here only costs latency.
bool guard_wake() {
    ug::unique_sc_handle scm(OpenSCManagerW(nullptr, nullptr, SC_MANAGER_CONNECT));
    if (!scm) return false;
    ug::unique_sc_handle svc(OpenServiceW(scm.get(), GUARD_SERVICE, SERVICE_USER_DEFINED_CONTROL));
    if (!svc) return false;
    SERVICE_STATUS st = {};
    return ControlService(svc.get(), UG_SVC_CONTROL_RESTORE, &st) != FALSE;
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
        if (g_svc_event) SetEvent(g_svc_event.get());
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
        if (g_svc_wake) SetEvent(g_svc_wake.get());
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
    g_svc_event.reset(CreateEventW(nullptr, TRUE, FALSE, nullptr));
    g_svc_wake.reset(CreateEventW(nullptr, TRUE, FALSE, nullptr));
    // Publish a measurement this process took itself, so status.ini never starts a
    // session with counters from an earlier run that this process cannot stand behind.
    // A failed measurement is published as stale rather than as a fresh 0/0.
    refresh_task_counters();
    write_status_file();
    ULONGLONG next_enforce = 0;
    int tick = 0;
    while (!g_svc_stop) {
        HANDLE waits[2] = {g_svc_event.get(), g_svc_wake.get()};
        const DWORD wait = WaitForMultipleObjects(2, waits, FALSE, k_idle_poll_ms);
        if (g_svc_stop) break;
        if (wait == WAIT_OBJECT_0 + 1) ResetEvent(g_svc_wake.get());
        if (svc_process_restore_request()) continue;
        const ULONGLONG now = GetTickCount64();
        if (mode_blocked() && now >= next_enforce) {
            enforce_quiet(tick % 10 == 0);
            tick++;
            next_enforce = now + k_enforce_interval_ms;
        }
    }
    g_svc_event.reset();
    g_svc_wake.reset();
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
    ug_service_ctl::install_request request;
    request.name = GUARD_SERVICE;
    request.display_name = L"UpdateGate Update Guard";
    request.description = L"Keeps the Windows Update gate closed while UpdateGate is set to block.";
    request.bin_path = L"\"" + g_exe_path + L"\" --svc";
    const ug_service_ctl::install_result installed = ug_service_ctl::install(request);
    if (installed.stage == ug_service_ctl::install_stage::open_scm) {
        wchar_t buf[160];
        swprintf_s(buf, L"guard service: cannot open the service manager (error %lu)", installed.error);
        log_failure(L"guard install", installed.error);
        r.fail(buf);
        r.summary = L"guard service: install failed";
        return r;
    }
    if (installed.recovery_attempted && !installed.recovery) {
        log_line(L"guard service: recovery actions were not registered");
        r.note(L"guard service: recovery actions could not be verified: " + installed.recovery_why);
    }
    if (installed.ok()) {
        r.summary = L"guard service: installed and running";
        r.note(r.summary);
        log_line(L"guard service installed");
    } else {
        const DWORD last_error = installed.error ? installed.error : GetLastError();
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
    const ug_service_ctl::remove_result removed = ug_service_ctl::remove(GUARD_SERVICE);
    if (removed.ok) {
        r.summary = L"guard service: removed";
        r.note(r.summary);
        log_line(L"guard service removed");
    } else if (!removed.scm_opened) {
        wchar_t buf[160];
        swprintf_s(buf, L"guard service: cannot open the service manager (error %lu)", removed.error);
        log_failure(L"guard remove", removed.error);
        r.fail(buf);
        r.summary = L"guard service: remove failed";
    } else {
        const DWORD last_error = removed.error ? removed.error : GetLastError();
        wchar_t buf[160];
        swprintf_s(buf, L"guard service: remove failed (error %lu)", last_error);
        log_failure(L"guard remove", last_error);
        r.fail(buf);
        r.summary = L"guard service: remove failed";
    }
    return r;
}

