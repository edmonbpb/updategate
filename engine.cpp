// language: C++, file: engine.cpp, target: Windows 10/11 x64, MSVC
// The gate itself: one block or allow operation, the assessment that decides what
// mode the machine is in, and the task counters published in status.ini.
#include "engine.h"

#include "alert.h"
#include "log.h"
#include "proc.h"
#include "restore.h"
#include "restore_converge.h"
#include "unique_handle.h"

#include <cstdio>
#include <string>
#include <utility>
#include <vector>

#pragma comment(lib, "advapi32.lib")

static int g_tasks_disabled = 0;
static int g_tasks_total = 0;
static long long g_tasks_measured_at = 0;  // unix seconds the counters above were measured at
static bool g_tasks_stale = true;          // counters are not backed by a measurement in this process

void op_result::note(const std::wstring& text) {
    notes.push_back(text);
    progress_step(text);
}

void op_result::fail(const std::wstring& text) {
    ok = false;
    notes.push_back(text);
    failures.push_back(text);
    progress_step(text);
}

void op_result::except(const std::wstring& text) {
    notes.push_back(text);
    exceptions.push_back(text);
    progress_step(text);
}

// Loads the snapshot and turns it into the plan the restore executes. The decision
// itself is compute_restore_plan(); this wrapper only reads the file and records
// the fallback note.
static restore_plan build_restore_plan(op_result& r) {
    const snapshot snap = load_snapshot(&r.notes);
    if (!snap.valid) {
        r.note(L"no valid snapshot - restoring Windows Update defaults (wuauserv=3, UsoSvc=2, WaaSMedicSvc=3)");
    }
    return compute_restore_plan(snap);
}

// The mode the gate reports, derived from measurements only. `services_exempt`
// counts disabled services that Windows itself will not let us re-enable, so a
// machine whose only disabled service is launch-protected still reads "allowed".
gate_mode derive_gate_mode(int services_total, int services_disabled, int services_exempt,
                           int tasks_total, int tasks_enabled) {
    if (services_total == k_gated_service_count && services_disabled == k_gated_service_count &&
        tasks_total > 0 && tasks_enabled == 0)
        return gate_mode::blocked;
    if (services_total == k_gated_service_count && services_disabled == services_exempt && tasks_total > 0 &&
        tasks_enabled == tasks_total)
        return gate_mode::allowed;
    return gate_mode::partial;
}

// The one place a mode is decided, and it only ever looks at measurements: the
// three services' start types and the tracked tasks' states. The intent in
// state.ini never enters, which is what makes status.ini a report instead of a
// claim - 1.2.2 published the intent there, and a service Windows servicing had
// reset stayed invisible for two days.
gate_mode measure_mode(const mode_input& in, measured_mode& out) {
    out = measured_mode{};
    int services_total = 0;
    int services_disabled = 0;
    int services_exempt = 0;
    for (int i = 0; i < k_gated_service_count; i++) {
        const wchar_t* name = gated_service(i);
        if (!in.known[i]) {
            out.items.push_back(std::wstring(L"service:") + name);
            out.reasons.push_back(std::wstring(L"service ") + name + L": state unknown");
            continue;
        }
        services_total++;
        if (in.starts[i] == SERVICE_DISABLED) {
            services_disabled++;
            if (in.launch_level[i] != 0) services_exempt++;
        } else {
            out.items.push_back(std::wstring(L"service:") + name);
            out.reasons.push_back(std::wstring(L"service ") + name + L": start type " +
                                  std::to_wstring(in.starts[i]));
        }
    }
    const int tasks_enabled = in.tasks_total - in.tasks_disabled;
    if (!in.tasks_measured) {
        out.items.push_back(L"tasks");
        out.reasons.push_back(L"the tracked update tasks were not measured");
    } else if (tasks_enabled > 0) {
        if (in.enabled_tasks.empty()) {
            out.items.push_back(L"tasks");
            out.reasons.push_back(std::to_wstring(tasks_enabled) + L" of " +
                                  std::to_wstring(in.tasks_total) + L" tracked update tasks are enabled");
        } else {
            for (const auto& name : in.enabled_tasks) {
                out.items.push_back(L"task:" + name);
                out.reasons.push_back(L"task enabled: " + name);
            }
        }
    }
    if (in.tasks_measured) {
        out.mode = derive_gate_mode(services_total, services_disabled, services_exempt, in.tasks_total,
                                    tasks_enabled);
    } else {
        // No task evidence: the gate can still be open, because the services are what
        // Windows Update needs, but it can never be claimed closed.
        out.mode = services_total == k_gated_service_count && services_disabled == services_exempt
                      ? gate_mode::allowed
                                                                              : gate_mode::partial;
    }
    if (out.mode != gate_mode::partial) {
        out.items.clear();
        out.reasons.clear();
    } else if (out.reasons.empty()) {
        out.reasons.push_back(L"not every gated service or update task could be verified");
    }
    return out.mode;
}

void add_service_finding(assessment& a, const wchar_t* name, bool known, DWORD start,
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
assessment assess_state(const std::vector<task_info>& tasks) {
    assessment a;
    for (int i = 0; i < k_gated_service_count; i++) {
        const wchar_t* name = gated_service(i);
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

// One measurement of the machine for a publisher: the three services from one SCM
// pass and the freshest task counters this process can stand behind. The counters
// carry their own provenance, so a publisher never presents an older measurement as
// a newer one (1.1.0 did exactly that).
gate_measurement measure_gate_now() {
    gate_measurement m;
    const scm_snapshot live = query_scm_snapshot(true);
    for (int i = 0; i < k_gated_service_count; i++) {
        m.starts[i] = live.starts[i];
        m.starts_known[i] = live.services_known[i];
        m.launch_level[i] = live.launch_level[i];
    }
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
    m.tasks_disabled = disabled;
    m.tasks_total = total;
    m.tasks_measured_at = measured_at;
    m.tasks_stale = stale;
    const counter_view view = evaluate_counters(total, stale, measured_at, ug_now_seconds());
    mode_input in;
    for (int i = 0; i < k_gated_service_count; i++) {
        in.starts[i] = m.starts[i];
        in.known[i] = m.starts_known[i];
        in.launch_level[i] = m.launch_level[i];
    }
    in.tasks_total = total;
    in.tasks_disabled = disabled;
    in.tasks_measured = view.fresh;
    measure_mode(in, m.mode);
    return m;
}

// Refuses the block while Windows is servicing or about to finish an update: the
// update services are stopped and disabled below, and doing that in the middle of an
// install can leave the machine half-serviced. --block --force (Shift+click in the
// window) is the documented override.
bool block_allowed_by_activity(bool force, op_result& r) {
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

op_result apply_block(bool force) {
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
    const block_plan plan = compute_block_plan(hx_enumerate_tasks());
    for (const auto& name : plan.services) {
        DWORD error = 0;
        hx_force_service_start(name.c_str(), SERVICE_DISABLED, &error);
        DWORD measured = 0;
        bool known = service_start_type(name.c_str(), measured);
        if (known && measured == SERVICE_DISABLED) {
            r.note(L"service " + name + L": stopped and disabled");
        } else if (known) {
            wchar_t buf[64];
            swprintf_s(buf, L" (error %lu)", error);
            r.fail(L"service " + name + L": still start type " + std::to_wstring(measured) + buf);
            log_failure(name.c_str(), error);
        } else {
            r.fail(L"service " + name + L": state could not be verified");
        }
    }
    std::vector<std::wstring> disabled_now;
    for (const auto& name : plan.tasks) {
        if (hx_task_set_enabled(name, false)) {
            r.note(L"task disabled: " + name);
            disabled_now.push_back(name);
        } else {
            r.fail(L"task refused: " + name);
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
    ug::unique_sc_handle scm(OpenSCManagerW(nullptr, nullptr, SC_MANAGER_CONNECT));
    if (scm) {
        ug::unique_sc_handle svc(OpenServiceW(scm.get(), GUARD_SERVICE, SERVICE_START | SERVICE_QUERY_STATUS));
        if (svc) {
            r.note(L"guard service: enforcing the SYSTEM-owned items");
            StartServiceW(svc.get(), 0, nullptr);
        } else {
            r.note(L"guard service not installed - SYSTEM-owned tasks were refused, install it for full coverage");
        }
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

bool updates_gated() {
    for (int i = 0; i < k_gated_service_count; i++) {
        DWORD start = 0;
        if (service_start_type(gated_service(i), start) && start == SERVICE_DISABLED) return true;
    }
    return false;
}

bool recovery_needed() {
    if (read_mode() != gate_mode::allowed) return true;
    if (GetFileAttributesW(data_path(L"snapshot.ini").c_str()) != INVALID_FILE_ATTRIBUTES) return true;
    if (GetFileAttributesW(data_path(L"snapshot.bak").c_str()) != INVALID_FILE_ATTRIBUTES) return true;
    return updates_gated();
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

op_result apply_allow() {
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
const long long k_counters_fresh_s = 420;   // the guard republishes every 5 minutes
const long long k_counters_usable_s = 3600;

counter_view evaluate_counters(int total, bool stale, long long measured_at, long long now) {
    counter_view view;
    if (total <= 0 || stale || measured_at <= 0) return view;
    view.age_s = now - measured_at;
    if (view.age_s < 0) view.age_s = 0;
    view.fresh = view.age_s <= k_counters_fresh_s;
    view.usable = view.age_s <= k_counters_usable_s;
    return view;
}

void write_status_file() { write_status_file(measure_gate_now()); }

void write_status_file(const gate_measurement& m) {
    ensure_data_dir();
    std::wstring text;
    // The measured mode, never the intent: this is the field a person reads to know
    // what the machine is doing, so it has to be what was measured on this pass.
    text += std::wstring(L"mode=") + mode_text(m.mode.mode) + L"\r\n";
    for (const auto& item : m.mode.items) text += L"mode_item=" + item + L"\r\n";
    for (const auto& reason : m.mode.reasons) text += L"mode_reason=" + reason + L"\r\n";
    for (int i = 0; i < k_gated_service_count; i++) {
        text += std::wstring(L"svc=") + gated_service(i) + L"=" +
                (m.starts_known[i] ? std::to_wstring(m.starts[i]) : L"unknown") + L"\r\n";
    }
    // Published so readers do not have to open the SCM to know whether the Medic
    // service's disabled state is a documented launch-protection exception.
    text += std::wstring(L"medic_protected=") +
            (m.starts_known[k_gated_medic_index] && m.starts[k_gated_medic_index] == SERVICE_DISABLED &&
                 m.launch_level[k_gated_medic_index] != 0
             ? L"1"
             : L"0") +
            L"\r\n";
    text += std::wstring(L"tasks_disabled=") + std::to_wstring(m.tasks_disabled) + L"\r\n";
    text += std::wstring(L"tasks_total=") + std::to_wstring(m.tasks_total) + L"\r\n";
    text += std::wstring(L"tasks_measured_at=") + std::to_wstring(m.tasks_measured_at) + L"\r\n";
    text += std::wstring(L"tasks_stale=") + (m.tasks_stale ? L"1" : L"0") + L"\r\n";
    // The alert episode the guard keeps, so a reader that only has this file can
    // show the banner and name the items without opening another one.
    const partial_alert_state alert = load_partial_alert();
    text += std::wstring(L"alert=") + (alert.episode ? L"1" : L"0") + L"\r\n";
    if (alert.episode) {
        text += L"alert_since=" + std::to_wstring(alert.since) + L"\r\n";
        for (const auto& item : alert.items) text += L"alert_item=" + item + L"\r\n";
    }
    // The file itself is the only authority on whether this text is already there:
    // an in-memory "last written" copy would skip a needed republish after another
    // process (the app's --status --full, the CLI) wrote a different text, and
    // status.ini would keep a measurement this pass has already superseded.
    const std::wstring path = data_path(L"status.ini");
    if (read_text(path) == text) return;
    write_text(path, text);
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
void publish_task_measurement(const std::vector<task_info>& tasks) {
    if (tasks.empty()) {
        g_tasks_stale = true;
        return;
    }
    count_tasks(tasks);
    g_tasks_measured_at = ug_now_seconds();
    g_tasks_stale = false;
}

// Re-measures the tracked tasks. An empty enumeration counts as a failure (missing
// or refused schtasks), not as a machine without update tasks: the old numbers are
// kept but marked stale so no reader can mistake them for a fresh measurement.
bool refresh_task_counters() {
    const std::vector<task_info> tasks = hx_enumerate_tasks();
    publish_task_measurement(tasks);
    return !tasks.empty();
}
