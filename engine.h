// language: C++, file: engine.h, target: Windows 10/11 x64, MSVC
// The gate itself: one block or allow operation, the assessment that decides what
// mode the machine is in, and the task counters published in status.ini. The
// decisions come from plan.h; this module performs them.
#pragma once

#include "plan.h"
#include "state.h"
#include "winupdate.h"

#include <string>
#include <vector>

struct op_result {
    bool ok = true;
    // The guard is still working: the wait ended without a verdict. This is not a
    // failure, so the window can say "pending" instead of painting the result red.
    bool pending = false;
    // The person dismissed the UAC prompt, so nothing ran and nothing changed. It is
    // not a failure of the operation either: the window says "cancelled" and leaves
    // the measured mode alone.
    bool cancelled = false;
    std::wstring summary;
    std::vector<std::wstring> notes;
    std::vector<std::wstring> failures;
    std::vector<std::wstring> exceptions;
    // Every recorded line is also one progress step while the guard is running a
    // request, so the caller can watch the transition move instead of guessing.
    void note(const std::wstring& text);
    void fail(const std::wstring& text);
    // A documented limitation: it goes into the notes but does not fail the
    // operation, so the caller can tell "restored" from "restored as far as this
    // machine allows".
    void except(const std::wstring& text);
};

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
gate_mode derive_gate_mode(int services_total, int services_disabled, int services_exempt,
                           int tasks_total, int tasks_enabled);

// One measurement of the machine, in the shape measure_mode() reads. Every caller
// that reports a mode fills this from what it actually measured, so the guard's
// status.ini, --status and the window cannot disagree about the same machine.
struct mode_input {
    DWORD starts[k_gated_service_count] = {0, 0, 0};
    bool known[k_gated_service_count] = {false, false, false};
    DWORD launch_level[k_gated_service_count] = {0, 0, 0};
    int tasks_total = 0;
    int tasks_disabled = 0;
    // The task counters are backed by a measurement recent enough to stand behind.
    // Without one the gate can still be open (the services are what Windows Update
    // needs) but it can never be claimed closed.
    bool tasks_measured = false;
    // The enabled tasks by name, when the caller enumerated them. Empty means the
    // caller only has counters, and the reason names the count instead.
    std::vector<std::wstring> enabled_tasks;
};

struct measured_mode {
    gate_mode mode = gate_mode::partial;
    // What keeps the mode from being complete: "service:wuauserv", "task:<path>",
    // "tasks" when only the counters are known. Empty for blocked and allowed.
    std::vector<std::wstring> items;
    std::vector<std::wstring> reasons;
};

// The one place a mode is decided. Pure, so every harness can drive it.
gate_mode measure_mode(const mode_input& in, measured_mode& out);

// A measurement taken now: one SCM pass for the three services and the freshest
// task counters this process can stand behind.
struct gate_measurement {
    measured_mode mode;
    DWORD starts[k_gated_service_count] = {0, 0, 0};
    bool starts_known[k_gated_service_count] = {false, false, false};
    DWORD launch_level[k_gated_service_count] = {0, 0, 0};
    int tasks_disabled = 0;
    int tasks_total = 0;
    long long tasks_measured_at = 0;
    bool tasks_stale = true;
};

gate_measurement measure_gate_now();

void add_service_finding(assessment& a, const wchar_t* name, bool known, DWORD start,
                         bool launch_protected);
assessment assess_state(const std::vector<task_info>& tasks);

// Refuses the block while Windows is servicing or about to finish an update: the
// update services are stopped and disabled below, and doing that in the middle of an
// install can leave the machine half-serviced. --block --force (Shift+click in the
// window) is the documented override.
bool block_allowed_by_activity(bool force, op_result& r);
op_result apply_block(bool force = false);
op_result apply_allow();

bool updates_gated();
bool recovery_needed();

// Task counters published in status.ini carry the time of the measurement behind
// them, because the app, the guard and the CLI all publish this file and 1.1.0 let
// an older in-memory copy overwrite a fresher measurement (observed: 23/23 while 19
// tasks were disabled). A writer now publishes the freshest measurement it knows
// about and never its own older numbers, and says when the numbers are stale.
// A measurement is fresh while it is younger than the guard's own republish cycle
// and usable while it can still be believed at all. The window shows the age of a
// fresh measurement and refuses to derive "blocked" from an unusable one; 1.1.0
// presented week-old counters as current.
extern const long long k_counters_fresh_s;   // the guard republishes every 5 minutes
extern const long long k_counters_usable_s;

struct counter_view {
    long long age_s = -1;  // -1 when there is no measurement at all
    bool fresh = false;
    bool usable = false;
};

counter_view evaluate_counters(int total, bool stale, long long measured_at, long long now);
// Records a task measurement this process took: the counters and the time they were
// measured at. An empty enumeration is a failed measurement, not a machine without
// tasks, so the previous numbers are kept and marked stale.
void publish_task_measurement(const std::vector<task_info>& tasks);
// Publishes the measured mode, the items behind it, the service start types, the
// counters and the open alert episode. The no-argument form measures first.
void write_status_file();
void write_status_file(const gate_measurement& measured);
bool refresh_task_counters();
