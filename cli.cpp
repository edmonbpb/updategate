// language: C++, file: cli.cpp, target: Windows 10/11 x64, MSVC
// The command line: argument parsing, the --status report and the process entry
// point. The window is ui.cpp; every operation goes through restore.cpp.
#include "elevation.h"
#include "engine.h"
#include "guard_service.h"
#include "log.h"
#include "proc.h"
#include "restore.h"
#include "state.h"
#include "ui.h"
#include "winupdate.h"

#include <string>
#include <vector>

// A command line this process cannot understand is not a request at all: it gets
// its own code, so it can never be mistaken for a verdict (0/1), a pending
// transition (3) or a refusal by the guard (4).
static const int k_exit_usage = 2;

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
    // --report=<nonce>: the window launched this process elevated and cannot see its
    // stdout, so the notes and the exit code are also written where the window reads
    // them. Empty for a command line a person typed.
    std::wstring report;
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
        if (args[i].compare(0, 9, L"--report=") == 0) {
            parsed.report = args[i].substr(9);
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

// The nonce the window passed, for the two guard commands whose arguments are
// otherwise ignored. --report is the window's own switch, not a documented one.
static std::wstring report_nonce(const std::vector<std::wstring>& args) {
    for (const auto& arg : args)
        if (arg.compare(0, 9, L"--report=") == 0) return arg.substr(9);
    return {};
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
    // from the same pass. The mode is measured from exactly these inputs, through the
    // same function the guard publishes status.ini with, so --status and the window
    // cannot disagree about the same machine.
    const scm_snapshot live = query_scm_snapshot(true);
    mode_input in;
    for (int i = 0; i < k_gated_service_count; i++) {
        in.known[i] = live.services_known[i];
        in.starts[i] = live.starts[i];
        in.launch_level[i] = live.launch_level[i];
        if (!in.known[i] && fast && sf.starts_known[i]) {
            in.known[i] = true;
            in.starts[i] = sf.starts[i];
            in.launch_level[i] = (i == k_gated_medic_index && sf.medic_protected) ? 1 : 0;
        }
    }
    if (fast) {
        in.tasks_total = sf.counters.total;
        in.tasks_disabled = sf.counters.disabled;
        in.tasks_measured = published_view.fresh;
    } else {
        const std::vector<task_info> tasks = enumerate_update_tasks();
        in.tasks_total = (int)tasks.size();
        for (const auto& task : tasks) {
            if (task.status == L"Disabled") in.tasks_disabled++;
            else in.enabled_tasks.push_back(task.name);
        }
        in.tasks_measured = !tasks.empty();
    }
    measured_mode measured;
    const gate_mode mode = measure_mode(in, measured);
    const int tasks_total = in.tasks_total;
    const int tasks_disabled = in.tasks_disabled;

    std::wstring out;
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
        for (const auto& reason : measured.reasons) out += L"reason: " + reason + L"\r\n";
    }
    if (sf.alert && sf.alert_since > 0) {
        std::wstring line = L"alert: the measured state has stayed partial for " +
                            elapsed_text(now - sf.alert_since) + L", items:";
        for (const auto& item : sf.alert_items) line += L" " + item;
        out += line + L"\r\n";
    }
    for (int i = 0; i < k_gated_service_count; i++) {
        const bool live_known = live.services_known[i];
        const bool known = live_known || (fast && sf.starts_known[i]);
        const DWORD start = live_known ? live.starts[i] : sf.starts[i];
        std::wstring line = std::wstring(gated_service(i)) + L": ";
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
        } else if (!live_known && i == k_gated_medic_index && sf.medic_protected) {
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
    out += L"tasks: " + std::to_wstring(tasks_disabled) + L"/" +
           std::to_wstring(tasks_total) + L" disabled";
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
        if (!view.fresh || sf.counters.disabled != tasks_disabled || sf.counters.total != tasks_total) {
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
        // The window that launched this process elevated reads the same notes and the
        // same exit code from here; a command line a person typed passes no nonce and
        // nothing is written.
        if (!parsed.report.empty()) ug_elevation::write_result(parsed.report, code, r.notes);
        return code;
    }
    if (arg == L"--install-guard") {
        op_result r = guard_install();
        for (const auto& n : r.notes) out(n + L"\r\n");
        const int code = r.ok ? 0 : 1;
        const std::wstring nonce = report_nonce(args);
        if (!nonce.empty()) ug_elevation::write_result(nonce, code, r.notes);
        return code;
    }
    if (arg == L"--remove-guard") {
        op_result r = guard_remove();
        for (const auto& n : r.notes) out(n + L"\r\n");
        const int code = r.ok ? 0 : 1;
        const std::wstring nonce = report_nonce(args);
        if (!nonce.empty()) ug_elevation::write_result(nonce, code, r.notes);
        return code;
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
