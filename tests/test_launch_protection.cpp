// language: C++, file: test_launch_protection.cpp, target: Windows 10/11 x64, MSVC
// The launch-protection fix, in three parts:
//
//  A. measure_mode(): the one place a mode is decided, from service start types and
//     task states only. Every reader (status.ini, --status, the window) goes through
//     it, so the two-day gap where status.ini said "blocked" while a service was
//     manual cannot come back.
//  B. The partial-state alert state machine: one episode per run of partial passes,
//     one line and one announcement per episode.
//  C. The registry fallback for a service the SCM refuses to change: a real scratch
//     service, created and deleted inside this run, with the SCM refusal forced so
//     the fallback path runs. Nothing else on the machine is touched: the data
//     folder is a temporary directory, and the installed app, the guard service and
//     C:\ProgramData\UpdateGate are never opened.
#include "aclcheck.h"
#define ug_secure_data_dir(path) (true)
#define wWinMain updategate_entry_unused
#include "ug_app_unit.h"
#undef wWinMain

#include <cstdio>
#include <string>
#include <vector>

static int g_checks = 0;
static int g_failures = 0;
static int g_skipped = 0;

static void check(bool ok, const char* what) {
    g_checks++;
    if (!ok) {
        g_failures++;
        std::printf("FAIL: %s\n", what);
    }
}

static std::wstring make_temp_dir() {
    wchar_t base[MAX_PATH] = {};
    GetTempPathW(MAX_PATH, base);
    wchar_t dir[MAX_PATH] = {};
    swprintf_s(dir, L"%sug-launch-%lu", base, GetCurrentProcessId());
    CreateDirectoryW(dir, nullptr);
    return dir;
}

// ---------------------------------------------------------------- A. measured mode

static mode_input all_disabled() {
    mode_input in;
    for (int i = 0; i < 3; i++) {
        in.known[i] = true;
        in.starts[i] = SERVICE_DISABLED;
    }
    in.tasks_total = 23;
    in.tasks_disabled = 23;
    in.tasks_measured = true;
    return in;
}

static void test_measure_mode() {
    measured_mode m;
    const mode_input blocked = all_disabled();
    check(measure_mode(blocked, m) == gate_mode::blocked, "three disabled services and every task disabled is blocked");
    check(m.items.empty() && m.reasons.empty(), "a complete block names no item and no reason");

    // The two-day gap: Windows servicing reset the Medic service to manual.
    mode_input drift = blocked;
    drift.starts[2] = SERVICE_DEMAND_START;
    check(measure_mode(drift, m) == gate_mode::partial, "a service Windows reset makes the measured mode partial");
    check(m.items.size() == 1 && m.items[0] == L"service:WaaSMedicSvc", "the partial mode names the service");
    check(!m.reasons.empty() && m.reasons[0].find(L"start type 3") != std::wstring::npos,
          "the reason says which start type was measured");

    // Restored: the services are open and the protected one is the only disabled one.
    mode_input open = blocked;
    open.starts[0] = SERVICE_DEMAND_START;
    open.starts[1] = SERVICE_AUTO_START;
    open.launch_level[2] = 2;
    open.tasks_disabled = 0;
    check(measure_mode(open, m) == gate_mode::allowed, "a launch-protected exception still reads allowed");
    check(m.items.empty(), "allowed names no item");

    // Enabled tasks keep it partial, and each one is named.
    mode_input tasks = blocked;
    tasks.tasks_disabled = 21;
    tasks.enabled_tasks = {L"\\Microsoft\\Windows\\UpdateOrchestrator\\Schedule Scan",
                           L"\\Microsoft\\Windows\\WindowsUpdate\\Scheduled Start"};
    check(measure_mode(tasks, m) == gate_mode::partial, "enabled tasks keep the measured mode partial");
    check(m.items.size() == 2 && m.items[0] == L"task:\\Microsoft\\Windows\\UpdateOrchestrator\\Schedule Scan",
          "each enabled task is named as an item");

    // Counters only: the same partial mode, naming the group instead of the tasks.
    mode_input counters = tasks;
    counters.enabled_tasks.clear();
    check(measure_mode(counters, m) == gate_mode::partial, "counters alone still measure partial");
    check(m.items.size() == 1 && m.items[0] == L"tasks", "counters alone name the task group");
    check(!m.reasons.empty() && m.reasons[0].find(L"2 of 23") != std::wstring::npos,
          "the reason carries the counts");

    // No task measurement: never blocked, and open services still read allowed.
    mode_input unmeasured = blocked;
    unmeasured.tasks_measured = false;
    check(measure_mode(unmeasured, m) == gate_mode::partial, "no task evidence never claims blocked");
    mode_input unmeasured_open = open;
    unmeasured_open.tasks_measured = false;
    check(measure_mode(unmeasured_open, m) == gate_mode::allowed,
          "open services still read allowed without task evidence");

    // An unreadable service is partial and named.
    mode_input unknown = blocked;
    unknown.known[0] = false;
    check(measure_mode(unknown, m) == gate_mode::partial, "an unreadable service is partial");
    check(m.items.size() == 1 && m.items[0] == L"service:wuauserv", "the unreadable service is named");
}

// ---------------------------------------------------------------- B. alert state machine

static void test_alert_state_machine() {
    partial_alert_state state;
    const std::vector<std::wstring> items = {L"service:WaaSMedicSvc"};
    partial_alert_decision step = partial_alert_step(state, true, items, 1000);
    check(!step.opened && state.consecutive == 1, "one partial pass is settling time, not an alert");
    step = partial_alert_step(state, true, items, 1030);
    check(!step.opened && state.consecutive == 2, "two partial passes still do not alert");
    step = partial_alert_step(state, true, items, 1060);
    check(step.opened && state.episode && state.since == 1060, "the third partial pass opens one episode");
    check(step.changed, "opening the episode is persisted");
    step = partial_alert_step(state, true, items, 1090);
    check(!step.opened && !step.changed, "a pass inside the episode writes nothing (no spam)");
    step = partial_alert_step(state, true, {L"service:WaaSMedicSvc", L"tasks"}, 1120);
    check(!step.opened && step.changed, "a second item joins the open episode without a second alert");
    check(state.items.size() == 2, "the episode names what is wrong now");
    step = partial_alert_step(state, false, {}, 1150);
    check(step.cleared && !state.episode && state.consecutive == 0, "a complete measurement closes the episode");
    step = partial_alert_step(state, true, items, 1180);
    check(!step.opened && state.consecutive == 1, "the counter restarts after the episode closed");
    partial_alert_step(state, true, items, 1210);
    step = partial_alert_step(state, true, items, 1240);
    check(step.opened && state.since == 1240, "a second episode alerts again");
}

// ---------------------------------------------------------------- C. published state

static gate_measurement measurement_of(const mode_input& in) {
    gate_measurement m;
    for (int i = 0; i < 3; i++) {
        m.starts[i] = in.starts[i];
        m.starts_known[i] = in.known[i];
        m.launch_level[i] = in.launch_level[i];
    }
    m.tasks_total = in.tasks_total;
    m.tasks_disabled = in.tasks_disabled;
    m.tasks_measured_at = ug_now_seconds();
    m.tasks_stale = !in.tasks_measured;
    measure_mode(in, m.mode);
    return m;
}

static void test_published_state(const std::wstring& dir) {
    g_data_dir = dir;
    write_status_file(measurement_of(all_disabled()));
    status_file sf = read_status_file();
    check(sf.mode_known && sf.mode == gate_mode::blocked, "status.ini publishes the measured blocked mode");
    check(sf.mode_items.empty() && sf.mode_reasons.empty(), "a blocked status.ini names no item");

    mode_input drift = all_disabled();
    drift.starts[2] = SERVICE_DEMAND_START;
    write_status_file(measurement_of(drift));
    sf = read_status_file();
    check(sf.mode_known && sf.mode == gate_mode::partial, "status.ini publishes partial when a service drifted");
    check(sf.mode_items.size() == 1 && sf.mode_items[0] == L"service:WaaSMedicSvc", "the item is published");
    check(!sf.mode_reasons.empty(), "the reason is published");
    check(!sf.alert, "no episode is published before one opens");

    partial_alert_state alert;
    alert.episode = true;
    alert.since = 1700000000;
    alert.items = {L"service:WaaSMedicSvc"};
    check(save_partial_alert(alert), "the open episode is saved");
    write_status_file(measurement_of(drift));
    sf = read_status_file();
    check(sf.alert && sf.alert_since == 1700000000, "status.ini publishes the open episode");
    check(sf.alert_items.size() == 1 && sf.alert_items[0] == L"service:WaaSMedicSvc",
          "the published episode names the items");
    check(load_partial_alert().episode, "the episode survives a reload");

    check(!partial_alert_announced(1700000000), "an episode is not announced before the window shows it");
    check(partial_alert_mark_announced(1700000000), "the announcement is recorded");
    check(partial_alert_announced(1700000000), "the same episode is not announced twice");
    check(!partial_alert_announced(1700000060), "a new episode is announced again");

    // The mode a reader gets is the mode that was measured, not the intent in
    // state.ini: a blocked intent with a drifted service still reads partial.
    write_mode(gate_mode::blocked, {});
    sf = read_status_file();
    check(sf.mode == gate_mode::partial, "the published mode ignores the intent in state.ini");
}

// ---------------------------------------------------------------- D. scratch service

static bool elevated() {
    HANDLE token = nullptr;
    if (!OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &token)) return false;
    TOKEN_ELEVATION elevation = {};
    DWORD size = sizeof(elevation);
    const bool ok = GetTokenInformation(token, TokenElevation, &elevation, size, &size) != FALSE;
    CloseHandle(token);
    return ok && elevation.TokenIsElevated != 0;
}

static DWORD run_sc(const std::wstring& args) {
    std::string raw;
    DWORD code = (DWORD)-1;
    if (!run_capture(L"sc.exe " + args, raw, &code)) return (DWORD)-1;
    return code;
}

static void test_scratch_service(const std::wstring& dir) {
    if (!elevated()) {
        g_skipped++;
        std::printf("SKIP: the scratch-service case needs an elevated token (sc create)\n");
        return;
    }
    g_data_dir = dir;
    wchar_t name_buf[64] = {};
    swprintf_s(name_buf, L"UpdateGateTestSvc_%lu", GetCurrentProcessId());
    const std::wstring name = name_buf;
    const std::wstring key = L"SYSTEM\\CurrentControlSet\\Services\\" + name;

    // A real service, created here and deleted at the end of this function. Its
    // binary is never started: only its configuration is exercised.
    const DWORD created = run_sc(L"create " + name + L" binPath= C:\\Windows\\System32\\cmd.exe start= demand type= own");
    if (created != 0) {
        g_skipped++;
        std::printf("SKIP: sc create failed (exit %lu); the scratch-service case needs an elevated token\n",
                    (unsigned long)created);
        return;
    }
    DWORD start = 0;
    check(service_start_type(name.c_str(), start) && start == SERVICE_DEMAND_START,
          "the scratch service exists and starts on demand");

    // The SCM refuses the change the way it refuses a launch-protected service, and
    // the service is presented as launch-protected, so the fallback path runs.
    g_harness_launch_override = true;
    g_harness_launch_level = 2;
    g_harness_scm_denied = true;
    DWORD error = 0;
    check(force_service_start(name.c_str(), SERVICE_DISABLED, &error),
          "the registry fallback reports the service disabled");
    const reg_value value = reg_read_dword(HKEY_LOCAL_MACHINE, key.c_str(), L"Start");
    check(value.exists && value.value == SERVICE_DISABLED, "the fallback writes Start=4 in the service key");
    DWORD measured = 0;
    check(service_start_type(name.c_str(), measured) && measured == SERVICE_DISABLED,
          "the SCM reports the value the fallback wrote (the verification step)");
    const std::wstring log = read_text(data_path(L"guard.log"));
    check(log.find(L"intervention kind=registry target=service:" + name + L"/registry-verified") !=
              std::wstring::npos,
          "the fallback is one registry intervention naming the service and the result");

    // A normal service keeps the SCM-only path: no protection, no denial, and no
    // registry intervention.
    g_harness_launch_level = 0;
    g_harness_scm_denied = false;
    const int before = count_interventions(L"registry", L"service:" + name + L"/registry-verified");
    check(force_service_start(name.c_str(), SERVICE_DEMAND_START, &error),
          "a normal service is changed through the SCM");
    check(count_interventions(L"registry", L"service:" + name + L"/registry-verified") == before,
          "the SCM path writes no registry intervention");

    // The restore direction keeps the documented exception: the fallback is for
    // disabling only, so --allow still reports a protected service as refused.
    g_harness_launch_level = 2;
    g_harness_scm_denied = true;
    error = 0;
    check(!force_service_start(name.c_str(), SERVICE_DEMAND_START, &error) && error == ERROR_ACCESS_DENIED,
          "a protected restore is still refused instead of written behind the SCM");

    // Cleanup, whatever the checks above said.
    g_harness_launch_override = false;
    g_harness_scm_denied = false;
    run_sc(L"delete " + name);
    bool gone = false;
    bool key_gone = false;
    for (int i = 0; i < 50; i++) {
        DWORD probe = 0;
        gone = !service_start_type(name.c_str(), probe);
        key_gone = !reg_read_dword(HKEY_LOCAL_MACHINE, key.c_str(), L"Start").exists;
        if (gone && key_gone) break;
        Sleep(100);
    }
    check(gone, "the scratch service is removed");
    check(key_gone, "its registry key is gone with it");
}

int main() {
    const std::wstring dir = make_temp_dir();
    g_data_dir = dir;

    test_measure_mode();
    test_alert_state_machine();
    test_published_state(dir);
    test_scratch_service(dir);

    std::printf("checks: %d, failures: %d, skipped: %d\n", g_checks, g_failures, g_skipped);

    DeleteFileW((dir + L"\\status.ini").c_str());
    DeleteFileW((dir + L"\\state.ini").c_str());
    DeleteFileW((dir + L"\\guard.log").c_str());
    DeleteFileW((dir + L"\\partial_alert.ini").c_str());
    DeleteFileW((dir + L"\\alert.ack").c_str());
    RemoveDirectoryW(dir.c_str());
    return g_failures == 0 ? 0 : 1;
}
