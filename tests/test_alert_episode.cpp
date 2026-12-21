// language: C++, file: test_alert_episode.cpp, target: Windows 10/11 x64, MSVC
// The alert episode across enforcement passes, the way the guard runs it: every
// pass loads the episode from the data folder, steps it, and saves it again.
//
// 1.2.3 advanced the counter in memory only, so the guard's next pass reloaded zero
// and the episode never opened; the harness that drove the pure step function in
// memory could not see it. This one drives partial_alert_pass(), the function the
// guard calls, against a real file in a temporary folder, and counts the
// intervention lines and the announcements the episode produces.
//
// Nothing here touches a real service, task, C:\ProgramData\UpdateGate or the
// installed app: the data folder is a temporary directory, and the built product
// binaries are never run.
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
    swprintf_s(dir, L"%sug-alert-%lu", base, GetCurrentProcessId());
    CreateDirectoryW(dir, nullptr);
    return dir;
}

// A case starts from an empty data folder: no episode, no announcement, no log.
static void reset_case(const std::wstring& dir) {
    g_data_dir = dir;
    for (const wchar_t* leaf : {L"partial_alert.ini", L"alert.ack", L"guard.log", L"guard.log.1",
                                L"status.ini", L"state.ini"}) {
        DeleteFileW(data_path(leaf).c_str());
    }
}

static bool file_has(const wchar_t* leaf, const std::wstring& needle) {
    return read_text(data_path(leaf)).find(needle) != std::wstring::npos;
}

// The window's half of the episode, without the window: ui.cpp's alert_poll reads
// status.ini, skips an episode it has already announced, and records the one it
// shows. This mirrors those file-level decisions so the test can count
// announcements; the balloon itself needs a live desktop.
static int g_announcements = 0;
static long long g_announced = 0;

static void window_poll() {
    const status_file status = read_status_file();
    if (!status.alert || status.alert_since <= 0) return;
    if (status.alert_since == g_announced) return;
    if (partial_alert_announced(status.alert_since)) {
        g_announced = status.alert_since;
        return;
    }
    g_announced = status.alert_since;
    g_announcements++;
    partial_alert_mark_announced(status.alert_since);
}

// A measurement with a fixed timestamp, so two publishes of the same machine
// produce the same status.ini text.
static gate_measurement measurement_of(gate_mode mode, const std::vector<std::wstring>& items) {
    gate_measurement m;
    m.starts[0] = SERVICE_DISABLED;
    m.starts[1] = SERVICE_DISABLED;
    m.starts[2] = mode == gate_mode::blocked ? SERVICE_DISABLED : SERVICE_DEMAND_START;
    for (int i = 0; i < 3; i++) m.starts_known[i] = true;
    m.tasks_total = 23;
    m.tasks_disabled = 23;
    m.tasks_measured_at = 1700000000;
    m.tasks_stale = false;
    m.mode.mode = mode;
    m.mode.items = items;
    if (mode == gate_mode::partial) m.mode.reasons.push_back(L"service WaaSMedicSvc: start type 3");
    return m;
}

static gate_measurement partial_measurement() {
    return measurement_of(gate_mode::partial, {L"service:WaaSMedicSvc"});
}

static gate_measurement blocked_measurement() {
    return measurement_of(gate_mode::blocked, {});
}

// ---------------------------------------------------------------- the real cycle

static void test_episode_across_passes(const std::wstring& dir) {
    reset_case(dir);
    g_announcements = 0;
    g_announced = 0;
    const std::vector<std::wstring> items = {L"service:WaaSMedicSvc"};

    // Pass 1: one partial measurement is the guard's settling time.
    partial_alert_decision step = partial_alert_pass(true, items, 1000);
    check(!step.opened, "pass 1: one partial pass does not open an episode");
    check(load_partial_alert().consecutive == 1, "pass 1: the counter is on disk");
    check(file_has(L"partial_alert.ini", L"consecutive=1"), "pass 1: the file carries the counter");
    window_poll();
    check(g_announcements == 0, "pass 1: nothing is announced");

    // Pass 2 starts from a fresh load, the way the guard's next pass does.
    step = partial_alert_pass(true, items, 1030);
    check(!step.opened, "pass 2: two partial passes still do not open an episode");
    check(load_partial_alert().consecutive == 2, "pass 2: the counter survived the reload");
    window_poll();
    check(g_announcements == 0, "pass 2: nothing is announced");

    // Pass 3: the threshold. This is the pass 1.2.3 never reached.
    step = partial_alert_pass(true, items, 1060);
    check(step.opened, "pass 3: the third partial pass opens the episode");
    const partial_alert_state open = load_partial_alert();
    check(open.episode && open.since == 1060, "pass 3: the episode is on disk with its start time");
    check(open.items.size() == 1 && open.items[0] == items[0], "pass 3: the episode names the item");
    check(count_interventions(L"partial-alert", L"mode:partial") == 1,
          "pass 3: exactly one partial-alert intervention line");
    check(file_has(L"guard.log", L"partial state persisted for 3 enforcement passes"),
          "pass 3: the log line names the pass count");
    write_status_file(partial_measurement());
    const status_file published = read_status_file();
    check(published.alert && published.alert_since == 1060, "pass 3: status.ini publishes the open episode");
    window_poll();
    check(g_announcements == 1, "pass 3: the window announces the episode once");
    check(partial_alert_announced(1060), "pass 3: the announcement is recorded");

    // Pass 4: the episode is open, so nothing is announced again and nothing is
    // rewritten.
    step = partial_alert_pass(true, items, 1090);
    check(!step.opened && !step.changed, "pass 4: an open episode is not reopened or rewritten");
    check(count_interventions(L"partial-alert", L"mode:partial") == 1,
          "pass 4: still exactly one intervention line");
    check(load_partial_alert().since == 1060, "pass 4: the episode keeps its start time");
    window_poll();
    check(g_announcements == 1, "pass 4: the window does not announce the same episode twice");

    // Recovery: the measurement is complete again.
    step = partial_alert_pass(false, {}, 1120);
    check(step.cleared, "recovery: the complete pass closes the episode");
    const partial_alert_state closed = load_partial_alert();
    check(!closed.episode && closed.consecutive == 0,
          "recovery: the closed episode and the reset counter are on disk");
    check(file_has(L"partial_alert.ini", L"consecutive=0"), "recovery: the file carries the reset counter");
    check(file_has(L"guard.log", L"partial state cleared"), "recovery: the log says the episode is over");
    write_status_file(blocked_measurement());
    check(!read_status_file().alert, "recovery: status.ini no longer publishes an episode");

    // A second run of partial passes opens exactly one more episode.
    partial_alert_pass(true, items, 1150);
    partial_alert_pass(true, items, 1180);
    step = partial_alert_pass(true, items, 1210);
    check(step.opened && load_partial_alert().since == 1210, "a second episode opens after the recovery");
    check(count_interventions(L"partial-alert", L"mode:partial") == 2,
          "the second episode is one more intervention line");
    write_status_file(partial_measurement());
    window_poll();
    check(g_announcements == 2, "the second episode is announced once");
}

// ---------------------------------------------------------------- the reset path

// A run of partial passes that ends below the threshold leaves a counter on disk.
// The complete pass that ends it has to write the reset: a counter that is only
// cleared in memory makes the next partial pass open an episode one pass early.
static void test_recovery_resets_the_counter(const std::wstring& dir) {
    reset_case(dir);
    const std::vector<std::wstring> items = {L"service:WaaSMedicSvc"};
    partial_alert_pass(true, items, 2000);
    partial_alert_pass(true, items, 2030);
    partial_alert_decision step = partial_alert_pass(false, {}, 2060);
    check(!step.cleared, "reset: no episode was open, so nothing is cleared");
    check(step.changed, "reset: the counter reset is written even without an episode");
    check(load_partial_alert().consecutive == 0, "reset: the counter is zero on disk after the complete pass");
    step = partial_alert_pass(true, items, 2090);
    check(!step.opened, "reset: one partial pass after a recovery does not open an episode");
    check(load_partial_alert().consecutive == 1, "reset: the new run starts at one");
    check(count_interventions(L"partial-alert", L"mode:partial") == 0, "reset: no intervention line was written");
}

// ---------------------------------------------------------------- process restart

// The guard is restarted by the SCM, by an install and by a reboot. The counter is
// the only thing that carries a run of partial passes across that boundary.
static void test_counter_survives_a_restart(const std::wstring& dir) {
    reset_case(dir);
    const std::vector<std::wstring> items = {L"service:WaaSMedicSvc"};
    partial_alert_pass(true, items, 3000);
    partial_alert_pass(true, items, 3030);
    // Nothing from the first process is in memory here: the file is all there is.
    const partial_alert_state reloaded = load_partial_alert();
    check(reloaded.consecutive == 2 && !reloaded.episode, "restart: the counter is what the next process reads");
    const partial_alert_decision step = partial_alert_pass(true, items, 3060);
    check(step.opened, "restart: the third pass of the run opens the episode after a restart");
    check(load_partial_alert().since == 3060, "restart: the episode is written by the new process");
}

// ---------------------------------------------------------------- mode publishing

// status.ini is written by the guard, the app and the CLI. A writer that remembers
// "I already wrote this text" instead of asking the file skips a republish after
// another process wrote a different text, and the file keeps a measurement this
// pass has already superseded.
static void test_republish_after_another_writer(const std::wstring& dir) {
    reset_case(dir);
    const gate_measurement blocked = blocked_measurement();
    write_status_file(blocked);
    check(read_status_file().mode == gate_mode::blocked, "publish: the blocked measurement is published");
    write_text(data_path(L"status.ini"), L"mode=partial\r\nmode_item=service:WaaSMedicSvc\r\n");
    check(read_status_file().mode == gate_mode::partial, "publish: the other writer's text is on disk");
    write_status_file(blocked);
    check(read_status_file().mode == gate_mode::blocked,
          "publish: a republish is not skipped by an in-memory 'already written' copy");
}

int main() {
    const std::wstring dir = make_temp_dir();
    g_data_dir = dir;

    test_episode_across_passes(dir);
    test_recovery_resets_the_counter(dir);
    test_counter_survives_a_restart(dir);
    test_republish_after_another_writer(dir);

    std::printf("checks: %d, failures: %d\n", g_checks, g_failures);

    for (const wchar_t* leaf : {L"partial_alert.ini", L"alert.ack", L"guard.log", L"guard.log.1",
                                L"status.ini", L"state.ini"}) {
        DeleteFileW(data_path(leaf).c_str());
    }
    RemoveDirectoryW(dir.c_str());
    return g_failures == 0 ? 0 : 1;
}
