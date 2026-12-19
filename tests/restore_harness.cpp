// language: C++, file: tests/restore_harness.cpp, target: Windows 10/11 x64, MSVC
// Proves that one `--allow` converges under a transient refusal, and that a
// permanent refusal ends in a consistent mode instead of the half-restored state
// 1.2.0 left behind:
//   - a task that refuses once is retried and the restore ends allowed;
//   - a task that refuses every time is an explicit, named exception and the
//     restore still ends allowed;
//   - a service that refuses every time rolls the whole transition back to
//     blocked, with the failing service named and every item it had opened closed
//     again;
//   - a launch-protected service is the documented exception, not a failure;
//   - the retry policy is bounded (3 attempts, 250/500 ms) and every retry is one
//     progress line.
//
// The harness includes the product source with UPDATEGATE_HARNESS, so the SCM, the
// task scheduler and the ACL gate are replaced by scripted doubles. Every case runs
// in its own folder under %TEMP%: no service, task, ProgramData file or live log is
// touched, and no elevated token is needed.
//
// Build and run: tests\build_tests.bat
#define UPDATEGATE_HARNESS 1
#include "../aclcheck.h"
#include "../servicecfg.h"
#include "../restore_handshake.h"
#define ug_secure_data_dir(path) (true)
#define wWinMain updategate_entry_unused
#include "../updategate.cpp"
#undef wWinMain

#include <cstdio>
#include <cstdlib>
#include <map>
#include <string>
#include <vector>

static int g_checks = 0;
static int g_failed = 0;

static void check(bool ok, const char* what) {
    g_checks++;
    if (ok) {
        std::printf("[ok]   %s\n", what);
    } else {
        g_failed++;
        std::printf("[FAIL] %s\n", what);
    }
}

static std::wstring read_text_file(const std::wstring& path) {
    HANDLE h = CreateFileW(path.c_str(), GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                           nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (h == INVALID_HANDLE_VALUE) return {};
    std::string data;
    char buf[4096];
    DWORD got = 0;
    while (ReadFile(h, buf, sizeof(buf), &got, nullptr) && got) data.append(buf, (size_t)got);
    CloseHandle(h);
    if (data.empty()) return {};
    const int need = MultiByteToWideChar(CP_UTF8, 0, data.c_str(), (int)data.size(), nullptr, 0);
    std::wstring out((size_t)need, L'\0');
    MultiByteToWideChar(CP_UTF8, 0, data.c_str(), (int)data.size(), out.data(), need);
    return out;
}

static bool has_text(const std::vector<std::wstring>& lines, const wchar_t* needle) {
    for (const auto& line : lines) {
        if (line.find(needle) != std::wstring::npos) return true;
    }
    return false;
}

static std::wstring g_root;
static std::vector<harness_service> g_services;
static std::vector<task_info> g_tasks;
static std::map<std::wstring, int> g_task_calls;
static std::map<std::wstring, int> g_task_fail_left;
static std::map<std::wstring, int> g_service_calls;
static std::map<std::wstring, int> g_service_fail_left;
static std::vector<DWORD> g_waits;

static bool harness_task_apply(const std::wstring& name, bool enabled) {
    g_task_calls[name] += 1;
    auto it = g_task_fail_left.find(name);
    if (it != g_task_fail_left.end() && it->second > 0) {
        it->second -= 1;
        return false;
    }
    for (auto& task : g_tasks) {
        if (task.name == name) task.status = enabled ? L"Ready" : L"Disabled";
    }
    return true;
}

static bool harness_task_exists(const std::wstring& name) {
    for (const auto& task : g_tasks) {
        if (task.name == name) return true;
    }
    return false;
}

static bool harness_service_apply(const wchar_t* name, DWORD) {
    g_service_calls[name] += 1;
    auto it = g_service_fail_left.find(name);
    if (it != g_service_fail_left.end() && it->second > 0) {
        it->second -= 1;
        return false;
    }
    return true;
}

static bool harness_activity(bool, update_activity& out) {
    out.pending = false;
    out.active = false;
    out.reasons.clear();
    return true;
}

static void reset_hooks() {
    g_harness_services = &g_services;
    g_harness_tasks = &g_tasks;
    g_harness_task_apply = harness_task_apply;
    g_harness_task_exists = harness_task_exists;
    g_harness_service_apply = harness_service_apply;
    g_harness_start_service = [](const wchar_t*) { return true; };
    g_harness_activity = harness_activity;
    g_harness_launch_override = true;
    g_harness_launch_level = 0;
    g_harness_retry_wait = [](DWORD ms) { g_waits.push_back(ms); };
}

static std::wstring case_dir(const wchar_t* name) {
    static int counter = 0;
    counter++;
    const std::wstring dir = g_root + L"\\" + std::to_wstring(counter) + L"-" + name;
    CreateDirectoryW(dir.c_str(), nullptr);
    g_data_dir = dir;
    return dir;
}

static void prepare_blocked_machine(const wchar_t* name) {
    const std::wstring dir = case_dir(name);
    if (g_root.empty() || dir.rfind(g_root + L"\\", 0) != 0) {
        std::printf("refusing to run outside the temporary root\n");
        std::exit(1);
    }
    g_services = {{L"wuauserv", SERVICE_DISABLED},
                  {L"UsoSvc", SERVICE_DISABLED},
                  {L"WaaSMedicSvc", SERVICE_DISABLED}};
    g_tasks = {{L"\\Microsoft\\Windows\\UpdateOrchestrator\\A", L"Disabled"},
               {L"\\Microsoft\\Windows\\UpdateOrchestrator\\B", L"Disabled"}};
    g_task_calls.clear();
    g_task_fail_left.clear();
    g_service_calls.clear();
    g_service_fail_left.clear();
    g_waits.clear();
    reset_hooks();
    check(write_mode(gate_mode::blocked, {}), "case starts with Mode=blocked");
    snapshot snap;
    snap.services = {{L"wuauserv", SERVICE_DEMAND_START},
                     {L"UsoSvc", SERVICE_AUTO_START},
                     {L"WaaSMedicSvc", SERVICE_DEMAND_START}};
    for (const auto& task : g_tasks) snap.tasks.push_back({task.name, L"Ready"});
    check(save_snapshot(snap), "case has a snapshot to restore from");
}

static DWORD service_start(const wchar_t* name) {
    for (const auto& service : g_services) {
        if (service.name == name) return service.start;
    }
    return 0xFFFFFFFF;
}

static bool all_services_disabled() {
    for (const auto& service : g_services) {
        if (service.start != SERVICE_DISABLED) return false;
    }
    return true;
}

static bool all_tasks_disabled() {
    for (const auto& task : g_tasks) {
        if (task.status != L"Disabled") return false;
    }
    return true;
}

static void test_policy() {
    check(UG_RESTORE_ATTEMPTS == 3, "the retry policy is three attempts per item");
    check(ug_restore_retry_ms(1) == 250 && ug_restore_retry_ms(2) == 500,
          "the retry waits are short and bounded (250 ms, 500 ms)");
    check(ug_restore_retry_ms(0) == 250, "a zero attempt still waits the base delay");
}

static void test_outcome_state_machine() {
    ug_convergence all_done;
    ug_convergence_record(all_done, ug_convergence_add(all_done, L"wuauserv", ug_item_kind::service),
                          ug_item_result::restored, 1);
    ug_convergence_record(all_done, ug_convergence_add(all_done, L"task-a", ug_item_kind::task),
                          ug_item_result::restored, 1);
    check(ug_convergence_outcome(all_done) == ug_transition_outcome::complete, "all restored means complete");
    check(ug_convergence_blocking(all_done).empty() && ug_convergence_task_exceptions(all_done).empty(),
          "a complete restore has neither exceptions nor blocking items");

    ug_convergence task_refused;
    ug_convergence_record(task_refused, ug_convergence_add(task_refused, L"wuauserv", ug_item_kind::service),
                          ug_item_result::restored, 1);
    ug_convergence_record(task_refused, ug_convergence_add(task_refused, L"task-a", ug_item_kind::task),
                          ug_item_result::refused, 3);
    check(ug_convergence_outcome(task_refused) == ug_transition_outcome::allowed_with_exceptions,
          "a refused task is a documented exception, not a rollback");
    check(ug_convergence_task_exceptions(task_refused).size() == 1 &&
              ug_convergence_task_exceptions(task_refused)[0] == L"task-a",
          "the exception list names the refused task");
    check(ug_convergence_blocking(task_refused).empty(), "a refused task blocks nothing");

    ug_convergence service_refused;
    ug_convergence_record(service_refused, ug_convergence_add(service_refused, L"wuauserv", ug_item_kind::service),
                          ug_item_result::refused, 3);
    ug_convergence_record(service_refused, ug_convergence_add(service_refused, L"task-a", ug_item_kind::task),
                          ug_item_result::restored, 1);
    check(ug_convergence_outcome(service_refused) == ug_transition_outcome::rollback,
          "a refused service forces a rollback");
    check(ug_convergence_blocking(service_refused).size() == 1 &&
              ug_convergence_blocking(service_refused)[0] == L"wuauserv",
          "the rollback report names the refused service");

    ug_convergence policy_refused;
    ug_convergence_record(policy_refused, ug_convergence_add(policy_refused, L"policy:AUOptions", ug_item_kind::policy),
                          ug_item_result::unverified, 1);
    check(ug_convergence_outcome(policy_refused) == ug_transition_outcome::rollback,
          "a failed legacy policy forces a rollback");

    ug_convergence protected_service;
    ug_convergence_record(protected_service,
                          ug_convergence_add(protected_service, L"WaaSMedicSvc", ug_item_kind::service),
                          ug_item_result::excepted, 1);
    ug_convergence_record(protected_service, ug_convergence_add(protected_service, L"task-a", ug_item_kind::task),
                          ug_item_result::restored, 1);
    check(ug_convergence_outcome(protected_service) == ug_transition_outcome::complete,
          "a launch-protected service is a documented exception, not a failure");
    ug_convergence only_excepted;
    ug_convergence_record(only_excepted,
                          ug_convergence_add(only_excepted, L"WaaSMedicSvc", ug_item_kind::service),
                          ug_item_result::excepted, 1);
    check(!ug_convergence_any_changed(only_excepted), "an excepted service alone is not counted as a change");

    ug_convergence demoted;
    ug_convergence_record(demoted, ug_convergence_add(demoted, L"task-a", ug_item_kind::task),
                          ug_item_result::restored, 1);
    ug_convergence_demote(demoted, L"task-a", ug_item_result::unverified);
    check(ug_convergence_outcome(demoted) == ug_transition_outcome::allowed_with_exceptions,
          "the post-restore measurement can demote a success to an exception");
    check(ug_convergence_any_changed(all_done) && !ug_convergence_any_changed(demoted),
          "only restored items count as changed");
}

static void test_transient_task_refusal() {
    prepare_blocked_machine(L"test_transient_task_refusal");
    g_task_fail_left[g_tasks[0].name] = 1;
    const op_result r = apply_allow();
    check(r.ok, "a task refused once does not fail the restore");
    check(g_task_calls[g_tasks[0].name] == 2, "the refused task was tried twice");
    check(g_waits.size() == 1 && g_waits[0] == 250, "one 250 ms retry wait was recorded");
    check(has_text(r.notes, L"attempt 1 of 3"), "the retry is a visible progress line");
    check(read_mode() == gate_mode::allowed, "the transition ends allowed");
    check(r.exceptions.empty(), "a transient refusal leaves no exception");
    check(g_tasks[0].status == L"Ready" && g_tasks[1].status == L"Ready", "both tasks are enabled");
    check(service_start(L"wuauserv") == SERVICE_DEMAND_START && service_start(L"UsoSvc") == SERVICE_AUTO_START,
          "the services are restored");
}

static void test_transient_service_refusal() {
    prepare_blocked_machine(L"test_transient_service_refusal");
    g_service_fail_left[L"wuauserv"] = 1;
    const op_result r = apply_allow();
    check(r.ok, "a service refused once does not fail the restore");
    check(g_service_calls[L"wuauserv"] == 2, "the refused service was tried twice");
    check(service_start(L"wuauserv") == SERVICE_DEMAND_START, "the service is restored");
    check(read_mode() == gate_mode::allowed, "the transition ends allowed");
    check(has_text(r.notes, L"service wuauserv: restore refused (attempt 1 of 3)"),
          "the service retry is a visible progress line");
}

static void test_permanent_task_refusal() {
    prepare_blocked_machine(L"test_permanent_task_refusal");
    const std::wstring stuck = g_tasks[0].name;
    g_task_fail_left[stuck] = 100;
    const op_result r = apply_allow();
    check(r.ok, "a permanently refused task still converges to allowed");
    check(g_task_calls[stuck] == UG_RESTORE_ATTEMPTS, "the task was tried exactly three times");
    check(g_waits.size() == 2 && g_waits[0] == 250 && g_waits[1] == 500, "the two retry waits are 250 and 500 ms");
    check(r.exceptions.size() == 1, "the transition reports exactly one exception");
    check(has_text(r.exceptions, stuck.c_str()), "the exception names the stuck task");
    check(has_text(r.exceptions, L"3 attempts"), "the exception says how many attempts were made");
    check(read_mode() == gate_mode::allowed, "state.ini records allowed");
    check(g_tasks[0].status == L"Disabled" && g_tasks[1].status == L"Ready",
          "the other task is restored and the stuck one stays disabled");
    check(!has_text(r.failures, stuck.c_str()), "the stuck task is not reported as a failure");
    check(has_text(r.notes, L"mode: allowed (documented exceptions)"), "the summary is the exception form");
    check(read_text_file(g_data_dir + L"\\guard.log").find(L"documented exceptions") != std::wstring::npos,
          "guard.log records the exception list");
}

static void test_permanent_service_refusal() {
    prepare_blocked_machine(L"test_permanent_service_refusal");
    g_service_fail_left[L"wuauserv"] = 100;
    const op_result r = apply_allow();
    check(!r.ok, "a permanently refused service fails the transition");
    // Three restore attempts plus the single disable the rollback block issues.
    check(g_service_calls[L"wuauserv"] == UG_RESTORE_ATTEMPTS + 1,
          "the service was tried exactly three times, then the rollback disabled it");
    check(has_text(r.failures, L"service wuauserv: restore failed"), "the failure names the service");
    check(read_mode() == gate_mode::blocked, "the transition is rolled back to blocked");
    check(has_text(r.notes, L"returning the gate to blocked"), "the rollback is explained");
    check(all_services_disabled(), "every service the restore had opened is disabled again");
    check(all_tasks_disabled(), "every task the restore had opened is disabled again");
    check(r.exceptions.empty(), "a refused service is not reported as an exception");
    check(has_text(r.notes, L"restore incomplete"), "the summary says the restore is incomplete");
    check(read_text_file(g_data_dir + L"\\guard.log").find(L"rolled back") != std::wstring::npos,
          "guard.log records the rollback");
}

static void test_ledger_without_enumeration() {
    prepare_blocked_machine(L"test_ledger_without_enumeration");
    std::vector<std::wstring> recorded = {g_tasks[0].name};
    check(ledger_note_disabled(recorded), "a ledger entry exists for a task the enumeration will not return");
    g_tasks.clear();
    const op_result r = apply_allow();
    check(!r.ok, "an unverifiable ledger fails the transition");
    check(has_text(r.failures, L"ledger could not be verified"), "the failure names the ledger");
    check(read_mode() != gate_mode::allowed, "the transition does not stay allowed");
    check(all_services_disabled(), "the services are closed again");
}

static void test_protected_services_are_exceptions() {
    prepare_blocked_machine(L"test_protected_services_are_exceptions");
    g_harness_launch_level = 2;
    for (const auto& service : g_services) g_service_fail_left[service.name] = 100;
    const op_result r = apply_allow();
    check(r.ok, "launch-protected services do not fail the restore");
    check(r.exceptions.size() == 3, "all three protected services are named exceptions");
    check(read_mode() == gate_mode::allowed, "the transition ends allowed");
    check(r.failures.empty(), "a protected service is not a failure");
}

int main() {
    wchar_t tmp[MAX_PATH] = {};
    GetTempPathW(MAX_PATH, tmp);
    g_root = std::wstring(tmp) + L"ug-restore-harness-" + std::to_wstring(GetCurrentProcessId());
    CreateDirectoryW(g_root.c_str(), nullptr);

    test_policy();
    test_outcome_state_machine();
    test_transient_task_refusal();
    test_transient_service_refusal();
    test_permanent_task_refusal();
    test_permanent_service_refusal();
    test_ledger_without_enumeration();
    test_protected_services_are_exceptions();

    // Each case owns one folder; removing the root also proves no case left a file
    // outside its own directory.
    std::wstring pattern = g_root + L"\\*";
    WIN32_FIND_DATAW fd = {};
    HANDLE find = FindFirstFileW(pattern.c_str(), &fd);
    if (find != INVALID_HANDLE_VALUE) {
        do {
            if (fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) {
                std::wstring dir = g_root + L"\\" + fd.cFileName;
                std::wstring files = dir + L"\\*";
                WIN32_FIND_DATAW sub = {};
                HANDLE inner = FindFirstFileW(files.c_str(), &sub);
                if (inner != INVALID_HANDLE_VALUE) {
                    do {
                        std::wstring file = dir + L"\\" + sub.cFileName;
                        DeleteFileW(file.c_str());
                    } while (FindNextFileW(inner, &sub));
                    FindClose(inner);
                }
                RemoveDirectoryW(dir.c_str());
            }
        } while (FindNextFileW(find, &fd));
        FindClose(find);
    }
    RemoveDirectoryW(g_root.c_str());

    std::printf("\n%d checks, %d failed\n", g_checks, g_failed);
    return g_failed == 0 ? 0 : 1;
}
