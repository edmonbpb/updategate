// language: C++, file: test_plan.cpp, target: Windows 10/11 x64, MSVC
// Unit tests for the pure seam: the block plan and the restore plan computed from a
// state snapshot, the task-restore decisions, the schtasks CSV parser and the INI
// parsers. No service, task, registry or ProgramData file is touched; every file
// case runs in a temporary folder.
//
// This harness includes only the modules the seam needs (proc, winupdate, state,
// log, plan), which is the point of the split: the decision layer compiles and runs
// without the engine, the guard service or the window. log is here because the
// service fallback records its intervention through it.
#include "aclcheck.h"
#define ug_secure_data_dir(path) (true)
#include "../proc.cpp"
#include "../winupdate.cpp"
#include "../state.cpp"
#include "../log.cpp"
#include "../plan.cpp"

#include <cstdio>
#include <string>
#include <vector>

static int g_checks = 0;
static int g_fail = 0;

static void check(bool cond, const wchar_t* what) {
    g_checks++;
    if (cond) {
        wprintf(L"ok   %s\n", what);
    } else {
        wprintf(L"FAIL %s\n", what);
        g_fail++;
    }
}

static bool has_service(const std::vector<std::pair<std::wstring, DWORD>>& services, const wchar_t* name,
                        DWORD start) {
    for (const auto& [svc, value] : services) {
        if (svc == name) return value == start;
    }
    return false;
}

static bool has_task(const std::vector<std::pair<std::wstring, std::wstring>>& tasks, const wchar_t* name) {
    for (const auto& [task, status] : tasks) {
        if (task == name) return true;
    }
    return false;
}

static bool contains(const std::vector<std::wstring>& list, const std::wstring& value) {
    for (const auto& item : list) {
        if (item == value) return true;
    }
    return false;
}

// ---------------------------------------------------------------- block plan

static void test_block_plan() {
    const std::wstring k_a = L"\\Microsoft\\Windows\\UpdateOrchestrator\\A";
    const std::wstring k_b = L"\\Microsoft\\Windows\\WindowsUpdate\\B";

    block_plan plan = compute_block_plan({{k_a, L"Ready"}, {k_b, L"Disabled"}});
    check(plan.services.size() == 3, L"block plan: every gated service is in the plan");
    check(plan.services[0] == L"wuauserv" && plan.services[1] == L"UsoSvc" &&
              plan.services[2] == L"WaaSMedicSvc",
          L"block plan: services keep the documented order");
    check(plan.tasks.size() == 1 && plan.tasks[0] == k_a, L"block plan: an enabled task is disabled");
    check(!contains(plan.tasks, k_b), L"block plan: an already disabled task is left alone");

    block_plan ordered = compute_block_plan({{k_b, L"Ready"}, {k_a, L"Running"}});
    check(ordered.tasks.size() == 2 && ordered.tasks[0] == k_b && ordered.tasks[1] == k_a,
          L"block plan: tasks keep the enumeration order");

    block_plan empty = compute_block_plan({});
    check(empty.services.size() == 3 && empty.tasks.empty(),
          L"block plan: an empty enumeration still plans the services");
}

// ---------------------------------------------------------------- restore plan

static void test_restore_plan() {
    snapshot snap;
    snap.services = {{L"wuauserv", SERVICE_DEMAND_START}, {L"UsoSvc", SERVICE_AUTO_START},
                     {L"WaaSMedicSvc", SERVICE_DEMAND_START}};
    snap.tasks = {{L"\\Microsoft\\Windows\\UpdateOrchestrator\\A", L"Ready"}};
    snap.no_auto_update = {true, 1};
    snap.au_options = {false, 0};
    snap.policies_recorded = true;
    snap.valid = true;

    restore_plan plan = compute_restore_plan(snap);
    check(plan.from_snapshot, L"restore plan: a valid snapshot is the source");
    check(plan.services.size() == 3 && has_service(plan.services, L"wuauserv", SERVICE_DEMAND_START) &&
              has_service(plan.services, L"UsoSvc", SERVICE_AUTO_START),
          L"restore plan: the snapshot's start types are kept");
    check(plan.tasks.size() == 1 && has_task(plan.tasks, L"\\Microsoft\\Windows\\UpdateOrchestrator\\A"),
          L"restore plan: the snapshot's tasks are kept");
    check(plan.policies_recorded && plan.no_auto_update.exists && plan.no_auto_update.value == 1 &&
              !plan.au_options.exists,
          L"restore plan: a legacy snapshot carries its policy values");

    snapshot missing;
    restore_plan defaults = compute_restore_plan(missing);
    check(!defaults.from_snapshot, L"restore plan: no snapshot is not a snapshot plan");
    check(defaults.services.size() == 3 && has_service(defaults.services, L"wuauserv", SERVICE_DEMAND_START) &&
              has_service(defaults.services, L"UsoSvc", SERVICE_AUTO_START) &&
              has_service(defaults.services, L"WaaSMedicSvc", SERVICE_DEMAND_START),
          L"restore plan: no snapshot restores the Windows defaults");
    check(defaults.tasks.empty(), L"restore plan: no snapshot restores no task");
    check(!defaults.policies_recorded && !defaults.no_auto_update.exists && !defaults.au_options.exists,
          L"restore plan: no snapshot restores no policy");
}

// ---------------------------------------------------------------- task decisions

static void test_task_decisions() {
    restore_plan plan;
    plan.tasks = {{L"\\Microsoft\\Windows\\UpdateOrchestrator\\Known", L"Ready"}};
    blocked_tasks ledger;
    ledger.present = true;
    ledger.entries.push_back({L"\\Microsoft\\Windows\\UpdateOrchestrator\\Ledgered", 5});

    const std::vector<task_info> current = {
        {L"\\Microsoft\\Windows\\UpdateOrchestrator\\Known", L"Disabled"},
        {L"\\Microsoft\\Windows\\UpdateOrchestrator\\Ledgered", L"Disabled"},
        {L"\\Microsoft\\Windows\\UpdateOrchestrator\\New", L"Disabled"},
        {L"\\Microsoft\\Windows\\UpdateOrchestrator\\Open", L"Ready"},
    };
    const std::vector<task_restore_decision> decisions = plan_task_restore(plan, ledger, current);
    check(decisions.size() == 3, L"task plan: only disabled tasks get a decision");
    check(decisions[0].restore && decisions[0].recorded && !decisions[0].ledgered,
          L"task plan: a snapshot task is restored and recorded");
    check(decisions[1].restore && !decisions[1].recorded && decisions[1].ledgered,
          L"task plan: a ledger task is restored and ledgered");
    check(decisions[2].restore && !decisions[2].recorded && !decisions[2].ledgered,
          L"task plan: a task created after the snapshot is still restored");
    bool open_listed = false;
    for (const auto& decision : decisions) {
        if (decision.name == L"\\Microsoft\\Windows\\UpdateOrchestrator\\Open") open_listed = true;
    }
    check(!open_listed, L"task plan: an enabled task is not in the plan");
}

// ---------------------------------------------------------------- CSV parser

static void test_csv_parser() {
    const std::wstring text =
        L"\"\\Microsoft\\Windows\\UpdateOrchestrator\\A\",\"N/A\",\"Ready\",\"2026-12-21 09:00:00\"\r\n"
        L"\"\\Microsoft\\Windows\\WindowsUpdate\\B\",\"N/A\",\"Disabled\",\"N/A\"\r\n"
        L"\"\\Microsoft\\Other\\C\",\"N/A\",\"Ready\",\"N/A\"\r\n"
        L"\"\\Microsoft\\Windows\\UpdateOrchestrator\\A\",\"N/A\",\"Disabled\",\"N/A\"\r\n"
        L"\"\\Microsoft\\Windows\\WaaSMedic\\D\",\"N/A\",\"Running\",\"N/A\"\r\n"
        L"\"\\Microsoft\\Windows\\InstallService\\E\",\"N/A\",\"Disabled\",\"N/A\"\r\n"
        L"\"short\",\"row\"\r\n"
        L"\"\\Microsoft\\Windows\\UpdateOrchestrator\\Unterminated,\"N/A\",\"Ready\"\r\n";

    const std::vector<task_info> tasks = parse_task_csv(text);
    check(tasks.size() == 4, L"csv: only tracked tasks are returned, once each");
    check(tasks[0].name == L"\\Microsoft\\Windows\\UpdateOrchestrator\\A" && tasks[0].status == L"Ready",
          L"csv: the first row is parsed");
    check(tasks[1].name == L"\\Microsoft\\Windows\\WindowsUpdate\\B" && tasks[1].status == L"Disabled",
          L"csv: a disabled task keeps its status");
    check(tasks[2].name == L"\\Microsoft\\Windows\\WaaSMedic\\D" && tasks[2].status == L"Running",
          L"csv: the WaaSMedic folder is tracked");
    check(tasks[3].name == L"\\Microsoft\\Windows\\InstallService\\E" && tasks[3].status == L"Disabled",
          L"csv: the InstallService folder is tracked");
    check(tasks[0].status == L"Ready",
          L"csv: a repeated task keeps its enabled status instead of the later Disabled row");
    check(parse_task_csv(L"").empty(), L"csv: empty input has no tasks");
    check(parse_task_csv(L"\"\\Microsoft\\Windows\\UpdateOrchestrator\\A\"\r\n").empty(),
          L"csv: a row without a status is dropped");
}

// ---------------------------------------------------------------- INI parsers

static void test_ini_parsers() {
    check(write_text(data_path(L"state.ini"), L"Mode=blocked\r\nReason=one\r\nReason=two\r\n"),
          L"ini: state.ini written");
    check(read_mode() == gate_mode::blocked, L"ini: Mode=blocked is read");
    const std::vector<std::wstring> reasons = read_mode_reasons();
    check(reasons.size() == 2 && reasons[0] == L"one" && reasons[1] == L"two",
          L"ini: every Reason line is read in order");
    check(mode_blocked(), L"ini: blocked counts as enforcing");

    write_text(data_path(L"state.ini"), L"Mode=partial\r\n");
    check(read_mode() == gate_mode::partial && mode_blocked(), L"ini: partial is read and enforces");
    write_text(data_path(L"state.ini"), L"Mode=allowed\r\n");
    check(read_mode() == gate_mode::allowed && !mode_blocked(), L"ini: allowed is read and does not enforce");
    DeleteFileW(data_path(L"state.ini").c_str());
    check(read_mode() == gate_mode::allowed, L"ini: a missing state.ini reads as allowed");

    const std::wstring status =
        L"mode=blocked\r\n"
        L"svc=wuauserv=4\r\n"
        L"svc=UsoSvc=4\r\n"
        L"svc=WaaSMedicSvc=4\r\n"
        L"medic_protected=1\r\n"
        L"tasks_disabled=23\r\n"
        L"tasks_total=23\r\n"
        L"tasks_measured_at=1000\r\n"
        L"tasks_stale=0\r\n";
    check(write_text(data_path(L"status.ini"), status), L"ini: status.ini written");
    const status_file sf = read_status_file();
    check(sf.present, L"ini: status.ini is present");
    check(sf.starts_known[0] && sf.starts[0] == SERVICE_DISABLED && sf.starts_known[2] &&
              sf.starts[2] == SERVICE_DISABLED,
          L"ini: every service start type is read");
    check(sf.medic_protected, L"ini: the Medic exception flag is read");
    check(sf.counters.present && sf.counters.disabled == 23 && sf.counters.total == 23 &&
              sf.counters.measured_at == 1000 && !sf.counters.stale,
          L"ini: the published counters are read");
    check(sf.modified_at > 0, L"ini: the file's modification time is recorded");

    write_text(data_path(L"status.ini"), L"svc=wuauserv=4\r\ntasks_disabled=3\r\n");
    const status_file partial = read_status_file();
    check(partial.present && !partial.counters.present, L"ini: counters without a measurement are not published");
    check(!partial.starts_known[1], L"ini: a service without a line stays unknown");

    const std::wstring snapshot_text =
        L"# UpdateGate snapshot\r\n"
        L"svc=wuauserv=3\r\n"
        L"svc=UsoSvc=2\r\n"
        L"svc=WaaSMedicSvc=3\r\n"
        L"task=\\Microsoft\\Windows\\UpdateOrchestrator\\A=Ready\r\n"
        L"reg_noautoupdate=1\r\n"
        L"reg_auoptions=absent\r\n";
    check(write_text(data_path(L"snapshot.ini"), snapshot_text), L"ini: snapshot.ini written");
    const snapshot snap = load_snapshot_file(L"snapshot.ini");
    check(snap.valid, L"ini: a complete snapshot is valid");
    check(snap.services.size() == 3 && has_service(snap.services, L"wuauserv", SERVICE_DEMAND_START),
          L"ini: snapshot services are read");
    check(snap.tasks.size() == 1 && has_task(snap.tasks, L"\\Microsoft\\Windows\\UpdateOrchestrator\\A"),
          L"ini: snapshot tasks are read");
    check(snap.policies_recorded && snap.no_auto_update.exists && snap.no_auto_update.value == 1 &&
              !snap.au_options.exists,
          L"ini: legacy policy values are read");

    write_text(data_path(L"snapshot.ini"), L"svc=wuauserv=3\r\n");
    check(!load_snapshot_file(L"snapshot.ini").valid, L"ini: an incomplete snapshot is not valid");
    check(write_text(data_path(L"snapshot.bak"), snapshot_text), L"ini: snapshot.bak written");
    std::vector<std::wstring> notes;
    const snapshot recovered = load_snapshot(&notes);
    check(recovered.valid && notes.size() == 1, L"ini: a corrupt snapshot.ini recovers snapshot.bak");
    check(notes[0].find(L"snapshot.bak") != std::wstring::npos, L"ini: the recovery is explained");

    const std::wstring ledger_text =
        L"# UpdateGate blocked-task ledger\r\n"
        L"task=\\Microsoft\\Windows\\UpdateOrchestrator\\A=5\r\n"
        L"task=\\Microsoft\\Windows\\UpdateOrchestrator\\A=6\r\n"
        L"task=not a task path=7\r\n"
        L"task=\\Microsoft\\Windows\\WindowsUpdate\\B=8\r\n";
    check(write_text(data_path(L"blocked_tasks.ini"), ledger_text), L"ini: ledger written");
    const blocked_tasks ledger = load_blocked_tasks();
    check(ledger.present, L"ini: the ledger is present");
    check(ledger.entries.size() == 2, L"ini: a duplicate and an unsafe name are dropped");
    check(ledger.entries[0].name == L"\\Microsoft\\Windows\\UpdateOrchestrator\\A" && ledger.entries[0].since == 5,
          L"ini: a ledger entry keeps its name and time");
    check(ledger.entries[1].name == L"\\Microsoft\\Windows\\WindowsUpdate\\B" && ledger.entries[1].since == 8,
          L"ini: the second ledger entry is read");

    blocked_tasks round_trip;
    round_trip.present = true;
    round_trip.entries.push_back({L"\\Microsoft\\Windows\\UpdateOrchestrator\\C", 9});
    check(save_blocked_tasks(round_trip), L"ini: the ledger is saved");
    const blocked_tasks reloaded = load_blocked_tasks();
    check(reloaded.entries.size() == 1 && reloaded.entries[0].name == L"\\Microsoft\\Windows\\UpdateOrchestrator\\C",
          L"ini: the saved ledger reads back");
}

int wmain() {
    wchar_t tmp[MAX_PATH] = {};
    GetTempPathW(MAX_PATH, tmp);
    g_data_dir = std::wstring(tmp) + L"updategate-plan-" + std::to_wstring(GetCurrentProcessId());
    CreateDirectoryW(g_data_dir.c_str(), nullptr);

    test_block_plan();
    test_restore_plan();
    test_task_decisions();
    test_csv_parser();
    test_ini_parsers();

    wprintf(L"\n%d checks, %d failed\n", g_checks, g_fail);
    return g_fail == 0 ? 0 : 1;
}
