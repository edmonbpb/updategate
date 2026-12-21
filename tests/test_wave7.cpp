// Scratch harness for wave 7 (A6, A12, B4, B5). Not part of the repository.
//
// It includes updategate.cpp directly and replaces only the four machine-facing
// wrappers (service start type, task set, task query, activity probe) with an
// in-memory SCM/Task Scheduler world. Every case runs in its own directory under
// %TEMP%: no service, task, registry policy or ProgramData file is touched, and the
// built product binary is never run.
#include "aclcheck.h"
#define ug_secure_data_dir(path) (true)
#define wWinMain updategate_entry_unused
#include "ug_app_unit.h"
#undef wWinMain

#include <set>
#include <cstdio>

static int g_pass = 0;
static int g_fail = 0;

static void check(bool cond, const wchar_t* what) {
    if (cond) {
        ++g_pass;
    } else {
        ++g_fail;
        wprintf(L"FAIL %s\n", what);
    }
}

static std::vector<harness_service> g_services;
static std::vector<task_info> g_tasks;
static std::set<std::wstring> g_existing_tasks;
static std::set<std::wstring> g_failing_tasks;
static std::vector<std::wstring> g_service_calls;
static std::vector<std::wstring> g_task_calls;
static std::vector<std::wstring> g_started_services;
static bool g_fail_service_apply = false;
static update_activity g_scripted_activity;
static bool g_scripted_activity_set = true;
static std::map<std::wstring, reg_value> g_policy;

static bool hook_service_apply(const wchar_t* name, DWORD start) {
    g_service_calls.push_back(std::wstring(name) + L"=" + std::to_wstring(start));
    return !g_fail_service_apply;
}

static bool hook_start_service(const wchar_t* name) {
    g_started_services.push_back(name);
    return true;
}

static bool hook_task_apply(const std::wstring& name, bool enabled) {
    g_task_calls.push_back((enabled ? L"enable:" : L"disable:") + name);
    if (enabled && g_failing_tasks.count(name)) return false;
    for (auto& task : g_tasks) {
        if (task.name == name) task.status = enabled ? L"Ready" : L"Disabled";
    }
    return true;
}

static bool hook_task_exists(const std::wstring& name) { return g_existing_tasks.count(name) != 0; }

static bool hook_activity(bool, update_activity& out) {
    if (!g_scripted_activity_set) return false;
    out = g_scripted_activity;
    return true;
}

static bool file_exists(const std::wstring& path) {
    return GetFileAttributesW(path.c_str()) != INVALID_FILE_ATTRIBUTES;
}

static void write_raw(const std::wstring& path, const std::wstring& text) {
    HANDLE h = CreateFileW(path.c_str(), GENERIC_WRITE, 0, nullptr, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (h == INVALID_HANDLE_VALUE) return;
    const std::string data = ug_wide_to_utf8(text);
    DWORD wrote = 0;
    WriteFile(h, data.data(), (DWORD)data.size(), &wrote, nullptr);
    CloseHandle(h);
}

static void set_services(std::initializer_list<harness_service> services) {
    g_services.assign(services.begin(), services.end());
    g_harness_services = &g_services;
}

static void reset_case(const wchar_t* name) {
    wchar_t tmp[MAX_PATH] = {};
    GetTempPathW(MAX_PATH, tmp);
    g_data_dir = std::wstring(tmp) + L"updategate-wave7-" + std::to_wstring(GetCurrentProcessId()) + L"\\" + name;
    CreateDirectoryW((std::wstring(tmp) + L"updategate-wave7-" + std::to_wstring(GetCurrentProcessId())).c_str(), nullptr);
    CreateDirectoryW(g_data_dir.c_str(), nullptr);
    g_services.clear();
    g_tasks.clear();
    g_existing_tasks.clear();
    g_failing_tasks.clear();
    g_service_calls.clear();
    g_task_calls.clear();
    g_started_services.clear();
    g_fail_service_apply = false;
    g_scripted_activity = update_activity();
    g_scripted_activity_set = true;
    g_enforce_paused = false;
    g_harness_services = &g_services;
    g_harness_tasks = &g_tasks;
    g_harness_task_apply = hook_task_apply;
    g_harness_task_exists = hook_task_exists;
    g_harness_activity = hook_activity;
    g_harness_service_apply = hook_service_apply;
    g_harness_start_service = hook_start_service;
    g_harness_launch_override = true;
    g_harness_launch_level = 0;
    g_harness_policy_writes = 0;
    g_harness_policy_deletes = 0;
    g_harness_policy_ok = true;
    g_policy.clear();
    g_harness_policy_values = &g_policy;
    write_mode(gate_mode::allowed, {});
}

static bool calls_contain(const std::vector<std::wstring>& calls, const std::wstring& needle) {
    for (const auto& call : calls) {
        if (call == needle) return true;
    }
    return false;
}

static int count_calls(const std::vector<std::wstring>& calls, const std::wstring& prefix) {
    int n = 0;
    for (const auto& call : calls) {
        if (call.rfind(prefix, 0) == 0) ++n;
    }
    return n;
}

static const wchar_t* k_task_a = L"\\Microsoft\\Windows\\UpdateOrchestrator\\Schedule Scan";
static const wchar_t* k_task_b = L"\\Microsoft\\Windows\\WindowsUpdate\\Scheduled Start";
static const wchar_t* k_task_c = L"\\Microsoft\\Windows\\UpdateOrchestrator\\New After Snapshot";
static const wchar_t* k_task_d = L"\\Microsoft\\Windows\\InstallService\\Renamed Task";
static const wchar_t* k_task_gone = L"\\Microsoft\\Windows\\WaaSMedic\\MaintenanceWork";

static void save_standard_snapshot() {
    snapshot s;
    s.services = {{L"wuauserv", SERVICE_DEMAND_START}, {L"UsoSvc", SERVICE_AUTO_START},
                  {L"WaaSMedicSvc", SERVICE_DEMAND_START}};
    s.tasks.push_back({k_task_a, L"Ready"});
    s.tasks.push_back({k_task_b, L"Disabled"});
    s.valid = true;
    check(save_snapshot(s), L"A6 setup: snapshot saved");
    check(write_mode(gate_mode::blocked, {}), L"A6 setup: mode blocked");
}

int wmain() {
    // ---------------------------------------------------------------- A6 ledger
    {
        reset_case(L"a6-ledger");
        blocked_tasks ledger;
        ledger.present = true;
        ledger.entries.push_back({k_task_c, 111});
        ledger.entries.push_back({k_task_d, 222});
        check(save_blocked_tasks(ledger), L"A6 ledger: saved");
        blocked_tasks loaded = load_blocked_tasks();
        check(loaded.present, L"A6 ledger: present after save");
        check(loaded.entries.size() == 2, L"A6 ledger: two entries survive");
        check(loaded.entries[0].name == k_task_c && loaded.entries[0].since == 111, L"A6 ledger: first entry intact");
        check(!file_exists(data_path(L"blocked_tasks.ini") + L"." + std::to_wstring(GetCurrentProcessId()) + L".tmp"),
              L"A6 ledger: atomic write leaves no temp file");

        std::vector<std::wstring> added = {k_task_c, k_task_gone};
        check(ledger_note_disabled(added), L"A6 ledger: note_disabled writes");
        check(ledger_note_disabled(added), L"A6 ledger: note_disabled is idempotent");
        blocked_tasks after = load_blocked_tasks();
        check(after.entries.size() == 3, L"A6 ledger: duplicate names do not accumulate");

        check(ledger_forget_many({k_task_c}), L"A6 ledger: forget one");
        after = load_blocked_tasks();
        check(after.entries.size() == 2, L"A6 ledger: forget removes exactly one");
        bool kept_d = false, kept_gone = false;
        for (const auto& entry : after.entries) {
            if (entry.name == k_task_d) kept_d = true;
            if (entry.name == k_task_gone) kept_gone = true;
        }
        check(kept_d && kept_gone, L"A6 ledger: unrelated entries survive the forget");
    }

    // ------------------------------------------------- A6 restore planning (union)
    {
        reset_case(L"a6-plan");
        restore_plan plan;
        plan.tasks = {{k_task_a, L"Ready"}, {k_task_b, L"Disabled"}};
        plan.from_snapshot = true;
        blocked_tasks ledger;
        ledger.present = true;
        ledger.entries.push_back({k_task_c, 1});
        ledger.entries.push_back({k_task_d, 2});
        std::vector<task_info> current = {{k_task_a, L"Disabled"},
                                          {k_task_b, L"Disabled"},
                                          {k_task_c, L"Disabled"},
                                          {k_task_d, L"Disabled"},
                                          {k_task_gone, L"Disabled"},
                                          {L"\\Microsoft\\Windows\\WindowsUpdate\\Enabled One", L"Ready"}};
        const auto decisions = plan_task_restore(plan, ledger, current);
        check(decisions.size() == 5, L"A6 plan: one decision per disabled task");
        bool saw_new = false, saw_ledgered = false, saw_enabled = false;
        for (const auto& decision : decisions) {
            if (decision.name == k_task_c) {
                saw_new = true;
                check(decision.restore && decision.ledgered && !decision.recorded,
                      L"A6 plan: new task is restored and reported as ledgered");
            }
            if (decision.name == k_task_d) {
                saw_ledgered = true;
                check(decision.restore && decision.ledgered && !decision.recorded,
                      L"A6 plan: renamed task is restored from the ledger");
            }
            if (decision.name == k_task_a) {
                saw_enabled = true;
                check(decision.restore && decision.recorded && !decision.ledgered,
                      L"A6 plan: snapshot-enabling task is restored");
            }
            if (decision.name == k_task_b) {
                check(decision.restore, L"A6 plan: task recorded disabled before the gate is restored too");
            }
            if (decision.name == k_task_gone) {
                check(decision.restore && !decision.recorded, L"A6 plan: task unknown to the snapshot is restored");
            }
        }
        check(saw_new && saw_ledgered && saw_enabled, L"A6 plan: all three sources covered");
    }

    // ---------------------------------------------- A6 restore through apply_allow
    {
        reset_case(L"a6-restore");
        save_standard_snapshot();
        set_services({{L"wuauserv", SERVICE_DISABLED}, {L"UsoSvc", SERVICE_DISABLED},
                      {L"WaaSMedicSvc", SERVICE_DISABLED}});
        g_tasks = {{k_task_a, L"Disabled"},
                   {k_task_b, L"Disabled"},
                   {k_task_c, L"Disabled"},
                   {k_task_d, L"Disabled"},
                   {L"\\Microsoft\\Windows\\WindowsUpdate\\Already Open", L"Ready"}};
        g_existing_tasks = {k_task_a, k_task_b, k_task_c, k_task_d};
        blocked_tasks ledger;
        ledger.present = true;
        ledger.entries.push_back({k_task_c, 10});
        ledger.entries.push_back({k_task_d, 11});
        check(save_blocked_tasks(ledger), L"A6 restore: ledger saved");
        op_result r = apply_allow();
        check(r.ok, L"A6 restore: complete");
        check(read_mode() == gate_mode::allowed, L"A6 restore: mode allowed");
        check(calls_contain(g_task_calls, std::wstring(L"enable:") + k_task_a), L"A6 restore: snapshot task enabled");
        check(calls_contain(g_task_calls, std::wstring(L"enable:") + k_task_b), L"A6 restore: pre-disabled tracked task enabled");
        check(calls_contain(g_task_calls, std::wstring(L"enable:") + k_task_c), L"A6 restore: task missing from snapshot enabled");
        check(calls_contain(g_task_calls, std::wstring(L"enable:") + k_task_d), L"A6 restore: renamed task enabled");
        check(!calls_contain(g_task_calls, std::wstring(L"enable:") + L"\\Microsoft\\Windows\\WindowsUpdate\\Already Open"),
              L"A6 restore: enabled task is left alone");
        check(count_calls(g_task_calls, L"enable:") == 4, L"A6 restore: exactly the four disabled tasks");
        check(g_service_calls.size() == 3, L"A6 restore: all three services restored");
        check(load_blocked_tasks().entries.empty(), L"A6 restore: ledger cleared after success");
        check(g_harness_policy_writes == 0 && g_harness_policy_deletes == 0,
              L"A6 restore: a new snapshot restores no policy values");
        bool mentions_ledger = false;
        for (const auto& note : r.notes) {
            if (note.find(L"no blocked-task ledger") != std::wstring::npos) mentions_ledger = true;
        }
        check(!mentions_ledger, L"A6 restore: ledger present, no legacy note");
    }

    // ------------------------------------------- A6 failed enable keeps the entry
    {
        reset_case(L"a6-failure");
        save_standard_snapshot();
        set_services({{L"wuauserv", SERVICE_DISABLED}, {L"UsoSvc", SERVICE_DISABLED},
                      {L"WaaSMedicSvc", SERVICE_DISABLED}});
        g_tasks = {{k_task_c, L"Disabled"}};
        g_failing_tasks = {k_task_c};
        blocked_tasks ledger;
        ledger.present = true;
        ledger.entries.push_back({k_task_c, 1});
        save_blocked_tasks(ledger);
        op_result r = apply_allow();
        // 1.2.1 changed this on purpose: a task Windows refuses to enable is a named
        // exception in an allowed mode, not a rollback (CHANGELOG: "--allow was not
        // idempotent under a transient refusal"). The ledger entry stays for the next
        // attempt and the exception names the task.
        check(r.ok, L"A6 failure: a refused task ends as a documented exception");
        check(read_mode() == gate_mode::allowed, L"A6 failure: mode is allowed with the exception named");
        blocked_tasks after = load_blocked_tasks();
        check(after.entries.size() == 1 && after.entries[0].name == k_task_c,
              L"A6 failure: failed task stays in the ledger for the next attempt");
        bool still_disabled = false;
        for (const auto& note : r.notes) {
            if (note.find(L"stays disabled") != std::wstring::npos) still_disabled = true;
        }
        check(still_disabled, L"A6 failure: the exception names the task that stays disabled");
    }

    // ------------------------- A6 ledger entry the enumeration did not return
    {
        reset_case(L"a6-missing");
        save_standard_snapshot();
        set_services({{L"wuauserv", SERVICE_DISABLED}, {L"UsoSvc", SERVICE_DISABLED},
                      {L"WaaSMedicSvc", SERVICE_DISABLED}});
        g_tasks = {{L"\\Microsoft\\Windows\\WindowsUpdate\\Some Task", L"Ready"}};
        g_existing_tasks = {k_task_gone};
        blocked_tasks ledger;
        ledger.present = true;
        ledger.entries.push_back({k_task_gone, 5});
        save_blocked_tasks(ledger);
        op_result r = apply_allow();
        check(r.ok, L"A6 missing: an unlisted but existing task restores");
        check(calls_contain(g_task_calls, std::wstring(L"enable:") + k_task_gone),
              L"A6 missing: ledger entry enabled through the existence query");
        check(load_blocked_tasks().entries.empty(), L"A6 missing: entry cleared");

        reset_case(L"a6-gone");
        save_standard_snapshot();
        set_services({{L"wuauserv", SERVICE_DISABLED}, {L"UsoSvc", SERVICE_DISABLED},
                      {L"WaaSMedicSvc", SERVICE_DISABLED}});
        g_tasks = {{L"\\Microsoft\\Windows\\WindowsUpdate\\Some Task", L"Ready"}};
        g_existing_tasks = {};
        blocked_tasks dead;
        dead.present = true;
        dead.entries.push_back({k_task_gone, 5});
        save_blocked_tasks(dead);
        r = apply_allow();
        check(r.ok, L"A6 gone: a removed task does not fail the restore");
        check(load_blocked_tasks().entries.empty(), L"A6 gone: removed task drops out of the ledger");

        reset_case(L"a6-empty-enum");
        save_standard_snapshot();
        set_services({{L"wuauserv", SERVICE_DISABLED}, {L"UsoSvc", SERVICE_DISABLED},
                      {L"WaaSMedicSvc", SERVICE_DISABLED}});
        g_tasks = {};
        blocked_tasks unverified;
        unverified.present = true;
        unverified.entries.push_back({k_task_gone, 5});
        save_blocked_tasks(unverified);
        r = apply_allow();
        check(!r.ok, L"A6 empty enum: an unverifiable ledger is not a success");
        check(load_blocked_tasks().entries.size() == 1, L"A6 empty enum: the entry is kept for the next attempt");
    }

    // ------------------------------------- A6 legacy install without a ledger
    {
        reset_case(L"a6-legacy");
        save_standard_snapshot();
        set_services({{L"wuauserv", SERVICE_DISABLED}, {L"UsoSvc", SERVICE_DISABLED},
                      {L"WaaSMedicSvc", SERVICE_DISABLED}});
        g_tasks = {{k_task_gone, L"Disabled"}};
        g_existing_tasks = {k_task_gone};
        op_result r = apply_allow();
        check(r.ok, L"A6 legacy: restore completes without a ledger");
        check(calls_contain(g_task_calls, std::wstring(L"enable:") + k_task_gone),
              L"A6 legacy: unknown disabled task is restored by the tracked-folder rule");
        bool note = false;
        for (const auto& line : r.notes) {
            if (line.find(L"no blocked-task ledger") != std::wstring::npos) note = true;
        }
        check(note, L"A6 legacy: absence of the ledger is stated");
    }

    // ---------------------------------------------------------------- A12
    {
        reset_case(L"a12-detect");
        update_activity live = detect_update_activity(true);
        check(!live.active || !live.reasons.empty(), L"A12 detect: active state always has a reason");
        check(!live.pending || !live.reasons.empty(), L"A12 detect: pending state always has a reason");
        wprintf(L"live probe: pending=%d active=%d\n", live.pending ? 1 : 0, live.active ? 1 : 0);
        for (const auto& reason : live.reasons) wprintf(L"  live reason: %s\n", reason.c_str());
        check(servicing_path_listed(L"*1\\??\\C:\\Windows\\System32\\drivers\\probe.sys"),
              L"A12 detect: a servicing path in PendingFileRenameOperations counts");
        check(servicing_path_listed(L"\\??\\C:\\$WINDOWS.~BT\\Sources\\setup.exe"),
              L"A12 detect: a staged upgrade path counts");
        check(!servicing_path_listed(L"*1\\??\\C:\\Program Files (x86)\\Microsoft\\EdgeUpdate\\1.3\\x.exe"),
              L"A12 detect: an Edge updater path does not count");
        check(!servicing_path_listed(L"*1\\??\\C:\\Program Files\\UpdateGate\\Uninstall.exe"),
              L"A12 detect: an unrelated installer path does not count");

        g_scripted_activity.pending = true;
        g_scripted_activity.reasons = {L"an update is installed and waiting for a reboot "
                                       L"(WindowsUpdate\\Auto Update\\RebootRequired)"};
        g_scripted_activity_set = true;
        op_result r;
        check(!block_allowed_by_activity(false, r), L"A12: a pending update refuses the block");
        bool says_force = false, says_reason = false;
        for (const auto& note : r.notes) {
            if (note.find(L"--block --force") != std::wstring::npos) says_force = true;
            if (note.find(L"RebootRequired") != std::wstring::npos) says_reason = true;
        }
        check(says_force && says_reason, L"A12: refusal names the evidence and the override");

        r = op_result();
        check(block_allowed_by_activity(true, r), L"A12: --force overrides the refusal");
        bool says_forced = false;
        for (const auto& note : r.notes) {
            if (note.find(L"--force") != std::wstring::npos) says_forced = true;
        }
        check(says_forced, L"A12: forced block leaves a note");
    }

    // --------------------------------------- A12 refusal leaves the machine alone
    {
        reset_case(L"a12-refuse");
        set_services({{L"wuauserv", SERVICE_AUTO_START}, {L"UsoSvc", SERVICE_AUTO_START},
                      {L"WaaSMedicSvc", SERVICE_DEMAND_START}});
        g_tasks = {{k_task_a, L"Ready"}};
        g_scripted_activity.active = true;
        g_scripted_activity.reasons = {L"servicing has packages waiting to commit"};
        g_scripted_activity_set = true;
        write_mode(gate_mode::allowed, {});
        op_result r = apply_block(false);
        check(!r.ok, L"A12 refuse: block reports failure");
        check(g_service_calls.empty(), L"A12 refuse: no service was changed");
        check(g_task_calls.empty(), L"A12 refuse: no task was changed");
        check(!file_exists(data_path(L"snapshot.ini")), L"A12 refuse: no snapshot was taken");
        check(read_mode() == gate_mode::allowed, L"A12 refuse: mode is unchanged");
        check(r.summary.find(L"refused") != std::wstring::npos, L"A12 refuse: summary says refused");

        r = apply_block(true);
        check(r.ok, L"A12 force: forced block completes");
        check(g_service_calls.size() == 3, L"A12 force: services were changed");
        check(g_task_calls.size() == 1, L"A12 force: task was changed");
        check(file_exists(data_path(L"snapshot.ini")), L"A12 force: snapshot written");
        check(read_mode() == gate_mode::blocked, L"A12 force: mode blocked");
        check(load_blocked_tasks().entries.size() == 1, L"A12 force: ledger records the disabled task");
    }

    // -------------------------------- A12 guard pauses only on active servicing
    {
        reset_case(L"a12-pause");
        write_mode(gate_mode::blocked, {});
        set_services({{L"wuauserv", SERVICE_DISABLED}, {L"UsoSvc", SERVICE_AUTO_START},
                      {L"WaaSMedicSvc", SERVICE_DISABLED}});
        g_tasks = {{k_task_a, L"Disabled"}};
        g_scripted_activity.active = true;
        g_scripted_activity.reasons = {L"servicing has packages waiting to commit"};
        g_scripted_activity_set = true;
        enforce_quiet(true);
        check(g_service_calls.empty(), L"A12 pause: active servicing stops enforcement");
        check(g_task_calls.empty(), L"A12 pause: no task is touched");
        const std::wstring log = read_text(data_path(L"guard.log"));
        check(log.find(L"enforcement paused") != std::wstring::npos, L"A12 pause: pause is logged");

        g_scripted_activity = update_activity();
        g_scripted_activity.pending = true;
        g_scripted_activity.reasons = {L"an update is installed and waiting for a reboot"};
        enforce_quiet(true);
        check(calls_contain(g_service_calls, std::wstring(L"UsoSvc=") + std::to_wstring(SERVICE_DISABLED)),
              L"A12 pause: a staged update does not stop enforcement");
        check(read_text(data_path(L"guard.log")).find(L"enforcement resumed") != std::wstring::npos,
              L"A12 pause: resumption is logged");
    }

    // ---------------------------------------------------------------- B4
    {
        reset_case(L"b4-block");
        set_services({{L"wuauserv", SERVICE_AUTO_START}, {L"UsoSvc", SERVICE_AUTO_START},
                      {L"WaaSMedicSvc", SERVICE_DEMAND_START}});
        g_tasks = {{k_task_a, L"Ready"}};
        op_result r = apply_block(false);
        check(r.ok, L"B4 block: completes");
        check(g_harness_policy_writes == 0, L"B4 block: no policy value is written");
        for (const auto& note : r.notes) {
            check(note.find(L"policy NoAutoUpdate") == std::wstring::npos,
                  L"B4 block: no policy note remains");
            check(note.find(L"policy AUOptions") == std::wstring::npos,
                  L"B4 block: no AUOptions note remains");
        }
        const std::wstring status = status_report(true);
        check(status.find(L"policy: not managed") != std::wstring::npos,
              L"B4 status: says policy is not managed");
        check(status.find(L"policy NoAutoUpdate") == std::wstring::npos,
              L"B4 status: does not print a policy value it never writes");

        // A new-style snapshot restores no policy.
        reset_case(L"b4-new-snapshot");
        save_standard_snapshot();
        set_services({{L"wuauserv", SERVICE_DISABLED}, {L"UsoSvc", SERVICE_DISABLED},
                      {L"WaaSMedicSvc", SERVICE_DISABLED}});
        g_tasks = {};
        r = apply_allow();
        check(r.ok, L"B4 new snapshot: restore completes");
        check(g_harness_policy_writes == 0 && g_harness_policy_deletes == 0,
              L"B4 new snapshot: restore touches no policy value");
        const std::wstring snap_text = read_text(data_path(L"snapshot.ini"));
        check(snap_text.find(L"reg_noautoupdate") == std::wstring::npos,
              L"B4 new snapshot: snapshot records no policy");

        // A legacy snapshot still undoes what the old build wrote, once.
        reset_case(L"b4-legacy");
        std::wstring legacy = L"# legacy snapshot\r\n";
        legacy += L"svc=wuauserv=3\r\nsvc=UsoSvc=2\r\nsvc=WaaSMedicSvc=3\r\n";
        legacy += std::wstring(L"task=") + k_task_a + L"=Ready\r\n";
        legacy += L"reg_noautoupdate=absent\r\nreg_auoptions=2\r\n";
        write_raw(data_path(L"snapshot.ini"), legacy);
        write_mode(gate_mode::blocked, {});
        set_services({{L"wuauserv", SERVICE_DISABLED}, {L"UsoSvc", SERVICE_DISABLED},
                      {L"WaaSMedicSvc", SERVICE_DISABLED}});
        g_tasks = {{k_task_a, L"Disabled"}};
        g_policy[L"NoAutoUpdate"] = {true, 1};
        g_policy[L"AUOptions"] = {true, 1};
        r = apply_allow();
        check(r.ok, L"B4 legacy: restore completes");
        check(g_harness_policy_deletes == 1, L"B4 legacy: the absent original removes the value once");
        check(g_harness_policy_writes == 1, L"B4 legacy: a recorded original is written back once");
        bool legacy_note = false;
        for (const auto& note : r.notes) {
            if (note.find(L"legacy policy") != std::wstring::npos) legacy_note = true;
        }
        check(legacy_note, L"B4 legacy: the undo is described as legacy");

        // A second allow must not touch policy again.
        const int writes_before = g_harness_policy_writes;
        const int deletes_before = g_harness_policy_deletes;
        apply_allow();
        check(g_harness_policy_writes == writes_before && g_harness_policy_deletes == deletes_before,
              L"B4 legacy: a repeat allow is not a second policy change");

        // No policy path anywhere in the block code.
        check(g_harness_policy_writes == 1, L"B4: the only policy write in the harness is the legacy restore");
    }

    // ---------------------------------------------------------------- B5
    {
        reset_case(L"b5-counter");
        log_intervention(L"re-disable", L"service:wuauserv");
        log_intervention(L"re-disable", L"service:wuauserv");
        log_intervention(L"re-disable", L"service:wuauserv");
        log_intervention(L"re-disable", L"task:" + std::wstring(k_task_a));
        const std::wstring text = read_text(data_path(L"guard.log"));
        int service_lines = 0;
        int task_lines = 0;
        int highest = 0;
        for (const auto& line : ug_split_lines(text)) {
            if (line.find(L"target=service:wuauserv") != std::wstring::npos) {
                ++service_lines;
                const size_t at = line.find(L" count=");
                if (at != std::wstring::npos) {
                    const int n = _wtoi(line.c_str() + at + 7);
                    if (n > highest) highest = n;
                }
            }
            if (line.find(L"target=task:") != std::wstring::npos) ++task_lines;
        }
        check(service_lines == 3, L"B5: every intervention is one line");
        check(highest == 3, L"B5: the compact counter counts repeats");
        check(task_lines == 1, L"B5: a different target counts on its own");

        intervention last;
        check(read_last_intervention(last), L"B5: the last intervention is readable");
        check(last.kind == L"re-disable" && last.target == std::wstring(L"task:") + k_task_a && last.count == 1,
              L"B5: the newest line wins");
        check(last.when.size() == 8, L"B5: the time is exposed");

        MoveFileExW(data_path(L"guard.log").c_str(), data_path(L"guard.log.1").c_str(), MOVEFILE_REPLACE_EXISTING);
        log_intervention(L"re-disable", L"service:wuauserv");
        check(count_interventions(L"re-disable", L"service:wuauserv") == 4,
              L"B5: the counter survives one rotation");
        check(read_last_intervention(last) && last.count == 4, L"B5: the newest entry after rotation has count 4");

        const std::wstring status = status_report(true);
        check(status.find(L"intervention: re-disable service:wuauserv (4 time(s)") != std::wstring::npos,
              L"B5: --status prints the last intervention");
        check(status.find(L"policy: not managed") != std::wstring::npos, L"B5: status also carries the policy truth");
    }

    // ---------------------------------------------------------------- protocol
    {
        ug_restore_request req;
        req.id = L"abcdef01";
        req.allow = false;
        req.force = true;
        req.created = 100;
        req.expires = 200;
        ug_restore_request parsed;
        std::wstring why;
        check(ug_parse_request(ug_request_text(req), parsed, why), L"protocol: forced request round-trips");
        check(parsed.force, L"protocol: Force=1 survives the round-trip");
        req.force = false;
        check(ug_parse_request(ug_request_text(req), parsed, why) && !parsed.force,
              L"protocol: a normal request has no Force");
        check(ug_parse_request(L"Request=block\r\nId=abcdef01\r\nCreated=100\r\nExpires=200\r\nForce=1\r\n",
                               parsed, why) && parsed.force,
              L"protocol: Force=1 is accepted from text");
    }

    // ---------------------------------------------------------------- take_snapshot
    {
        reset_case(L"snapshot");
        set_services({{L"wuauserv", SERVICE_AUTO_START}, {L"UsoSvc", SERVICE_AUTO_START},
                      {L"WaaSMedicSvc", SERVICE_DEMAND_START}});
        g_tasks = {{k_task_a, L"Ready"}};
        snapshot s = take_snapshot();
        check(s.valid, L"snapshot: take_snapshot is valid");
        check(!s.policies_recorded, L"snapshot: a new snapshot records no policy");
        check(save_snapshot(s), L"snapshot: saved");
        const std::wstring text = read_text(data_path(L"snapshot.ini"));
        check(text.find(L"reg_noautoupdate") == std::wstring::npos &&
                  text.find(L"reg_auoptions") == std::wstring::npos,
              L"snapshot: the file carries no policy lines");
    }

    wprintf(L"\nwave7: %d passed, %d failed\n", g_pass, g_fail);
    return g_fail == 0 ? 0 : 1;
}
