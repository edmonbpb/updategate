// Scratch harness for UpdateGate state/snapshot logic. Not part of the repo.
// Built twice: as shipped (the state folder must really be lockable, so a
// non-elevated run on a user-owned temp folder is refused) and with
// -DUPDATEGATE_TEST_ACL_STUB, which neutralizes only the data-folder ACL gate so
// the mode/snapshot logic can be checked without an elevated token. The gate
// itself is covered by acltest.cpp.
#ifdef UPDATEGATE_TEST_ACL_STUB
#include "aclcheck.h"
#define ug_secure_data_dir(path) (true)
#endif
#define wWinMain updategate_entry_unused
#include "ug_app_unit.h"
#undef wWinMain

static int g_fail = 0;
static int g_checks = 0;

static void check(bool cond, const wchar_t* what) {
    g_checks++;
    if (cond) {
        wprintf(L"ok   %s\n", what);
    } else {
        wprintf(L"FAIL %s\n", what);
        g_fail++;
    }
}

static void write_raw(const std::wstring& path, const std::wstring& text) {
    HANDLE h = CreateFileW(path.c_str(), GENERIC_WRITE, 0, nullptr, CREATE_ALWAYS,
                           FILE_ATTRIBUTE_NORMAL, nullptr);
    if (h == INVALID_HANDLE_VALUE) return;
    int need = WideCharToMultiByte(CP_UTF8, 0, text.c_str(), (int)text.size(), nullptr, 0, nullptr, nullptr);
    std::string data(need, '\0');
    WideCharToMultiByte(CP_UTF8, 0, text.c_str(), (int)text.size(), data.data(), need, nullptr, nullptr);
    DWORD wrote = 0;
    WriteFile(h, data.data(), (DWORD)data.size(), &wrote, nullptr);
    CloseHandle(h);
}

static bool file_exists(const std::wstring& path) {
    return GetFileAttributesW(path.c_str()) != INVALID_FILE_ATTRIBUTES;
}

static DWORD plan_start(const restore_plan& plan, const wchar_t* name) {
    for (const auto& [svc, start] : plan.services) {
        if (svc == name) return start;
    }
    return 0xFFFFFFFF;
}

static bool plan_has_task(const restore_plan& plan, const wchar_t* name) {
    for (const auto& [task, status] : plan.tasks) {
        if (task == name) return true;
    }
    return false;
}

int wmain() {
    wchar_t tmp[MAX_PATH] = {};
    GetTempPathW(MAX_PATH, tmp);
    g_data_dir = std::wstring(tmp) + L"updategate-tests-" + std::to_wstring(GetCurrentProcessId());
    CreateDirectoryW(g_data_dir.c_str(), nullptr);
    wprintf(L"data dir: %s\n", g_data_dir.c_str());

    const wchar_t* baseline_tasks[] = {
        L"\\Microsoft\\Windows\\UpdateOrchestrator\\Schedule Scan",
        L"\\Microsoft\\Windows\\WindowsUpdate\\Scheduled Start",
        L"\\Microsoft\\Windows\\WaaSMedic\\MaintenanceWork",
    };

    // 1. Missing snapshot: defaults must be the documented values.
    {
        std::vector<std::wstring> notes;
        snapshot s = load_snapshot(&notes);
        check(!s.valid, L"missing snapshot is invalid");
        op_result r;
        restore_plan plan = build_restore_plan(r);
        check(plan_start(plan, L"wuauserv") == SERVICE_DEMAND_START, L"default wuauserv=3");
        check(plan_start(plan, L"UsoSvc") == SERVICE_AUTO_START, L"default UsoSvc=2");
        check(plan_start(plan, L"WaaSMedicSvc") == SERVICE_DEMAND_START, L"default WaaSMedicSvc=3");
        check(!plan.from_snapshot, L"defaults path is not from a snapshot");
        check(!r.notes.empty(), L"defaults path leaves a note");
    }

    // 2. Corrupt snapshot.ini and no backup: still defaults, never a hard failure.
    {
        write_raw(g_data_dir + L"\\snapshot.ini", L"\x00\x01 this is not a snapshot at all");
        std::vector<std::wstring> notes;
        check(!load_snapshot(&notes).valid, L"corrupt snapshot without backup is invalid");
        op_result r;
        restore_plan plan = build_restore_plan(r);
        check(plan_start(plan, L"wuauserv") == SERVICE_DEMAND_START, L"corrupt snapshot falls back to defaults");
    }

    // 3. Valid snapshot restores recorded values, including an absent policy.
    {
        snapshot s;
        s.services = {{L"wuauserv", SERVICE_AUTO_START}, {L"UsoSvc", SERVICE_DEMAND_START},
                      {L"WaaSMedicSvc", SERVICE_DEMAND_START}};
        s.tasks.push_back({baseline_tasks[0], L"Ready"});
        s.tasks.push_back({baseline_tasks[1], L"Disabled"});
        s.no_auto_update = {true, 0};
        s.au_options = {false, 0};
        s.valid = true;
        check(save_snapshot(s), L"save_snapshot writes a snapshot");
        DeleteFileW(data_path(L"snapshot.bak").c_str());
        std::vector<std::wstring> notes;
        snapshot loaded = load_snapshot(&notes);
        check(loaded.valid, L"saved snapshot loads as valid");
        check(loaded.services.size() == 3, L"snapshot keeps all three services");
        check(loaded.tasks.size() == 2, L"snapshot keeps task states");
        check(loaded.no_auto_update.exists && loaded.no_auto_update.value == 0,
              L"snapshot keeps a recorded zero policy");
        op_result r;
        restore_plan plan = build_restore_plan(r);
        check(plan.from_snapshot, L"restore plan comes from the snapshot");
        check(plan_start(plan, L"wuauserv") == SERVICE_AUTO_START, L"snapshot wuauserv start type preserved");
        check(plan.au_options.exists == false, L"absent policy stays absent");
        check(plan_has_task(plan, baseline_tasks[0]), L"recorded enabled task is in the plan");
    }

    // 4. Corrupt primary + valid backup: recover, and keep the good backup.
    {
        snapshot s;
        s.services = {{L"wuauserv", SERVICE_DEMAND_START}, {L"UsoSvc", SERVICE_AUTO_START},
                      {L"WaaSMedicSvc", SERVICE_DEMAND_START}};
        s.no_auto_update = {true, 0};
        s.au_options = {true, 2};
        check(save_snapshot(s), L"second snapshot writes a backup of the first");
        check(file_exists(data_path(L"snapshot.bak")), L"snapshot.bak exists after overwrite");
        snapshot before = load_snapshot_file(L"snapshot.bak");
        check(before.valid, L"backup is a valid snapshot");
        write_raw(data_path(L"snapshot.ini").c_str(), L"corruption");
        std::vector<std::wstring> notes;
        snapshot loaded = load_snapshot(&notes);
        check(loaded.valid, L"valid backup rescues a corrupt primary");
        bool has_note = false;
        for (const auto& n : notes) if (n.find(L"snapshot.bak") != std::wstring::npos) has_note = true;
        check(has_note, L"backup recovery is reported");
        check(load_snapshot_file(L"snapshot.bak").valid, L"backup survives a corrupt primary");
        check(!file_exists(g_data_dir + L"\\snapshot.ini.tmp"), L"no tmp file left after atomic write");
    }

    // 5. A partial snapshot is rejected, not silently trusted.
    {
        std::vector<std::wstring> lines = {L"# only one service", L"svc=wuauserv=4"};
        std::wstring text;
        for (const auto& l : lines) text += l + L"\r\n";
        write_raw(g_data_dir + L"\\snapshot.ini", text);
        DeleteFileW(data_path(L"snapshot.bak").c_str());
        std::vector<std::wstring> notes;
        check(!load_snapshot(&notes).valid, L"snapshot with one service is invalid");
    }

    // 6. Mode file roundtrip, including reasons and the legacy blocked value.
    {
        check(write_mode(gate_mode::blocked, {}), L"mode blocked written");
        check(read_mode() == gate_mode::blocked, L"mode blocked read back");
        std::vector<std::wstring> reasons = {L"service wuauserv: start type 3", L"task enabled: X"};
        check(write_mode(gate_mode::partial, reasons), L"mode partial written");
        check(read_mode() == gate_mode::partial, L"mode partial read back");
        check(read_mode_reasons().size() == 2, L"partial reasons read back");
        check(mode_blocked(), L"partial still means enforce");
        check(write_mode(gate_mode::allowed, {}), L"mode allowed written");
        check(read_mode() == gate_mode::allowed, L"mode allowed read back");
        check(!mode_blocked(), L"allowed does not enforce");
        write_raw(data_path(L"state.ini"), L"Mode=blocked\n");
        check(read_mode() == gate_mode::blocked, L"legacy Mode=blocked file is recognized");
        write_raw(data_path(L"state.ini"), L"garbage");
        check(read_mode() == gate_mode::allowed, L"unreadable mode defaults to allowed");
    }

    // 7. Assessment never claims blocked without task evidence.
    {
        assessment empty = assess_state({});
        check(empty.mode != gate_mode::blocked, L"no task data never counts as blocked");
        std::vector<task_info> one_enabled = {{L"\\Microsoft\\Windows\\WindowsUpdate\\Scheduled Start", L"Ready"}};
        check(assess_state(one_enabled).mode != gate_mode::blocked, L"an enabled task prevents blocked");
    }

    // 8. Atomic write replaces content and never leaves temp files.
    {
        check(write_text(data_path(L"atomic.ini"), L"first"), L"first atomic write");
        check(write_text(data_path(L"atomic.ini"), L"second"), L"second atomic write");
        check(read_text(data_path(L"atomic.ini")) == L"second", L"atomic write replaces content");
        check(!file_exists(data_path(L"atomic.ini") + L"." + std::to_wstring(GetCurrentProcessId()) + L".tmp"),
              L"atomic write leaves no temp file");
    }

    wprintf(L"\n%d checks, %d failed\n", g_checks, g_fail);
    if (g_fail == 0) wprintf(L"ALL PASS\n");
    return g_fail == 0 ? 0 : 1;
}
