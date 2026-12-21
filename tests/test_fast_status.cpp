// Scratch harness for the wave-7 status/autostart/refresh work. Not part of the repo.
#include <cstdio>
#include <chrono>
#include <functional>
#include <string>
#include "ug_app_unit.h"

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
    swprintf_s(dir, L"%sug-harness-%lu", base, GetCurrentProcessId());
    CreateDirectoryW(dir, nullptr);
    return dir;
}

static void write_bytes(const std::wstring& path, const std::string& data) {
    HANDLE h = CreateFileW(path.c_str(), GENERIC_WRITE, 0, nullptr, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (h == INVALID_HANDLE_VALUE) return;
    DWORD wrote = 0;
    WriteFile(h, data.data(), (DWORD)data.size(), &wrote, nullptr);
    CloseHandle(h);
}

static void set_age_seconds(const std::wstring& path, long long seconds) {
    HANDLE h = CreateFileW(path.c_str(), FILE_WRITE_ATTRIBUTES, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                           nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (h == INVALID_HANDLE_VALUE) return;
    FILETIME now = {};
    GetSystemTimeAsFileTime(&now);
    ULARGE_INTEGER t = {};
    t.LowPart = now.dwLowDateTime;
    t.HighPart = now.dwHighDateTime;
    t.QuadPart -= (ULONGLONG)seconds * 10000000ULL;
    FILETIME old = {};
    old.dwLowDateTime = t.LowPart;
    old.dwHighDateTime = t.HighPart;
    SetFileTime(h, nullptr, nullptr, &old);
    CloseHandle(h);
}

static std::wstring make_status_text(long long measured_at, int disabled, int total, bool stale,
                                     DWORD wu, DWORD uso, DWORD medic, bool medic_protected) {
    std::wstring text;
    text += L"mode=blocked\r\n";
    text += L"svc=wuauserv=" + std::to_wstring(wu) + L"\r\n";
    text += L"svc=UsoSvc=" + std::to_wstring(uso) + L"\r\n";
    text += L"svc=WaaSMedicSvc=" + std::to_wstring(medic) + L"\r\n";
    text += L"medic_protected=" + std::wstring(medic_protected ? L"1" : L"0") + L"\r\n";
    text += L"noautoupdate=1\r\n";
    text += L"auoptions=1\r\n";
    text += L"tasks_disabled=" + std::to_wstring(disabled) + L"\r\n";
    text += L"tasks_total=" + std::to_wstring(total) + L"\r\n";
    text += L"tasks_measured_at=" + std::to_wstring(measured_at) + L"\r\n";
    text += L"tasks_stale=" + std::wstring(stale ? L"1" : L"0") + L"\r\n";
    return text;
}

static double time_ms(int iterations, const std::function<void()>& fn) {
    const auto started = std::chrono::steady_clock::now();
    for (int i = 0; i < iterations; i++) fn();
    const auto done = std::chrono::steady_clock::now();
    return std::chrono::duration<double, std::milli>(done - started).count() / iterations;
}

static void test_autostart(const std::wstring& dir) {
    const std::wstring exe = L"C:\\Program Files\\UpdateGate\\UpdateGate.exe";
    const std::wstring command = ug_autostart::command_for(exe);
    check(command == L"\"" + exe + L"\" --tray", "autostart command quotes the exe and passes --tray");

    wchar_t sub[128] = {};
    swprintf_s(sub, L"Software\\UpdateGateHarness_%lu", GetCurrentProcessId());
    const wchar_t* value = L"UpdateGate";
    DWORD error = 0;
    std::wstring read_back;
    check(!ug_autostart::read(HKEY_CURRENT_USER, sub, value, read_back, &error) &&
              error == ERROR_FILE_NOT_FOUND,
          "absent Run value reads as off and reports not found");
    check(ug_autostart::write(HKEY_CURRENT_USER, sub, value, command, &error), "write Run value");
    check(ug_autostart::read(HKEY_CURRENT_USER, sub, value, read_back, &error) && read_back == command,
          "read Run value matches what was written");
    const std::wstring second = L"\"" + dir + L"\\other.exe\" --tray";
    check(ug_autostart::write(HKEY_CURRENT_USER, sub, value, second, &error), "overwrite Run value");
    check(ug_autostart::read(HKEY_CURRENT_USER, sub, value, read_back, &error) && read_back == second,
          "overwritten Run value reads back");
    check(ug_autostart::remove(HKEY_CURRENT_USER, sub, value, &error), "remove Run value");
    check(!ug_autostart::read(HKEY_CURRENT_USER, sub, value, read_back, &error), "removed Run value reads as off");
    check(ug_autostart::remove(HKEY_CURRENT_USER, sub, value, &error), "removing an absent value succeeds");
    RegDeleteKeyW(HKEY_CURRENT_USER, sub);
}

static void test_status_parse(const std::wstring& dir) {
    g_data_dir = dir;
    const std::wstring path = dir + L"\\status.ini";
    const long long now = ug_now_seconds();
    write_text(path, make_status_text(now, 10, 10, false, SERVICE_DISABLED, SERVICE_DISABLED,
                                      SERVICE_DISABLED, true));
    status_file sf = read_status_file();
    check(sf.present, "status.ini is present");
    check(sf.modified_at > 0, "status.ini modification time is read");
    check(sf.starts_known[0] && sf.starts[0] == SERVICE_DISABLED, "wuauserv start type parsed");
    check(sf.starts_known[1] && sf.starts[1] == SERVICE_DISABLED, "UsoSvc start type parsed");
    check(sf.starts_known[2] && sf.starts[2] == SERVICE_DISABLED, "WaaSMedicSvc start type parsed");
    check(sf.medic_protected, "medic_protected parsed");
    check(sf.counters.present && sf.counters.disabled == 10 && sf.counters.total == 10 &&
              sf.counters.measured_at == now && !sf.counters.stale,
          "task counters parsed with provenance");

    write_text(path, make_status_text(now, 10, 10, false, SERVICE_DISABLED, SERVICE_DISABLED,
                                      SERVICE_DISABLED, true) + L"garbage-line-without-equals\r\n");
    sf = read_status_file();
    check(sf.counters.present && sf.counters.total == 10, "a malformed line is ignored");
    DeleteFileW(path.c_str());
    sf = read_status_file();
    check(!sf.present && sf.modified_at == 0, "missing status.ini reports absent");
}

static void test_status_age(const std::wstring& dir) {
    g_data_dir = dir;
    const std::wstring path = dir + L"\\status.ini";
    const long long now = ug_now_seconds();
    write_text(path, make_status_text(now, 10, 10, false, SERVICE_DISABLED, SERVICE_DISABLED,
                                      SERVICE_DISABLED, true));
    status_file sf = read_status_file();
    check(sf.modified_at >= now - 5 && sf.modified_at <= now + 5, "fresh status.ini is about now");
    set_age_seconds(path, 3600);
    sf = read_status_file();
    check(sf.modified_at > 0 && sf.modified_at < now - 3000, "status.ini age comes from the file, not the counters");
}

static void test_frame_metrics() {
    const DWORD style = WS_CAPTION | WS_SYSMENU | WS_MINIMIZEBOX | WS_POPUP;
    for (UINT dpi : {96u, 120u, 144u, 192u}) {
        const float scale = dpi / 96.0f;
        RECT legacy = {0, 0, (LONG)(720 * scale), (LONG)(620 * scale)};
        AdjustWindowRectEx(&legacy, style, FALSE, 0);
        RECT framed = {0, 0, (LONG)(720 * scale), (LONG)(620 * scale)};
        AdjustWindowRectExForDpi(&framed, style, FALSE, 0, dpi);
        const LONG legacy_w = legacy.right - legacy.left;
        const LONG framed_w = framed.right - framed.left;
        check(framed_w >= legacy_w && framed.bottom - framed.top >= legacy.bottom - legacy.top,
              "the DPI-aware frame is never smaller than the legacy frame");
        check(framed.right - framed.left - 720 * scale >= 0, "the framed window still holds the client area");
        if (dpi != 96) {
            std::printf("frame at %u dpi: legacy %ldx%ld, dpi-aware %ldx%ld (no second resize needed)\n",
                        dpi, (long)legacy_w, (long)(legacy.bottom - legacy.top), (long)framed_w,
                        (long)(framed.bottom - framed.top));
        }
    }
}

static void test_log_tail(const std::wstring& dir) {
    const std::wstring path = dir + L"\\guard.log";
    std::string data;
    for (int i = 0; i < 20000; i++) {
        char line[32] = {};
        std::snprintf(line, sizeof(line), "line %05d\n", i);
        data += line;
    }
    write_bytes(path, data);
    std::wstring tail = read_text_tail(path, 4096);
    check(!tail.empty() && tail.size() <= 4096, "log tail is bounded");
    check(last_complete_line(tail) == L"line 19999", "log tail returns the last complete line");
    write_bytes(path, data + "partial without newline");
    tail = read_text_tail(path, 4096);
    check(last_complete_line(tail) == L"line 19999", "an in-flight partial line is not shown");
    DeleteFileW(path.c_str());
    check(read_text_tail(path, 4096).empty(), "missing log tail is empty");
}

static void test_derive_model() {
    const long long now = ug_now_seconds();
    status_file fresh;
    fresh.present = true;
    fresh.modified_at = now;
    fresh.starts_known[0] = fresh.starts_known[1] = fresh.starts_known[2] = true;
    fresh.starts[0] = fresh.starts[1] = fresh.starts[2] = SERVICE_DISABLED;
    fresh.counters.present = true;
    fresh.counters.disabled = 10;
    fresh.counters.total = 10;
    fresh.counters.measured_at = now;
    fresh.counters.stale = false;

    scm_snapshot guard_only;
    guard_only.queried = true;
    guard_only.guard_installed = true;
    guard_only.guard_running = true;

    ui::model model;
    ui::derive_model(model, gate_mode::blocked, fresh, guard_only, true, now);
    check(model.mode == gate_mode::blocked, "fresh status + running guard derives blocked without service SCM reads");
    check(model.tasks_fresh, "fresh counters are shown as fresh");
    check(model.wu.ok && model.wu.start == SERVICE_DISABLED, "blocked service start comes from status.ini");

    status_file aged = fresh;
    aged.counters.measured_at = now - 700;
    ui::model aged_model;
    ui::derive_model(aged_model, gate_mode::blocked, aged, guard_only, true, now);
    check(aged_model.mode == gate_mode::partial, "stale counters cannot keep the gate reported as blocked");
    check(!aged_model.tasks_fresh, "aged counters are not shown as fresh");

    scm_snapshot live_all_enabled;
    live_all_enabled.queried = true;
    live_all_enabled.guard_installed = true;
    live_all_enabled.guard_running = false;
    for (int i = 0; i < 3; i++) {
        live_all_enabled.services_known[i] = true;
        live_all_enabled.starts[i] = SERVICE_DEMAND_START;
    }
    ui::model stale_model;
    ui::derive_model(stale_model, gate_mode::allowed, fresh, live_all_enabled, false, now);
    check(stale_model.mode == gate_mode::allowed, "a stale status.ini is not trusted over live services");
    check(stale_model.wu.start == SERVICE_DEMAND_START, "live service start wins when status.ini is stale");

    status_file old = fresh;
    old.counters.measured_at = now - 7200;
    ui::model partial;
    ui::derive_model(partial, gate_mode::allowed, old, live_all_enabled, false, now);
    check(partial.mode == gate_mode::allowed, "unusable counters do not decide the mode when services are open");
    check(!partial.tasks_fresh, "unusable counters are not presented as fresh");

    ui::model partial_tasks;
    status_file few = fresh;
    few.counters.disabled = 4;
    ui::derive_model(partial_tasks, gate_mode::blocked, few, guard_only, true, now);
    check(partial_tasks.mode == gate_mode::partial, "enabled tasks keep a gate partial");
    check(!partial_tasks.notes.empty(), "partial mode carries a reason");

    status_file exempt = fresh;
    exempt.starts[0] = SERVICE_DEMAND_START;
    exempt.starts[1] = SERVICE_AUTO_START;
    exempt.starts[2] = SERVICE_DISABLED;
    exempt.medic_protected = true;
    exempt.counters.disabled = 0;
    exempt.counters.total = 10;
    ui::model allowed;
    ui::derive_model(allowed, gate_mode::allowed, exempt, guard_only, true, now);
    check(allowed.mode == gate_mode::allowed, "a launch-protected Medic exception still reads allowed");
    check(allowed.medic_protected, "launch-protected Medic is reported");

    ui::model missing;
    status_file none;
    ui::derive_model(missing, gate_mode::allowed, none, scm_snapshot{}, false, now);
    check(missing.mode == gate_mode::partial, "no status and no SCM reads is partial, not a claim");
    check(!missing.notes.empty(), "missing data explains itself");
}

static void test_fast_status(const std::wstring& dir) {
    g_data_dir = dir;
    const long long now = ug_now_seconds();
    write_text(dir + L"\\status.ini",
               make_status_text(now, 10, 10, false, SERVICE_DISABLED, SERVICE_DISABLED,
                                SERVICE_DISABLED, true));
    write_text(dir + L"\\state.ini", L"Mode=blocked\r\n");
    write_text(dir + L"\\guard.log", L"2026-12-19 20:00:00  guard service started\r\n");
    const std::wstring report = status_report(false, false);
    check(report.rfind(L"mode: ", 0) == 0, "status output still starts with the mode line (CI contract)");
    check(report.find(L"source: status.ini") != std::wstring::npos, "status reports status.ini as its source");
    check(report.find(L"from status.ini") != std::wstring::npos, "status marks the counters as published");
    check(report.find(L"tasks: 10/10 disabled") != std::wstring::npos, "status uses the published counters");
    check(report.find(L"--- log ---") != std::wstring::npos, "status still shows the log tail");
}

int main() {
    const std::wstring dir = make_temp_dir();
    test_autostart(dir);
    test_status_parse(dir);
    test_status_age(dir);
    test_frame_metrics();
    test_log_tail(dir);
    test_derive_model();

    g_data_dir = dir;
    const long long now = ug_now_seconds();
    write_text(dir + L"\\status.ini",
               make_status_text(now, 10, 10, false, SERVICE_DISABLED, SERVICE_DISABLED,
                                SERVICE_DISABLED, true));
    write_text(dir + L"\\state.ini", L"Mode=blocked\r\n");
    write_text(dir + L"\\guard.log", L"2026-12-19 20:00:00  guard service started\r\n");
    test_fast_status(dir);

    const double read_ms = time_ms(200, [] { (void)read_status_file(); });
    const double status_ms = time_ms(10, [] { (void)status_report(false, false); });
    const double model_ms = time_ms(10, [] { ui::read_model(g_model); });

    std::printf("checks: %d, failures: %d\n", g_checks, g_failures);
    std::printf("timing: read_status_file %.3f ms, status_report(fast) %.3f ms, ui::read_model %.3f ms\n",
                read_ms, status_ms, model_ms);

    DeleteFileW((dir + L"\\status.ini").c_str());
    DeleteFileW((dir + L"\\state.ini").c_str());
    DeleteFileW((dir + L"\\guard.log").c_str());
    RemoveDirectoryW(dir.c_str());
    return g_failures == 0 ? 0 : 1;
}
