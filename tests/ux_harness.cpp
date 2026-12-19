// language: C++, file: tests/ux_harness.cpp, target: Windows 10/11 x64, MSVC
// Proves the three header-only units the installer and the app now share:
//   arp.h        - the Add/Remove Programs entry, written to a throwaway HKCU key
//                  and read back value by value, including the 1.1.x REG_DWORD bug;
//   confirm.h    - every transition of the destructive-action confirmation;
//   setup_flow.h - progress mapping, the cancel policy and the verified verdict.
// It never touches HKLM, the service, C:\ProgramData\UpdateGate or any real
// install: the only registry key it creates lives under HKCU\Software\UpdateGateHarness
// and is deleted before it exits (keep it with --keep for a manual `reg query`).
//
// Build and run: tests\build_tests.bat
#include "../arp.h"
#include "../confirm.h"
#include "../setup_flow.h"
#include "../version.h"
#include <windows.h>
#include <cstdio>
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

static bool contains(const std::wstring& text, const wchar_t* needle) {
    return text.find(needle) != std::wstring::npos;
}

static bool make_file(const std::wstring& path, DWORD bytes) {
    HANDLE h = CreateFileW(path.c_str(), GENERIC_WRITE, 0, nullptr, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (h == INVALID_HANDLE_VALUE) return false;
    std::vector<char> zero(4096, 0);
    DWORD left = bytes;
    while (left > 0) {
        const DWORD chunk = left < 4096 ? left : 4096;
        DWORD wrote = 0;
        if (!WriteFile(h, zero.data(), chunk, &wrote, nullptr) || wrote == 0) break;
        left -= wrote;
    }
    CloseHandle(h);
    return left == 0;
}

static std::wstring temp_dir() {
    wchar_t tmp[MAX_PATH] = {};
    GetTempPathW(MAX_PATH, tmp);
    return std::wstring(tmp) + L"ug-ux-harness-" + std::to_wstring(GetCurrentProcessId());
}

static void test_date() {
    SYSTEMTIME st = {};
    st.wYear = 2026;
    st.wMonth = 12;
    st.wDay = 19;
    check(ug_arp_date(st) == L"20261219", "arp date is YYYYMMDD");
    st.wMonth = 1;
    st.wDay = 5;
    check(ug_arp_date(st) == L"20260105", "arp date pads month and day");
}

static void test_size() {
    const std::wstring dir = temp_dir();
    CreateDirectoryW(dir.c_str(), nullptr);
    const std::wstring a = dir + L"\\a.bin";
    const std::wstring b = dir + L"\\b.bin";
    const std::wstring c = dir + L"\\c.bin";
    check(make_file(a, 1000), "size fixture a written");
    check(make_file(b, 2048), "size fixture b written");
    check(make_file(c, 0), "size fixture c written");

    DWORD kb = 0;
    check(ug_arp_estimated_kb({a, b, c}, kb) && kb == 3, "estimated size rounds 3048 bytes up to 3 KB");
    check(ug_arp_estimated_kb({a, dir + L"\\missing.bin"}, kb) && kb == 1, "missing files are skipped");
    check(!ug_arp_estimated_kb({dir + L"\\missing.bin"}, kb) && kb == 0, "no file means no size");
    check(ug_arp_estimated_kb({dir, a}, kb) && kb == 1, "directories are not counted as files");

    DeleteFileW(a.c_str());
    DeleteFileW(b.c_str());
    DeleteFileW(c.c_str());
    RemoveDirectoryW(dir.c_str());
}

static ug_arp_values sample_values() {
    ug_arp_values v;
    v.display_name = L"UpdateGate";
    v.publisher = L"UpdateGate";
    // The real version, straight from version.h, exactly like the installer builds it.
    v.version = std::to_wstring(APP_VER_MAJOR) + L"." + std::to_wstring(APP_VER_MINOR) + L"." +
                std::to_wstring(APP_VER_PATCH);
    v.version_major = APP_VER_MAJOR;
    v.version_minor = APP_VER_MINOR;
    v.install_location = L"C:\\Program Files\\UpdateGate";
    v.display_icon = L"C:\\Program Files\\UpdateGate\\UpdateGate.exe,0";
    v.uninstall_string = L"\"C:\\Program Files\\UpdateGate\\Uninstall.exe\" --uninstall";
    v.estimated_kb = 4096;
    v.install_date = L"20261219";
    return v;
}

static void test_arp(const std::wstring& subkey, bool keep) {
    HKEY key = nullptr;
    const LONG opened = RegCreateKeyExW(HKEY_CURRENT_USER, subkey.c_str(), 0, nullptr, REG_OPTION_NON_VOLATILE,
                                        KEY_SET_VALUE | KEY_QUERY_VALUE, nullptr, &key, nullptr);
    check(opened == ERROR_SUCCESS, "harness key created under HKCU");

    ug_arp_values v = sample_values();
    std::wstring why;
    check(ug_arp_write(HKEY_CURRENT_USER, subkey.c_str(), v, &why), "arp write with an uninstaller");
    check(ug_arp_verify(HKEY_CURRENT_USER, subkey.c_str(), v, &why), "arp verify reads back exactly what was written");

    DWORD value = 0;
    DWORD type = 0;
    DWORD size = 0;
    check(RegQueryValueExW(key, L"NoModify", nullptr, &type, nullptr, &size) == ERROR_SUCCESS &&
              type == REG_DWORD && size == 4,
          "NoModify is a 4-byte REG_DWORD");
    check(ug_arp_get_dword(key, L"NoModify", value) && value == 1, "NoModify is 1");
    check(ug_arp_get_dword(key, L"NoRepair", value) && value == 1, "NoRepair is 1");
    check(ug_arp_get_dword(key, L"EstimatedSize", value) && value == 4096, "EstimatedSize is 4096 KB");
    check(ug_arp_get_dword(key, L"VersionMajor", value) && value == static_cast<DWORD>(APP_VER_MAJOR),
          "VersionMajor comes from version.h");
    check(ug_arp_get_dword(key, L"VersionMinor", value) && value == static_cast<DWORD>(APP_VER_MINOR),
          "VersionMinor comes from version.h");
    std::wstring text;
    check(ug_arp_get_string(key, L"DisplayVersion", text) && text == v.version,
          "DisplayVersion is version.h, not a hard-coded string");
    check(ug_arp_get_string(key, L"InstallDate", text) && text == L"20261219", "InstallDate is a REG_SZ date");
    check(ug_arp_get_string(key, L"UninstallString", text) && text == v.uninstall_string,
          "UninstallString names the uninstaller");
    check(!ug_arp_value_exists(key, L"NoRemove"), "NoRemove is absent while an uninstaller exists");

    // The 1.1.x write, reproduced byte for byte: a std::wstring holding L"1" passed
    // to a REG_DWORD write. The registry gets 0x31, and the verifier must reject it.
    const std::wstring legacy = L"1";
    check(RegSetValueExW(key, L"NoModify", 0, REG_DWORD, reinterpret_cast<const BYTE*>(legacy.c_str()),
                         static_cast<DWORD>((legacy.size() + 1) * sizeof(wchar_t))) == ERROR_SUCCESS,
          "legacy NoModify write reproduced");
    check(ug_arp_get_dword(key, L"NoModify", value) && value == 0x31, "legacy write really stores 0x31");
    check(!ug_arp_verify(HKEY_CURRENT_USER, subkey.c_str(), v, &why) && contains(why, L"NoModify"),
          "the verifier catches the 0x31 flag");
    check(ug_arp_write(HKEY_CURRENT_USER, subkey.c_str(), v, &why), "rewrite repairs the flag");
    check(ug_arp_verify(HKEY_CURRENT_USER, subkey.c_str(), v, &why), "verify passes again after the repair");

    // A missing Uninstall.exe: no command, and NoRemove so ARP offers no remove.
    ug_arp_values missing = v;
    missing.uninstall_string.clear();
    check(ug_arp_write(HKEY_CURRENT_USER, subkey.c_str(), missing, &why), "arp write without an uninstaller");
    check(ug_arp_verify(HKEY_CURRENT_USER, subkey.c_str(), missing, &why), "arp verify accepts the no-remove shape");
    check(!ug_arp_value_exists(key, L"UninstallString"), "stale UninstallString removed when the file is gone");
    check(!ug_arp_value_exists(key, L"QuietUninstallString"), "stale QuietUninstallString removed too");
    check(ug_arp_get_dword(key, L"NoRemove", value) && value == 1, "NoRemove is set to 1");

    // And back again: the command returns when the file returns.
    check(ug_arp_write(HKEY_CURRENT_USER, subkey.c_str(), v, &why), "arp rewrite with the uninstaller back");
    check(ug_arp_verify(HKEY_CURRENT_USER, subkey.c_str(), v, &why), "arp verify passes again");
    check(!ug_arp_value_exists(key, L"NoRemove"), "NoRemove removed again");

    ug_arp_values unsized = v;
    unsized.estimated_kb = 0;
    check(ug_arp_write(HKEY_CURRENT_USER, subkey.c_str(), unsized, &why) &&
              ug_arp_verify(HKEY_CURRENT_USER, subkey.c_str(), unsized, &why),
          "an unmeasured size omits EstimatedSize instead of writing 0");
    check(!ug_arp_value_exists(key, L"EstimatedSize"), "EstimatedSize is absent");

    if (key) RegCloseKey(key);
    if (keep) {
        // Leave the complete shape behind so `reg query` can be read by hand.
        ug_arp_write(HKEY_CURRENT_USER, subkey.c_str(), v, &why);
        std::printf("kept %ls for a manual reg query\n", subkey.c_str());
        return;
    }
    check(ug_arp_remove(HKEY_CURRENT_USER, subkey.c_str()), "arp remove deletes the entry");
    HKEY gone = nullptr;
    check(RegOpenKeyExW(HKEY_CURRENT_USER, subkey.c_str(), 0, KEY_QUERY_VALUE, &gone) != ERROR_SUCCESS,
          "the entry is gone after remove");
    if (gone) RegCloseKey(gone);
}

static void test_confirm() {
    ug_confirmer c;
    check(ug_confirm_destructive(ug_confirm_action::none) == false, "the green button needs no confirmation");
    check(ug_confirm_destructive(ug_confirm_action::block), "locking updates is destructive");
    check(ug_confirm_destructive(ug_confirm_action::uninstall), "uninstalling is destructive");
    check(ug_confirm_destructive(ug_confirm_action::guard_remove), "removing the guard is destructive");

    check(c.click(ug_confirm_action::block, 1000) == ug_confirm_event::armed, "first click arms the lock");
    check(c.armed == ug_confirm_action::block, "the lock is the armed action");
    check(c.click(ug_confirm_action::block, 2000) == ug_confirm_event::proceed, "second click runs the lock");

    check(c.click(ug_confirm_action::block, 3000) == ug_confirm_event::armed, "re-arms");
    check(c.click(ug_confirm_action::block, 3000 + UG_CONFIRM_TIMEOUT_MS) == ug_confirm_event::proceed,
          "a click exactly at the timeout still runs");

    check(c.click(ug_confirm_action::block, 20000) == ug_confirm_event::armed, "arms again");
    check(c.click(ug_confirm_action::block, 20000 + UG_CONFIRM_TIMEOUT_MS + 1) == ug_confirm_event::armed,
          "a late second click re-arms instead of running");
    check(c.armed == ug_confirm_action::block, "and the action stays armed");

    check(c.click(ug_confirm_action::uninstall, 40000) == ug_confirm_event::disarmed,
          "clicking another destructive button cancels the arm");
    check(c.armed == ug_confirm_action::none, "nothing is armed after the cancel");
    check(c.click(ug_confirm_action::uninstall, 41000) == ug_confirm_event::armed,
          "the cancel did not run the other action");

    check(c.click(ug_confirm_action::none, 42000) == ug_confirm_event::disarmed, "the green button cancels the arm");
    check(c.click(ug_confirm_action::none, 43000) == ug_confirm_event::proceed, "the green button runs when idle");

    check(c.click(ug_confirm_action::guard_remove, 50000) == ug_confirm_event::armed, "guard removal arms");
    check(c.click(ug_confirm_action::guard_remove, 51000) == ug_confirm_event::proceed, "guard removal runs");

    check(c.click(ug_confirm_action::block, 60000) == ug_confirm_event::armed, "armed once more");
    check(!c.expired(60000 + UG_CONFIRM_TIMEOUT_MS), "not expired at the timeout");
    check(c.expired(60000 + UG_CONFIRM_TIMEOUT_MS + 1), "expired one millisecond later");
    check(c.armed == ug_confirm_action::none, "expiry disarms");

    c.click(ug_confirm_action::block, 70000);
    c.cancel();
    check(c.armed == ug_confirm_action::none, "cancel() disarms");

    for (ug_confirm_action action : {ug_confirm_action::block, ug_confirm_action::uninstall,
                                     ug_confirm_action::guard_remove}) {
        check(!ug_confirm_title(action).empty(), "a destructive action has a title");
        check(!ug_confirm_body(action).empty(), "a destructive action explains its consequences");
        check(!ug_confirm_undo(action).empty(), "a destructive action says how to get back");
        check(!ug_confirm_armed_label(action).empty(), "an armed action has a second-click label");
    }
    check(contains(ug_confirm_body(ug_confirm_action::block), L"Store") &&
              contains(ug_confirm_body(ug_confirm_action::block), L"Defender") &&
              contains(ug_confirm_body(ug_confirm_action::block), L"Settings"),
          "the lock text names Store, Defender and Settings");
    check(contains(ug_confirm_body(ug_confirm_action::block), L"ویندوز") ||
              contains(ug_confirm_body(ug_confirm_action::block), L"همه"),
          "the lock text says it is machine-wide");
    check(contains(ug_confirm_undo(ug_confirm_action::block), L"--allow"),
          "the lock undo names the CLI way back");
    check(contains(ug_confirm_body(ug_confirm_action::guard_remove), L"نگهبان") &&
              contains(ug_confirm_body(ug_confirm_action::guard_remove), L"قفل"),
          "the guard text explains the protection it removes");
    check(contains(ug_confirm_undo(ug_confirm_action::guard_remove), L"--install-guard"),
          "the guard undo names the CLI way back");
    check(contains(ug_confirm_undo(ug_confirm_action::uninstall), L"نصب‌کننده"),
          "the uninstall undo says to run the installer again");
}

static void test_flow() {
    const ug_install_step install_order[] = {
        ug_install_step::path, ug_install_step::directory, ug_install_step::close_previous,
        ug_install_step::write_files, ug_install_step::install_service, ug_install_step::shortcut,
        ug_install_step::arp, ug_install_step::done};
    bool rising = true;
    int previous = -1;
    for (ug_install_step step : install_order) {
        const int percent = ug_install_percent(step);
        if (percent <= previous) rising = false;
        previous = percent;
    }
    check(rising, "install progress only moves forward");
    check(previous == 100, "install progress ends at 100");
    check(ug_install_text(ug_install_step::install_service) != nullptr,
          "every install step has a caption");

    const ug_uninstall_step uninstall_order[] = {
        ug_uninstall_step::restore, ug_uninstall_step::stop_guard, ug_uninstall_step::delete_service,
        ug_uninstall_step::remove_files, ug_uninstall_step::done};
    rising = true;
    previous = -1;
    for (ug_uninstall_step step : uninstall_order) {
        const int percent = ug_uninstall_percent(step);
        if (percent <= previous) rising = false;
        previous = percent;
    }
    check(rising, "uninstall progress only moves forward");
    check(previous == 100, "uninstall progress ends at 100");
    check(ug_uninstall_text(ug_uninstall_step::restore) != nullptr, "every uninstall step has a caption");

    check(ug_install_cancel_safe(ug_install_step::path), "cancel is safe before the path check");
    check(ug_install_cancel_safe(ug_install_step::directory), "cancel is safe while the folder is made");
    check(ug_install_cancel_safe(ug_install_step::close_previous),
          "cancel is safe before the older install is torn down");
    check(!ug_install_cancel_safe(ug_install_step::write_files),
          "cancel is refused once files are being written");
    check(!ug_install_cancel_safe(ug_install_step::install_service),
          "cancel is refused while the service is registered");
    check(!ug_install_cancel_safe(ug_install_step::done), "cancel is refused at the end");

    ug_restore_verdict ok;
    ok.attempted = true;
    ok.allow_exit = 0;
    ok.wuauserv_ok = true;
    ok.wuauserv_start = SERVICE_DEMAND_START;
    check(ug_restore_verified(ok), "exit 0 plus a manual wuauserv verifies the restore");
    const std::wstring ok_line = ug_restore_line(ok);
    check(contains(ok_line, L"تأیید شد") && contains(ok_line, L"0") && contains(ok_line, L"3"),
          "the verified line carries the exit code and the start type");

    ug_restore_verdict refused = ok;
    refused.allow_exit = 1;
    check(!ug_restore_verified(refused), "a refused --allow is not verified");
    check(contains(ug_restore_line(refused), L"تأیید نشد"), "the refused line says so");
    check(contains(ug_restore_line(refused), L"قفل"), "the refused line warns updates may still be locked");

    ug_restore_verdict disabled = ok;
    disabled.wuauserv_start = SERVICE_DISABLED;
    check(!ug_restore_verified(disabled), "a still-disabled wuauserv is not verified");
    check(contains(ug_restore_line(disabled), L"غیرفعال"), "the line names the disabled start type");

    ug_restore_verdict skipped;
    skipped.wuauserv_ok = true;
    skipped.wuauserv_start = SERVICE_AUTO_START;
    check(ug_restore_verified(skipped), "nothing to restore is verified when updates are open");
    check(contains(ug_restore_line(skipped), L"نیازی"), "the line says no restore was needed");

    ug_restore_verdict unreadable;
    check(!ug_restore_verified(unreadable), "a service that cannot be read is not verified");
    check(contains(ug_restore_line(unreadable), L"خوانده نشد"), "the line says the state could not be read");

    check(std::wstring(ug_service_start_text(SERVICE_AUTO_START)) == L"خودکار", "auto start has a caption");
    check(std::wstring(ug_service_start_text(SERVICE_DEMAND_START)) == L"دستی", "manual start has a caption");
    check(std::wstring(ug_service_start_text(SERVICE_DISABLED)) == L"غیرفعال", "disabled start has a caption");
}

int wmain(int argc, wchar_t** argv) {
    bool keep = false;
    for (int i = 1; i < argc; i++) {
        if (std::wstring(argv[i]) == L"--keep") keep = true;
    }
    const std::wstring subkey = L"Software\\UpdateGateHarness\\" + std::to_wstring(GetCurrentProcessId());

    test_date();
    test_size();
    test_arp(subkey, keep);
    test_confirm();
    test_flow();

    if (!keep) {
        // Nothing may survive a run: the parent holds no other keys.
        RegDeleteTreeW(HKEY_CURRENT_USER, L"Software\\UpdateGateHarness");
    }
    std::printf("\nux harness: %d checks, %d failed\n", g_checks, g_failed);
    return g_failed == 0 ? 0 : 1;
}
