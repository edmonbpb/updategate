// language: C++, file: setup.cpp, target: Windows 10/11 x64, MSVC
// UpdateGate installer: embeds the app, installs service + shortcut + uninstall entry.
#include "aclcheck.h"
#include "autostart.h"
#include "servicecfg.h"
#include "arp.h"
#include "confirm.h"
#include "setup_flow.h"
#include <windows.h>
#include <shellapi.h>
#include <windowsx.h>
#include <tlhelp32.h>
#include <shlobj.h>
#include <shlwapi.h>
#include <gdiplus.h>
#include <dwmapi.h>
#include <objbase.h>
#include "uiaccess.h"
#include <string>
#include <vector>
#include <functional>
#include <atomic>
#include <cstdio>
#include "version.h"

#pragma comment(lib, "user32.lib")
#pragma comment(lib, "advapi32.lib")
#pragma comment(lib, "shell32.lib")
#pragma comment(lib, "shlwapi.lib")
#pragma comment(lib, "ole32.lib")
#pragma comment(lib, "uuid.lib")
#pragma comment(lib, "gdiplus.lib")
#pragma comment(lib, "dwmapi.lib")

using namespace Gdiplus;

#define PAYLOAD_EXE 201
#define PAYLOAD_ICO 202
#define PAYLOAD_README 203

static std::wstring g_install_dir = L"C:\\Program Files\\UpdateGate";
static std::wstring app_version() {
    return std::to_wstring(APP_VER_MAJOR) + L"." + std::to_wstring(APP_VER_MINOR) + L"." +
           std::to_wstring(APP_VER_PATCH);
}
static const wchar_t* k_service = L"UpdateGateGuard";
static std::wstring app_path() { return g_install_dir + L"\\UpdateGate.exe"; }
static const wchar_t* k_uninstall_key = L"SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\UpdateGate";

static std::wstring module_path() {
    wchar_t path[MAX_PATH] = {};
    GetModuleFileNameW(nullptr, path, MAX_PATH);
    return path;
}

static bool read_resource(int id, std::string& out) {
    HRSRC res = FindResourceW(nullptr, MAKEINTRESOURCEW(id), RT_RCDATA);
    if (!res) return false;
    HGLOBAL mem = LoadResource(nullptr, res);
    if (!mem) return false;
    DWORD size = SizeofResource(nullptr, res);
    void* data = LockResource(mem);
    if (!data || !size) return false;
    out.assign(reinterpret_cast<char*>(data), size);
    return true;
}

static bool write_file(const std::wstring& path, const std::string& bytes) {
    HANDLE h = CreateFileW(path.c_str(), GENERIC_WRITE, 0, nullptr, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (h == INVALID_HANDLE_VALUE) return false;
    DWORD wrote = 0;
    bool ok = WriteFile(h, bytes.data(), (DWORD)bytes.size(), &wrote, nullptr) != FALSE;
    CloseHandle(h);
    return ok;
}

static bool service_exists() {
    SC_HANDLE scm = OpenSCManagerW(nullptr, nullptr, SC_MANAGER_CONNECT);
    if (!scm) return false;
    SC_HANDLE svc = OpenServiceW(scm, k_service, SERVICE_QUERY_STATUS);
    bool exists = svc != nullptr;
    if (svc) CloseServiceHandle(svc);
    CloseServiceHandle(scm);
    return exists;
}

static bool service_running() {
    SC_HANDLE scm = OpenSCManagerW(nullptr, nullptr, SC_MANAGER_CONNECT);
    if (!scm) return false;
    SC_HANDLE svc = OpenServiceW(scm, k_service, SERVICE_QUERY_STATUS);
    bool running = false;
    if (svc) {
        SERVICE_STATUS st = {};
        if (QueryServiceStatus(svc, &st)) running = st.dwCurrentState == SERVICE_RUNNING;
        CloseServiceHandle(svc);
    }
    CloseServiceHandle(scm);
    return running;
}

static bool installed() {
    return GetFileAttributesW(app_path().c_str()) != INVALID_FILE_ATTRIBUTES;
}

static bool query_service_start(const wchar_t* name, DWORD& start_type) {
    SC_HANDLE scm = OpenSCManagerW(nullptr, nullptr, SC_MANAGER_CONNECT);
    if (!scm) return false;
    SC_HANDLE svc = OpenServiceW(scm, name, SERVICE_QUERY_CONFIG);
    bool ok = false;
    if (svc) {
        DWORD bytes = 0;
        QueryServiceConfigW(svc, nullptr, 0, &bytes);
        std::vector<BYTE> raw(bytes + sizeof(QUERY_SERVICE_CONFIGW));
        auto* cfg = reinterpret_cast<QUERY_SERVICE_CONFIGW*>(raw.data());
        if (QueryServiceConfigW(svc, cfg, (DWORD)raw.size(), &bytes)) {
            start_type = cfg->dwStartType;
            ok = true;
        }
        CloseServiceHandle(svc);
    }
    CloseServiceHandle(scm);
    return ok;
}

static bool update_service_disabled(const wchar_t* name) {
    DWORD start = 0;
    return query_service_start(name, start) && start == SERVICE_DISABLED;
}

static bool updates_gated() {
    return update_service_disabled(L"wuauserv") || update_service_disabled(L"UsoSvc") ||
           update_service_disabled(L"WaaSMedicSvc");
}

static bool wait_service_running(int tries) {
    for (int i = 0; i < tries; i++) {
        if (service_running()) return true;
        Sleep(200);
    }
    return false;
}

// The guard service runs UpdateGate.exe as LocalSystem. A binary in a folder that
// a standard user can write to is a local privilege escalation, so the install
// folder (and every folder above it) must be Administrators-only.
static bool install_path_secure(const std::wstring& dir, std::wstring& why) {
    switch (ug_review_install_path(dir)) {
    case UG_PATH_OK:
        return true;
    case UG_PATH_USER_WRITABLE:
        why = L"پوشه‌ی نصب توسط کاربران عادی قابل نوشتن است. سرویس نگهبان با دسترسی SYSTEM از همین فایل اجرا می‌شود، "
              L"پس نصب در این پوشه امن نیست؛ Program Files را انتخاب کنید.";
        break;
    case UG_PATH_REPARSE_POINT:
        why = L"یکی از پوشه‌های مسیر نصب یک لینک است. نصب در این مسیر امن نیست؛ Program Files را انتخاب کنید.";
        break;
    case UG_PATH_UNREADABLE:
        why = L"خواندن دسترسی‌های پوشه‌ی نصب ممکن نشد. Program Files را انتخاب کنید.";
        break;
    default:
        why = L"مسیر نصب معتبر نیست.";
        break;
    }
    return false;
}

static bool create_shortcut() {
    wchar_t programs[MAX_PATH] = {};
    if (FAILED(SHGetFolderPathW(nullptr, CSIDL_COMMON_PROGRAMS, nullptr, 0, programs))) return false;
    std::wstring link = std::wstring(programs) + L"\\UpdateGate.lnk";

    IShellLinkW* shell = nullptr;
    if (FAILED(CoCreateInstance(CLSID_ShellLink, nullptr, CLSCTX_INPROC_SERVER, IID_IShellLinkW,
                                 reinterpret_cast<void**>(&shell)))) return false;
    shell->SetPath(app_path().c_str());
    shell->SetWorkingDirectory(g_install_dir.c_str());
    shell->SetDescription(L"UpdateGate - control Windows Update");
    shell->SetIconLocation(app_path().c_str(), 0);
    IPersistFile* file = nullptr;
    bool ok = false;
    if (SUCCEEDED(shell->QueryInterface(IID_IPersistFile, reinterpret_cast<void**>(&file)))) {
        ok = SUCCEEDED(file->Save(link.c_str(), TRUE));
        file->Release();
    }
    shell->Release();
    return ok;
}

static void remove_shortcut() {
    wchar_t programs[MAX_PATH] = {};
    if (FAILED(SHGetFolderPathW(nullptr, CSIDL_COMMON_PROGRAMS, nullptr, 0, programs))) return;
    std::wstring link = std::wstring(programs) + L"\\UpdateGate.lnk";
    DeleteFileW(link.c_str());
}

static void setup_log(const wchar_t* text) {
    // The SYSTEM service trusts this folder; it is created with the explicit
    // SYSTEM/Administrators-only DACL instead of the ProgramData default.
    ug_secure_data_dir(L"C:\\ProgramData\\UpdateGate");
    HANDLE h = CreateFileW(L"C:\\ProgramData\\UpdateGate\\setup.log", FILE_APPEND_DATA, FILE_SHARE_READ | FILE_SHARE_WRITE,
                            nullptr, OPEN_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (h == INVALID_HANDLE_VALUE) return;
    std::wstring line = std::wstring(text) + L" err=" + std::to_wstring(GetLastError()) + L"\r\n";
    DWORD wrote = 0;
    WriteFile(h, line.c_str(), (DWORD)(line.size() * sizeof(wchar_t)), &wrote, nullptr);
    CloseHandle(h);
}

static bool install_service() {
    std::wstring why;
    if (!install_path_secure(g_install_dir, why)) {
        setup_log(L"install: refused - service binary path is user-writable");
        return false;
    }
    SC_HANDLE scm = OpenSCManagerW(nullptr, nullptr, SC_MANAGER_ALL_ACCESS);
    if (!scm) { setup_log(L"open scm failed"); return false; }
    std::wstring bin = L"\"" + app_path() + L"\" --svc";
    bool ok = false;
    SC_HANDLE svc = CreateServiceW(scm, k_service, L"UpdateGate Update Guard", SERVICE_ALL_ACCESS,
                                   SERVICE_WIN32_OWN_PROCESS, SERVICE_AUTO_START, SERVICE_ERROR_NORMAL,
                                   bin.c_str(), nullptr, nullptr, nullptr, L"LocalSystem", nullptr);
    if (svc) {
        setup_log(L"service created");
        SERVICE_DESCRIPTIONW desc = {L"Keeps the Windows Update gate closed while UpdateGate is set to block."};
        ChangeServiceConfig2W(svc, SERVICE_CONFIG_DESCRIPTION, &desc);
        // One registration function for the installer and --install-guard: 1.1.0
        // registered the failure actions only from the app, so a silent install left
        // the guard without recovery actions until someone ran --install-guard.
        std::wstring recovery_why;
        const bool recovery = ug_set_service_recovery(svc) && ug_verify_service_recovery(svc, &recovery_why);
        if (!recovery) setup_log((L"register recovery actions failed: " + recovery_why).c_str());
        const bool started = StartServiceW(svc, 0, nullptr) != FALSE;
        if (!started) setup_log(L"start service failed");
        ok = started && recovery;
        CloseServiceHandle(svc);
    } else if (GetLastError() == ERROR_SERVICE_EXISTS) {
        setup_log(L"service exists");
        SC_HANDLE existing = OpenServiceW(scm, k_service, SERVICE_ALL_ACCESS);
        if (existing) {
            bool configured = ChangeServiceConfigW(existing, SERVICE_NO_CHANGE, SERVICE_AUTO_START,
                                                   SERVICE_NO_CHANGE, bin.c_str(), nullptr, nullptr,
                                                   nullptr, nullptr, nullptr, nullptr) != FALSE;
            if (!configured) setup_log(L"reconfigure service failed");
            std::wstring recovery_why;
            const bool recovery =
                ug_set_service_recovery(existing) && ug_verify_service_recovery(existing, &recovery_why);
            if (!recovery) setup_log((L"register recovery actions failed: " + recovery_why).c_str());
            if (StartServiceW(existing, 0, nullptr) != FALSE) ok = configured && recovery;
            else if (GetLastError() == ERROR_SERVICE_ALREADY_RUNNING) ok = configured && recovery;
            else setup_log(L"start existing service failed");
            CloseServiceHandle(existing);
        } else {
            setup_log(L"open existing service failed");
        }
    } else {
        setup_log(L"create service failed");
    }
    CloseServiceHandle(scm);
    if (ok && !wait_service_running(10)) {
        setup_log(L"service is not running after start");
        ok = false;
    }
    return ok;
}

// Stops the guard service through the SCM and waits for SERVICE_STOPPED. True when
// the service is not installed or is stopped.
static bool stop_service() {
    if (!service_running()) return true;
    SC_HANDLE scm = OpenSCManagerW(nullptr, nullptr, SC_MANAGER_CONNECT);
    if (!scm) return false;
    SC_HANDLE svc = OpenServiceW(scm, k_service, SERVICE_STOP | SERVICE_QUERY_STATUS);
    bool stopped = false;
    if (svc) {
        SERVICE_STATUS st = {};
        ControlService(svc, SERVICE_CONTROL_STOP, &st);
        for (int i = 0; i < 50; i++) {
            if (QueryServiceStatus(svc, &st) && st.dwCurrentState == SERVICE_STOPPED) break;
            Sleep(200);
        }
        stopped = QueryServiceStatus(svc, &st) && st.dwCurrentState == SERVICE_STOPPED;
        CloseServiceHandle(svc);
    }
    CloseServiceHandle(scm);
    return stopped;
}

static bool delete_service() {
    if (!service_exists()) return true;
    SC_HANDLE scm = OpenSCManagerW(nullptr, nullptr, SC_MANAGER_ALL_ACCESS);
    if (!scm) return false;
    SC_HANDLE svc = OpenServiceW(scm, k_service, DELETE | SERVICE_QUERY_STATUS);
    bool ok = false;
    if (svc) {
        ok = DeleteService(svc) != FALSE;
        CloseServiceHandle(svc);
    }
    CloseServiceHandle(scm);
    return ok;
}

// PID of the running guard service, 0 when it is not running.
static DWORD service_process_id() {
    SC_HANDLE scm = OpenSCManagerW(nullptr, nullptr, SC_MANAGER_CONNECT);
    if (!scm) return 0;
    SC_HANDLE svc = OpenServiceW(scm, k_service, SERVICE_QUERY_STATUS);
    DWORD pid = 0;
    if (svc) {
        SERVICE_STATUS_PROCESS info = {};
        DWORD bytes = 0;
        if (QueryServiceStatusEx(svc, SC_STATUS_PROCESS_INFO, reinterpret_cast<LPBYTE>(&info), sizeof(info), &bytes))
            pid = info.dwProcessId;
        CloseServiceHandle(svc);
    }
    CloseServiceHandle(scm);
    return pid;
}

// The Add/Remove Programs entry for the install that just happened. Everything is
// measured from the files on disk and read back afterwards; see arp.h for the
// 1.1.x defects this replaces. Returns false with a Persian line in `log` when the
// entry is not exactly what was intended.
static bool write_uninstall_entry(std::wstring& log) {
    const std::wstring uninstaller = g_install_dir + L"\\Uninstall.exe";
    ug_arp_values v;
    v.display_name = L"UpdateGate";
    v.publisher = L"UpdateGate";
    v.version = app_version();
    v.version_major = APP_VER_MAJOR;
    v.version_minor = APP_VER_MINOR;
    v.install_location = g_install_dir;
    v.display_icon = app_path() + L",0";
    v.install_date = ug_arp_date_now();
    ug_arp_estimated_kb({app_path(), g_install_dir + L"\\app.ico", g_install_dir + L"\\README.txt", uninstaller},
                        v.estimated_kb);
    if (GetFileAttributesW(uninstaller.c_str()) != INVALID_FILE_ATTRIBUTES) {
        v.uninstall_string = L"\"" + uninstaller + L"\" --uninstall";
    } else {
        // The uninstaller is a copy of this image; when that copy failed there is
        // nothing to run, so the entry must not name a file that does not exist.
        setup_log(L"arp: Uninstall.exe is missing, so the entry carries no remove command");
    }
    std::wstring why;
    if (!ug_arp_write(HKEY_LOCAL_MACHINE, k_uninstall_key, v, &why)) {
        setup_log(L"write uninstall entry failed");
        log += L"ثبت برنامه در فهرست «برنامه‌ها و ویژگی‌ها» ناموفق بود: " + why + L"\r\n";
        return false;
    }
    if (!ug_arp_verify(HKEY_LOCAL_MACHINE, k_uninstall_key, v, &why)) {
        setup_log(L"verify uninstall entry failed");
        log += L"فهرست «برنامه‌ها و ویژگی‌ها» بازخوانی و تأیید نشد: " + why + L"\r\n";
        return false;
    }
    return true;
}

static void remove_uninstall_entry() {
    RegDeleteKeyW(HKEY_LOCAL_MACHINE, k_uninstall_key);
}

static bool state_file_present(const wchar_t* leaf) {
    std::wstring path = std::wstring(L"C:\\ProgramData\\UpdateGate\\") + leaf;
    return GetFileAttributesW(path.c_str()) != INVALID_FILE_ATTRIBUTES;
}

// Frees updates before the files that can undo the lock are deleted. Fills the
// verdict with what was actually observed (the --allow exit code and the SCM start
// type of wuauserv), and publishes a creeping percentage while the child runs so
// the window can show a restore that takes a minute instead of freezing on it.
static const DWORD k_restore_timeout_ms = 120000;

static bool restore_updates(std::wstring& log, ug_restore_verdict& verdict,
                            const std::function<void(int)>& progress) {
    verdict = ug_restore_verdict();
    const bool needed = state_file_present(L"state.ini") || state_file_present(L"snapshot.ini") ||
                        state_file_present(L"snapshot.bak") || updates_gated();
    if (!needed) {
        verdict.wuauserv_ok = query_service_start(L"wuauserv", verdict.wuauserv_start);
        return true;
    }
    verdict.attempted = true;
    std::wstring cmd = L"\"" + app_path() + L"\" --allow";
    STARTUPINFOW si = {sizeof(si)};
    PROCESS_INFORMATION pi = {};
    std::wstring copy = cmd;
    BOOL started = CreateProcessW(nullptr, copy.data(), nullptr, nullptr, FALSE, CREATE_NO_WINDOW,
                                  nullptr, g_install_dir.c_str(), &si, &pi);
    if (!started) {
        setup_log(L"restore: create process failed");
        log += L"اجرای مسیر آزادسازی آپدیت‌ها ناموفق بود.\r\n";
        return false;
    }
    // The handshake budget is 30 s and a full restore has been measured at over a
    // minute, so wait in slices: the window stays responsive and the progress bar
    // keeps moving instead of jumping from 5% to 40% when the child exits.
    DWORD wait = WAIT_TIMEOUT;
    DWORD waited = 0;
    while (waited < k_restore_timeout_ms) {
        wait = WaitForSingleObject(pi.hProcess, 1000);
        if (wait != WAIT_TIMEOUT) break;
        waited += 1000;
        if (progress) {
            int pct = 8 + static_cast<int>(waited / 4000);
            if (pct > 35) pct = 35;
            progress(pct);
        }
    }
    DWORD code = 1;
    if (wait == WAIT_OBJECT_0) GetExitCodeProcess(pi.hProcess, &code);
    else TerminateProcess(pi.hProcess, 1);
    CloseHandle(pi.hProcess);
    CloseHandle(pi.hThread);
    verdict.allow_exit = code;
    verdict.wuauserv_ok = query_service_start(L"wuauserv", verdict.wuauserv_start);
    if (wait != WAIT_OBJECT_0 || code != 0) {
        setup_log(L"restore: --allow reported failure");
        log += L"آزادسازی آپدیت‌ها ناموفق بود؛ فایل‌ها حذف نشدند تا بتوانید خطا را بررسی کنید.\r\n";
        return false;
    }
    if (!verdict.wuauserv_ok || verdict.wuauserv_start == SERVICE_DISABLED) {
        setup_log(L"restore: wuauserv is still disabled");
        log += L"سرویس Windows Update هنوز غیرفعال است؛ برای جلوگیری از قفل‌شدن دائمی، فایل‌ها حذف نشدند.\r\n";
        return false;
    }
    return true;
}

// Ends the tray/GUI copy in the interactive session. The service runs the same
// image in session 0; it is stopped through the SCM by stop_service() first and is
// never terminated here, because killing a service process behind the SCM's back
// leaves the service in a state only a reboot clears.
static void kill_running_app() {
    const DWORD service_pid = service_process_id();
    const DWORD self_pid = GetCurrentProcessId();
    HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
    if (snap == INVALID_HANDLE_VALUE) return;
    PROCESSENTRY32W pe = {};
    pe.dwSize = sizeof(pe);
    if (Process32FirstW(snap, &pe)) {
        do {
            if (_wcsicmp(pe.szExeFile, L"UpdateGate.exe") != 0) continue;
            if (pe.th32ProcessID == self_pid || (service_pid != 0 && pe.th32ProcessID == service_pid)) continue;
            DWORD session = 0;
            if (!ProcessIdToSessionId(pe.th32ProcessID, &session) || session == 0) continue;
            HANDLE proc = OpenProcess(PROCESS_TERMINATE, FALSE, pe.th32ProcessID);
            if (!proc) continue;
            TerminateProcess(proc, 0);
            CloseHandle(proc);
        } while (Process32NextW(snap, &pe));
    }
    CloseHandle(snap);
}

// Per-account HKCU\...\Run entry, written from the installer so "run at login"
// works out of the box and can still be toggled in the app later. The elevated
// installer writes the hive of the account that launched it.
static bool set_autostart(bool enabled, std::wstring& why) {
    DWORD error = 0;
    const bool ok = enabled
        ? ug_autostart::write(HKEY_CURRENT_USER, ug_autostart::k_run_key, ug_autostart::k_run_value,
                              ug_autostart::command_for(app_path()), &error)
        : ug_autostart::remove(HKEY_CURRENT_USER, ug_autostart::k_run_key, ug_autostart::k_run_value, &error);
    if (!ok) why = L"registry error " + std::to_wstring(error);
    return ok;
}

// Runs the install steps. `progress` is called at every step boundary (the window
// posts it to the UI thread), `cancelled_by_user` is polled at the same boundaries,
// and `cancelled` comes back true when a request was honoured. Nothing here touches
// the window: it runs on the worker thread, which is what keeps the installer
// responsive and makes Cancel possible at all.
static bool do_install_steps(bool want_service, bool want_shortcut, bool want_login,
                             const std::function<void(ug_install_step)>& progress,
                             const std::function<bool()>& cancelled_by_user, std::wstring& log, bool& cancelled) {
    cancelled = false;
    bool created_dir = false;
    auto abort_if_cancelled = [&]() {
        // Only reaches here before write_files, so the install folder holds nothing
        // this run wrote; removing it leaves the machine as it was.
        if (created_dir) RemoveDirectoryW(g_install_dir.c_str());
        log += L"نصب لغو شد؛ هیچ تغییری روی سیستم اعمال نشد.\r\n";
        setup_log(L"install: cancelled at a step boundary");
        return false;
    };
    auto boundary = [&](ug_install_step step) {
        if (progress) progress(step);
        if (ug_install_cancel_safe(step) && cancelled_by_user && cancelled_by_user()) {
            cancelled = true;
            return false;
        }
        return true;
    };

    setup_log(L"install: begin");
    if (!boundary(ug_install_step::path)) return abort_if_cancelled();
    {
        std::wstring why;
        if (!install_path_secure(g_install_dir, why)) {
            setup_log(L"install: refused - install path is user-writable");
            log += why + L"\r\n";
            return false;
        }
    }
    if (!boundary(ug_install_step::directory)) return abort_if_cancelled();
    if (CreateDirectoryW(g_install_dir.c_str(), nullptr)) created_dir = true;
    else if (GetLastError() != ERROR_ALREADY_EXISTS) {
        log += L"ساخت پوشه‌ی نصب ناموفق بود.\r\n";
        return false;
    }
    if (!boundary(ug_install_step::close_previous)) return abort_if_cancelled();
    stop_service();
    kill_running_app();
    Sleep(300);
    delete_service();
    setup_log(L"install: service removed, app stopped");
    if (!boundary(ug_install_step::write_files)) return abort_if_cancelled();
    std::string exe, ico, readme;
    if (!read_resource(PAYLOAD_EXE, exe)) { setup_log(L"install: payload exe missing"); log += L"فایل برنامه داخل نصب‌کننده پیدا نشد.\r\n"; return false; }
    if (!write_file(app_path(), exe)) {
        log += L"نوشتن UpdateGate.exe ناموفق بود.\r\n";
        return false;
    }
    if (read_resource(PAYLOAD_ICO, ico)) write_file(g_install_dir + L"\\app.ico", ico);
    if (read_resource(PAYLOAD_README, readme)) write_file(g_install_dir + L"\\README.txt", readme);
    std::string self;
    {
        HANDLE h = CreateFileW(module_path().c_str(), GENERIC_READ, FILE_SHARE_READ, nullptr, OPEN_EXISTING, 0, nullptr);
        if (h != INVALID_HANDLE_VALUE) {
            char buf[65536];
            DWORD got = 0;
            while (ReadFile(h, buf, sizeof(buf), &got, nullptr) && got) self.append(buf, got);
            CloseHandle(h);
        }
    }
    if (!self.empty()) write_file(g_install_dir + L"\\Uninstall.exe", self);
    bool ok = true;
    if (want_service) {
        if (!boundary(ug_install_step::install_service)) return abort_if_cancelled();
        if (!install_service()) {
            setup_log(L"install: service step failed");
            log += L"ثبت سرویس نگهبان ناموفق بود.\r\n";
            ok = false;
        }
    }
    if (want_shortcut) {
        if (!boundary(ug_install_step::shortcut)) return abort_if_cancelled();
        if (!create_shortcut()) {
            setup_log(L"install: shortcut step failed");
            log += L"ساخت شورتکات منوی استارت ناموفق بود.\r\n";
            ok = false;
        }
    }
    if (!boundary(ug_install_step::login)) return abort_if_cancelled();
    if (want_login) {
        std::wstring why;
        if (!set_autostart(true, why)) {
            setup_log(L"install: run-at-login step failed");
            log += L"ثبت «اجرا در ورود به ویندوز» ناموفق بود.\r\n";
            ok = false;
        }
    } else {
        std::wstring why;
        set_autostart(false, why);
    }
    if (!boundary(ug_install_step::arp)) return abort_if_cancelled();
    if (!write_uninstall_entry(log)) ok = false;
    boundary(ug_install_step::done);
    return ok;
}

static bool do_install(std::wstring& log) {
    bool cancelled = false;
    return do_install_steps(true, true, true, nullptr, nullptr, log, cancelled);
}

static bool do_uninstall(std::wstring& log, ug_restore_verdict& verdict,
                         const std::function<void(ug_uninstall_step, int)>& progress) {
    auto report = [&](ug_uninstall_step step, int percent) {
        if (progress) progress(step, percent);
    };
    report(ug_uninstall_step::restore, ug_uninstall_percent(ug_uninstall_step::restore));
    if (!restore_updates(log, verdict, [&](int percent) { report(ug_uninstall_step::restore, percent); })) {
        setup_log(L"uninstall: aborted before removing files");
        return false;
    }
    report(ug_uninstall_step::stop_guard, ug_uninstall_percent(ug_uninstall_step::stop_guard));
    stop_service();
    kill_running_app();
    Sleep(200);
    report(ug_uninstall_step::delete_service, ug_uninstall_percent(ug_uninstall_step::delete_service));
    if (!delete_service()) {
        log += L"سرویس نگهبان پاک نشد؛ فایل‌ها حذف نشدند تا بتوانید دوباره تلاش کنید.\r\n";
        setup_log(L"uninstall: service delete failed, files kept");
        return false;
    }
    report(ug_uninstall_step::remove_files, ug_uninstall_percent(ug_uninstall_step::remove_files));
    remove_shortcut();
    {
        std::wstring why;
        set_autostart(false, why);
    }
    remove_uninstall_entry();
    std::wstring uninstaller = g_install_dir + L"\\Uninstall.exe";
    DeleteFileW((g_install_dir + L"\\UpdateGate.exe").c_str());
    DeleteFileW((g_install_dir + L"\\app.ico").c_str());
    DeleteFileW((g_install_dir + L"\\README.txt").c_str());
    std::wstring cleanup = L"cmd.exe /c ping -n 3 127.0.0.1 >nul & del /f /q \"" + uninstaller +
                           L"\" & rmdir \"" + g_install_dir + L"\" & rmdir /s /q \"C:\\ProgramData\\UpdateGate\"";
    STARTUPINFOW si = {sizeof(si)};
    si.dwFlags = STARTF_USESHOWWINDOW;
    si.wShowWindow = SW_HIDE;
    PROCESS_INFORMATION pi = {};
    std::wstring copy = cleanup;
    if (CreateProcessW(nullptr, copy.data(), nullptr, nullptr, FALSE, CREATE_NO_WINDOW, nullptr, nullptr, &si, &pi)) {
        CloseHandle(pi.hProcess);
        CloseHandle(pi.hThread);
    }
    report(ug_uninstall_step::done, ug_uninstall_percent(ug_uninstall_step::done));
    setup_log(L"uninstall: complete");
    log += L"UpdateGate حذف شد و آپدیت‌ها آزاد شدند.\r\n";
    return true;
}

// ---------------------------------------------------------------- UI

static HWND g_hwnd = nullptr;
static std::wstring g_step;
static std::wstring g_note;
static int g_page = 0;
static int g_percent = 0;
static int g_hover = -1;
static int g_focus = 0;         // id of the keyboard focus target
static bool g_has_focus = false;
static std::vector<int> g_focus_order;
static bool g_ok = true;
static bool g_removing = false;
static bool opt_shortcut = true;
static bool opt_service = true;
static bool opt_run = true;
static bool opt_login = true;
static float g_scale = 1.0f;

enum class outcome { ok, failed, cancelled };

// The install or removal runs on a worker thread and talks to the window through
// these two messages, so nothing below is touched from the worker after it posts.
#define WM_SETUP_PROGRESS (WM_APP + 1)
#define WM_SETUP_DONE (WM_APP + 2)

struct setup_job {
    bool removing = false;
    bool want_service = true;
    bool want_shortcut = true;
    bool want_login = true;
    bool ok = false;
    bool cancelled = false;
    std::wstring log;
    ug_restore_verdict verdict;
};

static setup_job g_job;
static outcome g_outcome = outcome::ok;
static ug_restore_verdict g_verdict;
static ug_confirmer g_confirmer;
static std::atomic<bool> g_cancel_requested{false};
static bool g_busy = false;
static HANDLE g_thread = nullptr;
static ug_install_step g_install_phase = ug_install_step::path;

static const Color k_bg(0x0B, 0x0D, 0x10);
static const Color k_card(0x12, 0x16, 0x1C);
static const Color k_card_alt(0x17, 0x1C, 0x24);
static const Color k_border(0x24, 0x2A, 0x34);
static const Color k_text(0xE7, 0xEB, 0xF1);
static const Color k_sub(0x8C, 0x95, 0xA4);
static const Color k_green(0x2B, 0xD5, 0x76);
static const Color k_red(0xE5, 0x48, 0x4D);
static const Color k_amber(0xF2, 0xA6, 0x3B);
static const Color k_dim(0x6C, 0x76, 0x86);

enum { PAGE_WELCOME, PAGE_PATH, PAGE_OPTIONS, PAGE_BUSY, PAGE_DONE };
enum {
    ID_NONE, ID_NEXT, ID_CANCEL, ID_BROWSE, ID_REMOVE, ID_FINISH,
    ID_CHK_SHORTCUT, ID_CHK_SERVICE, ID_CHK_RUN, ID_CHK_LOGIN
};

static float S(float v) { return v * g_scale; }
static RectF R(float x, float y, float w, float h) { return RectF(S(x), S(y), S(w), S(h)); }

static void round_rect(GraphicsPath& p, const RectF& r, float radius) {
    float d = radius * 2;
    p.AddArc(r.X, r.Y, d, d, 180.0f, 90.0f);
    p.AddArc(r.GetRight() - d, r.Y, d, d, 270.0f, 90.0f);
    p.AddArc(r.GetRight() - d, r.GetBottom() - d, d, d, 0.0f, 90.0f);
    p.AddArc(r.X, r.GetBottom() - d, d, d, 90.0f, 90.0f);
    p.CloseFigure();
}

static void fill_round(Graphics& g, const RectF& r, float radius, const Color& fill, const Color& border) {
    GraphicsPath p;
    round_rect(p, r, radius);
    SolidBrush b(fill);
    g.FillPath(&b, &p);
    if (border.GetA() > 0) {
        Pen pen(border, 1.0f);
        g.DrawPath(&pen, &p);
    }
}

static void label(Graphics& g, const std::wstring& text, const RectF& r, float size, const Color& color,
                  bool bold = false, bool rtl = false, StringAlignment align = StringAlignmentNear) {
    FontFamily family(L"Segoe UI");
    Font font(&family, size * g_scale, bold ? FontStyleBold : FontStyleRegular, UnitPixel);
    StringFormat fmt;
    fmt.SetAlignment(align);
    if (rtl) fmt.SetFormatFlags(StringFormatFlagsDirectionRightToLeft);
    SolidBrush brush(color);
    g.DrawString(text.c_str(), (INT)text.size(), &font, r, &fmt, &brush);
}

static const float k_min_w = 560;   // logical px: the Persian description still wraps inside its card
static const float k_min_h = 448;   // logical px: header, card and the action row

static float pad_for(float w) { return w < 600 ? 20.0f : 24.0f; }

struct geometry {
    RectF card, next, cancel, browse, chk[4];
};

// Logical (96-DPI) pixels. The card stretches with the window, the action row
// stays at the bottom and every other control keeps its distance to the card's
// right edge, so the wizard fills a bigger window instead of leaving it blank.
static geometry layout(float w, float h) {
    float pad = pad_for(w);
    geometry geo;
    float card_h = h - 78 - 96;
    if (card_h < 272) card_h = 272;
    geo.card = RectF(pad, 78, w - pad * 2, card_h);
    geo.next = RectF(pad, h - 70, 150, 44);
    geo.cancel = RectF(pad + 150 + 12, h - 70, 150, 44);
    geo.browse = RectF(pad + geo.card.Width - 160, 196 + 9, 150, 36);
    for (int i = 0; i < 4; i++)
        geo.chk[i] = RectF(pad + geo.card.Width - 44, 172.0f + (float)i * 46.0f, 22, 22);
    return geo;
}

static float inner_x(const geometry& geo) { return geo.card.X + 22; }
static float inner_w(const geometry& geo) { return geo.card.Width - 44; }

static RectF row_rect(const geometry& geo, int i) {
    return RectF(inner_x(geo), geo.chk[i].Y - 6, inner_w(geo), 34);
}

enum ui_intent {
    intent_none,
    intent_advance,
    intent_cancel,
    intent_browse,
    intent_remove,
    intent_finish,
    intent_toggle,
};

// The primary action is page-dependent: remove on an installed welcome page,
// install on the options page, finish on the last page.
static int primary_id(int page, bool installed_now) {
    if (page == PAGE_WELCOME) return installed_now ? ID_REMOVE : ID_NEXT;
    if (page == PAGE_DONE) return ID_FINISH;
    return ID_NEXT;
}

// Tab/arrow order in reading order: controls inside the card first, then the
// action row. A busy page has no target, so keys are ignored until it ends.
static std::vector<int> focus_ids(int page, bool installed_now) {
    std::vector<int> ids;
    if (page == PAGE_BUSY) return ids;
    if (page == PAGE_PATH) ids.push_back(ID_BROWSE);
    if (page == PAGE_OPTIONS) {
        ids.push_back(ID_CHK_SHORTCUT);
        ids.push_back(ID_CHK_SERVICE);
        ids.push_back(ID_CHK_RUN);
        ids.push_back(ID_CHK_LOGIN);
    }
    ids.push_back(primary_id(page, installed_now));
    if (page != PAGE_DONE) ids.push_back(ID_CANCEL);
    return ids;
}

// Wraps around the page's order; an id that is not on the page starts at the
// first target going forward and at the last one going backward.
static int focus_move(const std::vector<int>& order, int id, int delta) {
    if (order.empty()) return ID_NONE;
    int at = -1;
    for (size_t i = 0; i < order.size(); i++)
        if (order[i] == id) at = (int)i;
    if (at < 0) return delta >= 0 ? order.front() : order.back();
    int n = (int)order.size();
    int next = (at + delta) % n;
    if (next < 0) next += n;
    return order[next];
}

enum ui_event {
    event_none = 0,
    event_activate,
    event_dismiss,
};

struct key_result {
    int focus;
    ui_event event;
};

// The wizard's keyboard state machine, pure over the page's focus order.
// Escape dismisses the wizard except while an installation runs, mirroring
// the close button which is ignored on the busy page.
static key_result key_handle(const std::vector<int>& order, int focus, UINT vk, bool shift, bool repeat,
                             int page) {
    key_result r = {focus, event_none};
    switch (vk) {
    case VK_TAB: r.focus = focus_move(order, focus, shift ? -1 : 1); break;
    case VK_LEFT:
    case VK_UP: r.focus = focus_move(order, focus, -1); break;
    case VK_RIGHT:
    case VK_DOWN: r.focus = focus_move(order, focus, 1); break;
    case VK_HOME: r.focus = order.empty() ? ID_NONE : order.front(); break;
    case VK_END: r.focus = order.empty() ? ID_NONE : order.back(); break;
    case VK_RETURN:
    case VK_SPACE:
        if (!repeat && focus != ID_NONE && page != PAGE_BUSY) r.event = event_activate;
        break;
    case VK_ESCAPE:
        if (page != PAGE_BUSY) r.event = event_dismiss;
        break;
    default: break;
    }
    return r;
}

static ui_intent intent_of(int id) {
    switch (id) {
    case ID_NEXT: return intent_advance;
    case ID_CANCEL: return intent_cancel;
    case ID_BROWSE: return intent_browse;
    case ID_REMOVE: return intent_remove;
    case ID_FINISH: return intent_finish;
    case ID_CHK_SHORTCUT:
    case ID_CHK_SERVICE:
    case ID_CHK_RUN: return intent_toggle;
    default: return intent_none;
    }
}

// Pure page transition for the navigation intents. Advancing from the options
// page is the installation itself; run_install() moves the page to BUSY/DONE.
static int page_after(int page, ui_intent intent) {
    if (intent == intent_advance) {
        if (page == PAGE_WELCOME) return PAGE_PATH;
        if (page == PAGE_PATH) return PAGE_OPTIONS;
    }
    return page;
}

static const wchar_t* control_name(int page, int id) {
    switch (id) {
    case ID_NEXT: return page == PAGE_OPTIONS ? L"نصب" : L"بعدی";
    case ID_CANCEL: return L"انصراف";
    case ID_BROWSE: return L"تغییر پوشه‌ی نصب";
    case ID_REMOVE: return L"حذف نصب";
    case ID_FINISH: return L"پایان";
    case ID_CHK_SHORTCUT: return L"ساخت شورتکات در منوی استارت";
    case ID_CHK_SERVICE: return L"نصب سرویس نگهبان برای محافظت دائمی";
    case ID_CHK_RUN: return L"اجرای برنامه بعد از نصب";
    case ID_CHK_LOGIN: return L"اجرا در ورود به ویندوز (در سینی)";
    default: return L"";
    }
}

static void focus_ring(Graphics& g, const RectF& r) {
    float inset = 3.0f * g_scale;
    RectF ring(r.X - inset, r.Y - inset, r.Width + inset * 2, r.Height + inset * 2);
    GraphicsPath path;
    round_rect(path, ring, 13 * g_scale);
    Pen pen(Color(0x4C, 0x8D, 0xF6), 2.0f * g_scale);
    g.DrawPath(&pen, &path);
}

static void draw_checkbox(Graphics& g, const RectF& r, bool on) {
    fill_round(g, r, 6 * g_scale, on ? k_green : k_card_alt, on ? Color(0, 0, 0, 0) : k_border);
    if (on) {
        Pen pen(Color(255, 255, 255), 2.0f * g_scale);
        pen.SetStartCap(LineCapRound);
        pen.SetEndCap(LineCapRound);
        PointF pts[3] = {PointF(r.X + r.Width * 0.24f, r.Y + r.Height * 0.52f),
                         PointF(r.X + r.Width * 0.43f, r.Y + r.Height * 0.70f),
                         PointF(r.X + r.Width * 0.76f, r.Y + r.Height * 0.30f)};
        g.DrawLines(&pen, pts, 3);
    }
}

static void draw_button(Graphics& g, const RectF& r, const std::wstring& text, const Color& fill,
                        const Color& text_color, bool ghost) {
    fill_round(g, r, 10 * g_scale, ghost ? k_card_alt : fill, ghost ? k_border : Color(0, 0, 0, 0));
    label(g, text, RectF(r.X, r.Y + S(11), r.Width, S(24)), 13.5f, ghost ? k_text : text_color, true, true,
          StringAlignmentCenter);
}

// Cancel is offered only while it can actually be honoured: before the step that
// tears down an older install. Once the worker publishes a later step the button is
// withdrawn and the window says why, instead of accepting a click that cannot work.
static bool busy_cancel_possible() {
    if (!g_busy || g_job.removing) return false;
    if (g_cancel_requested.load()) return false;
    return ug_install_cancel_safe(g_install_phase);
}

static bool confirming_now() { return g_confirmer.armed != ug_confirm_action::none; }

// paint_dc takes a device context and the logical size, so the wizard can be drawn
// off screen by a harness without a window.
static void paint_dc(HDC dc, float w, float h) {
    Graphics g(dc);
    g.SetSmoothingMode(SmoothingModeAntiAlias);
    g.SetTextRenderingHint(TextRenderingHintClearTypeGridFit);
    geometry geo = layout(w, h);
    g.Clear(k_bg);

    label(g, L"UpdateGate", R(24, 14, 320, 34), 22, k_text, true);
    label(g, L"نصب‌کننده‌ی برنامه", R(geo.card.X, 46, geo.card.Width, 18), 12, k_sub, false, true,
          StringAlignmentFar);
    if (g_page <= PAGE_OPTIONS) {
        wchar_t counter[64];
        wsprintfW(counter, L"مرحله %d از 3", g_page + 1);
        label(g, counter, R(geo.card.X + geo.card.Width - 200, 18, 200, 20), 11, k_dim, false, true,
              StringAlignmentFar);
    }

    RectF card = R(geo.card.X, geo.card.Y, geo.card.Width, geo.card.Height);
    fill_round(g, card, 12 * g_scale, k_card, k_border);

    float x = inner_x(geo), cw = inner_w(geo);
    const bool confirming = confirming_now();
    if (g_page == PAGE_WELCOME) {
        if (installed()) {
            if (confirming) {
                // The consequences and the way back replace the welcome text for as
                // long as the red button is armed.
                label(g, ug_confirm_title(g_confirmer.armed), R(x, 96, cw, 46), 15, k_amber, true, true,
                      StringAlignmentFar);
                label(g, ug_confirm_body(g_confirmer.armed) + L"\n" + ug_confirm_undo(g_confirmer.armed),
                      R(x, 148, cw, 120), 12, k_text, false, true, StringAlignmentFar);
            } else {
                label(g, L"UpdateGate از قبل نصب شده است", R(x, 100, cw, 34), 19, k_text, true, true, StringAlignmentFar);
                label(g, L"اگر می‌خواهید پاکش کنید، دکمه‌ی قرمز را بزنید. با حذف نصب، آپدیت‌های ویندوز آزاد می‌شوند و سرویس نگهبان پاک می‌شود.",
                      R(x, 146, cw, 54), 12.5f, k_sub, false, true, StringAlignmentFar);
                label(g, L"مسیر نصب فعلی", R(x, 212, cw, 18), 11, k_dim, false, true, StringAlignmentFar);
                label(g, g_install_dir, R(x, 238, cw, 20), 12, k_sub, false, false, StringAlignmentFar);
            }
        } else {
            label(g, L"به UpdateGate خوش آمدید", R(x, 100, cw, 34), 20, k_text, true, true, StringAlignmentFar);
            label(g, L"این نصب‌کننده برنامه را روی این سیستم نصب می‌کند. بعد از نصب با یک دکمه می‌توانید آپدیت‌های ویندوز را قفل یا آزاد کنید و یک سرویس نگهبان هم اجازه نمی‌دهد ویندوز قفل را بشکند.",
                  R(x, 144, cw, 86), 12.5f, k_sub, false, true, StringAlignmentFar);
            label(g, L"نسخه " + app_version(), R(x, 240, cw, 18), 11, k_dim, false, true, StringAlignmentFar);
            label(g, L"فضای لازم: حدود 0.5 مگابایت", R(x, 262, cw, 18), 11, k_dim, false, true, StringAlignmentFar);
            label(g, L"مسیر نصب: " + g_install_dir, R(x, 284, cw, 18), 11, k_dim, false, false, StringAlignmentFar);
        }
    } else if (g_page == PAGE_PATH) {
        label(g, L"پوشه‌ی نصب", R(x, 100, cw, 30), 17, k_text, true, true, StringAlignmentFar);
        label(g, L"اگر جای دیگری می‌خواهید، با دکمه‌ی «تغییر» پوشه را انتخاب کنید. برنامه داخل زیرپوشه‌ای به نام UpdateGate نصب می‌شود.",
              R(x, 136, cw, 44), 12.5f, k_sub, false, true, StringAlignmentFar);
        RectF box = R(x, 196, cw, 54);
        fill_round(g, box, 10 * g_scale, k_card_alt, k_border);
        label(g, g_install_dir, RectF(box.X + S(14), box.Y + S(17), box.Width - S(190), S(22)), 12, k_text, false,
              false, StringAlignmentNear);
        label(g, L"حدود 0.5 مگابایت فضا لازم است.", R(x, 262, cw, 18), 11, k_dim, false, true, StringAlignmentFar);
    } else if (g_page == PAGE_OPTIONS) {
        label(g, L"گزینه‌های نصب", R(x, 100, cw, 30), 17, k_text, true, true, StringAlignmentFar);
        const wchar_t* rows[4] = {L"ساخت شورتکات در منوی استارت", L"نصب سرویس نگهبان برای محافظت دائمی",
                                  L"اجرای برنامه بعد از نصب", L"اجرا در ورود به ویندوز (در سینی)"};
        bool vals[4] = {opt_shortcut, opt_service, opt_run, opt_login};
        for (int i = 0; i < 4; i++) {
            RectF c = geo.chk[i];
            draw_checkbox(g, R(c.X, c.Y, c.Width, c.Height), vals[i]);
            if (g_has_focus && g_focus == ID_CHK_SHORTCUT + i) focus_ring(g, R(c.X, c.Y, c.Width, c.Height));
            label(g, rows[i], R(x, c.Y - 1, cw - 34, 26), 13, k_text, false, true, StringAlignmentFar);
        }
    } else if (g_page == PAGE_BUSY) {
        label(g, g_step, R(x, 120, cw, 30), 16, k_text, true, true, StringAlignmentFar);
        RectF bar = R(x, 196, cw, 10);
        fill_round(g, bar, 5 * g_scale, k_card_alt, Color(0, 0, 0, 0));
        if (g_percent > 0) {
            float pw = cw * (float)g_percent / 100.0f;
            fill_round(g, R(x, 196, pw < 10 ? 10 : pw, 10), 5 * g_scale, k_green, Color(0, 0, 0, 0));
        }
        wchar_t pct[32];
        wsprintfW(pct, L"%d%%", g_percent);
        label(g, pct, R(x, 216, cw, 20), 11, k_sub, false, true, StringAlignmentFar);
        if (g_job.removing) {
            label(g, L"حذف نصب یک مرحله‌ی واحد است و لغو ندارد؛ نتیجه‌ی تأییدشده در پایان نشان داده می‌شود.",
                  R(x, 240, cw, 44), 11.5f, k_dim, false, true, StringAlignmentFar);
        } else if (g_cancel_requested.load()) {
            label(g, L"در حال لغو…", R(x, 240, cw, 20), 11.5f, k_dim, false, true, StringAlignmentFar);
        } else if (busy_cancel_possible()) {
            label(g, L"لغو تا پیش از نوشتن فایل‌ها امن است.", R(x, 240, cw, 20), 11.5f, k_dim, false, true,
                  StringAlignmentFar);
        } else {
            label(g, L"لغو دیگر ممکن نیست: نسخه‌ی قبلی پاک شده و باید این نصب کامل شود.",
                  R(x, 240, cw, 44), 11.5f, k_dim, false, true, StringAlignmentFar);
        }
    } else {
        if (g_removing) {
            if (g_outcome == outcome::ok) {
                label(g, L"حذف کامل شد", R(x, 104, cw, 34), 20, k_green, true, true, StringAlignmentFar);
                label(g, L"آپدیت‌های ویندوز آزاد شدند و سرویس نگهبان پاک شد.", R(x, 146, cw, 44), 12.5f, k_sub,
                      false, true, StringAlignmentFar);
            } else {
                label(g, L"حذف کامل نشد", R(x, 104, cw, 34), 20, k_red, true, true, StringAlignmentFar);
                label(g, L"آپدیت‌ها آزاد نشدند؛ فایل‌ها حذف نشدند تا بتوانید خطا را برطرف و دوباره تلاش کنید.",
                      R(x, 146, cw, 44), 12.5f, k_sub, false, true, StringAlignmentFar);
            }
            // The verified outcome, not a sentence somebody typed: the exit code of
            // the --allow that ran and the start type the SCM holds afterwards.
            const bool verified = ug_restore_verified(g_verdict);
            label(g, ug_restore_line(g_verdict), R(x, 186, cw, 36), 11, verified ? k_green : k_amber, false, true,
                  StringAlignmentFar);
        } else if (g_outcome == outcome::cancelled) {
            label(g, L"نصب لغو شد", R(x, 104, cw, 34), 20, k_amber, true, true, StringAlignmentFar);
            label(g, L"هیچ تغییری روی سیستم اعمال نشد. هر وقت خواستید دوباره همین نصب‌کننده را اجرا کنید.",
                  R(x, 146, cw, 44), 12.5f, k_sub, false, true, StringAlignmentFar);
        } else if (g_outcome == outcome::ok) {
            label(g, L"نصب کامل شد", R(x, 104, cw, 34), 20, k_green, true, true, StringAlignmentFar);
            label(g, L"UpdateGate نصب شد و از منوی استارت هم اجرا می‌شود.", R(x, 146, cw, 44), 12.5f, k_sub,
                  false, true, StringAlignmentFar);
            label(g, g_install_dir, R(x, 174, cw, 20), 11.5f, k_dim, false, false, StringAlignmentFar);
            if (opt_service)
                label(g, L"سرویس نگهبان فعال است و قفل را نگه می‌دارد.", R(x, 200, cw, 20), 11.5f, k_dim,
                      false, true, StringAlignmentFar);
        } else {
            label(g, L"نصب کامل نشد", R(x, 104, cw, 34), 20, k_red, true, true, StringAlignmentFar);
            label(g, L"برخی مراحل نصب ناموفق بود. جزئیات زیر را ببینید و دوباره تلاش کنید.",
                  R(x, 146, cw, 44), 12.5f, k_sub, false, true, StringAlignmentFar);
        }
        if (g_outcome == outcome::failed && !g_note.empty()) {
            std::wstring note = g_note;
            while (!note.empty() && (note.back() == L'\r' || note.back() == L'\n')) note.pop_back();
            label(g, note, R(x, 226, cw, 76), 11, k_red, false, true, StringAlignmentFar);
        }
    }

    float bw = 150, bh = 44;
    if (g_page != PAGE_BUSY) {
        std::wstring primary_text = L"بعدی";
        Color primary_fill = k_green;
        if (g_page == PAGE_WELCOME && installed()) {
            primary_text = confirming ? ug_confirm_armed_label(g_confirmer.armed) : L"حذف نصب";
            primary_fill = k_red;
        }
        if (g_page == PAGE_OPTIONS) primary_text = L"نصب";
        if (g_page == PAGE_DONE) primary_text = L"پایان";
        if (g_hover == ID_NEXT || g_hover == ID_REMOVE || g_hover == ID_FINISH) {
            primary_fill = Color(min(255, primary_fill.GetR() + 18), min(255, primary_fill.GetG() + 18),
                                 min(255, primary_fill.GetB() + 18));
        }
        RectF next = R(geo.next.X, geo.next.Y, bw, bh);
        draw_button(g, next, primary_text, primary_fill, Color(255, 255, 255), false);
        if (g_has_focus && (g_focus == ID_NEXT || g_focus == ID_REMOVE || g_focus == ID_FINISH))
            focus_ring(g, next);
        if (g_page != PAGE_DONE) {
            RectF cancel = R(geo.cancel.X, geo.cancel.Y, bw, bh);
            draw_button(g, cancel, confirming ? L"لغو" : L"انصراف", k_card, k_text, true);
            if (g_has_focus && g_focus == ID_CANCEL) focus_ring(g, cancel);
        }
        if (g_page == PAGE_PATH && !confirming) {
            RectF browse = R(geo.browse.X, geo.browse.Y, geo.browse.Width, geo.browse.Height);
            draw_button(g, browse, L"تغییر…", k_card, k_text, true);
            if (g_has_focus && g_focus == ID_BROWSE) focus_ring(g, browse);
        }
    } else if (busy_cancel_possible()) {
        RectF cancel = R(geo.cancel.X, geo.cancel.Y, bw, bh);
        draw_button(g, cancel, L"انصراف", k_card, k_text, true);
        if (g_has_focus && g_focus == ID_CANCEL) focus_ring(g, cancel);
    } else if (!g_job.removing && !g_cancel_requested.load()) {
        label(g, L"این مرحله قابل لغو نیست", R(geo.card.X, geo.next.Y + 8, 300, 28), 11.5f, k_dim, false, true,
              StringAlignmentNear);
    }
}

// The window wrapper for the real paint path.
static void paint(HWND hwnd, HDC dc) {
    RECT client = {};
    GetClientRect(hwnd, &client);
    paint_dc(dc, (float)client.right / g_scale, (float)client.bottom / g_scale);
}

// Page changes recompute the keyboard order and the optional screen-reader
// names; nothing else in the window depends on either.
static void annotate_controls(HWND hwnd) {
    // Every id the wizard can show is annotated on every page, with an empty
    // name for the ones this page does not use, so a page change clears them.
    static const int k_all_ids[] = {ID_NEXT, ID_CANCEL, ID_BROWSE, ID_REMOVE, ID_FINISH,
                                    ID_CHK_SHORTCUT, ID_CHK_SERVICE, ID_CHK_RUN, ID_CHK_LOGIN};
    ug_acc_region regions[9];
    int count = 0;
    for (int id : k_all_ids) {
        bool on_page = false;
        for (int focused : g_focus_order)
            if (focused == id) on_page = true;
        regions[count].child_id = id;
        regions[count].name = on_page ? control_name(g_page, id) : L"";
        regions[count].role = id >= ID_CHK_SHORTCUT ? ROLE_SYSTEM_CHECKBUTTON : ROLE_SYSTEM_PUSHBUTTON;
        count++;
    }
    ug_acc_annotate(hwnd, regions, count);
}

static void sync_focus(HWND hwnd) {
    g_focus_order = focus_ids(g_page, g_page == PAGE_BUSY ? false : installed());
    g_focus = g_focus_order.empty() ? ID_NONE : g_focus_order.front();
    annotate_controls(hwnd);
    InvalidateRect(hwnd, nullptr, FALSE);
}

static void set_page(HWND hwnd, int page) {
    g_page = page;
    sync_focus(hwnd);
}

static void choose_folder() {
    BROWSEINFOW bi = {};
    bi.lpszTitle = L"پوشه‌ی نصب را انتخاب کنید";
    bi.ulFlags = BIF_RETURNONLYFSDIRS | BIF_NEWDIALOGSTYLE;
    PIDLIST_ABSOLUTE pidl = SHBrowseForFolderW(&bi);
    if (!pidl) return;
    wchar_t path[MAX_PATH] = {};
    if (SHGetPathFromIDListW(pidl, path)) {
        std::wstring dir = path;
        while (!dir.empty() && dir.back() == L'\\') dir.pop_back();
        size_t pos = dir.find_last_of(L'\\');
        std::wstring last = (pos == std::wstring::npos) ? dir : dir.substr(pos + 1);
        if (lstrcmpiW(last.c_str(), L"UpdateGate") != 0) dir += L"\\UpdateGate";
        if (!dir.empty()) {
            std::wstring why;
            if (install_path_secure(dir, why)) {
                g_install_dir = dir;
            } else {
                MessageBoxW(g_hwnd, why.c_str(), L"مسیر نصب امن نیست", MB_OK | MB_ICONWARNING);
            }
        }
    }
    CoTaskMemFree(pidl);
    InvalidateRect(g_hwnd, nullptr, FALSE);
    UpdateWindow(g_hwnd);
}

// The worker: runs the install or the removal and reports every step to the window.
// It never touches a GDI+ object, a window flag or a widget; after the last post it
// returns, so the UI thread owns everything the window shows.
static DWORD WINAPI setup_worker(void*) {
    if (g_job.removing) {
        g_job.ok = do_uninstall(g_job.log, g_job.verdict, [](ug_uninstall_step step, int percent) {
            PostMessageW(g_hwnd, WM_SETUP_PROGRESS, static_cast<WPARAM>(static_cast<int>(step)),
                         static_cast<LPARAM>(percent));
        });
    } else {
        g_job.ok = do_install_steps(g_job.want_service, g_job.want_shortcut, g_job.want_login,
                                    [](ug_install_step step) {
                                        PostMessageW(g_hwnd, WM_SETUP_PROGRESS,
                                                     static_cast<WPARAM>(static_cast<int>(step)),
                                                     static_cast<LPARAM>(ug_install_percent(step)));
                                    },
                                    []() { return g_cancel_requested.load(); }, g_job.log, g_job.cancelled);
    }
    PostMessageW(g_hwnd, WM_SETUP_DONE, 0, 0);
    return 0;
}

static void start_job(bool removing) {
    g_job = setup_job();
    g_job.removing = removing;
    g_job.want_service = opt_service;
    g_job.want_shortcut = opt_shortcut;
    g_job.want_login = opt_login;
    g_cancel_requested = false;
    g_removing = removing;
    g_confirmer.cancel();
    g_page = PAGE_BUSY;
    g_percent = 0;
    g_outcome = outcome::ok;
    g_note.clear();
    g_verdict = ug_restore_verdict();
    g_install_phase = ug_install_step::path;
    g_step = removing ? ug_uninstall_text(ug_uninstall_step::restore) : ug_install_text(ug_install_step::path);
    g_busy = true;
    InvalidateRect(g_hwnd, nullptr, TRUE);
    UpdateWindow(g_hwnd);
    g_thread = CreateThread(nullptr, 0, setup_worker, nullptr, 0, nullptr);
    // Without a thread the work still runs and still reports; the window would just
    // stop repainting for as long as it takes, which is the old behaviour, not a hang.
    if (!g_thread) setup_worker(nullptr);
}

static void run_install() { start_job(false); }

static void run_remove() { start_job(true); }

static void finish_and_close() {
    if (!g_removing && g_outcome == outcome::ok && opt_run && installed())
        ShellExecuteW(nullptr, L"runas", app_path().c_str(), nullptr, g_install_dir.c_str(), SW_SHOWNORMAL);
    DestroyWindow(g_hwnd);
}

static int hit_test(float w, float h, float x, float y) {
    auto in = [&](const RectF& r) { return x >= r.X && x <= r.GetRight() && y >= r.Y && y <= r.GetBottom(); };
    geometry geo = layout(w, h);
    if (g_page != PAGE_BUSY) {
        if (in(geo.next)) return primary_id(g_page, installed());
        if (g_page != PAGE_DONE && in(geo.cancel)) return ID_CANCEL;
        if (g_page == PAGE_PATH && !confirming_now() && in(geo.browse)) return ID_BROWSE;
    } else if (busy_cancel_possible() && in(geo.cancel)) {
        return ID_CANCEL;
    }
    if (g_page == PAGE_OPTIONS) {
        for (int i = 0; i < 4; i++)
            if (in(row_rect(geo, i))) return ID_CHK_SHORTCUT + i;
    }
    return ID_NONE;
}

// One activation path for the mouse, Tab+Enter and Space.
static void activate_selected(HWND hwnd) {
    const ui_intent intent = intent_of(g_focus);
    // Every activation goes through the confirmation first: a destructive action is
    // only armed, and a second activation of the same control within the timeout
    // runs it. Any other activation cancels the arm and does nothing else, so the
    // panel never turns an "escape" click into an action.
    const ug_confirm_action action = intent == intent_remove ? ug_confirm_action::uninstall : ug_confirm_action::none;
    const ug_confirm_event event = g_confirmer.click(action, static_cast<long long>(GetTickCount64()));
    if (event == ug_confirm_event::armed || event == ug_confirm_event::disarmed) {
        InvalidateRect(hwnd, nullptr, FALSE);
        return;
    }
    switch (intent) {
    case intent_advance:
        if (g_page == PAGE_OPTIONS) run_install();
        else set_page(hwnd, page_after(g_page, intent_advance));
        return;
    case intent_cancel:
        DestroyWindow(hwnd);
        return;
    case intent_browse:
        choose_folder();
        return;
    case intent_remove:
        run_remove();
        return;
    case intent_finish:
        finish_and_close();
        return;
    case intent_toggle: {
        bool* targets[4] = {&opt_shortcut, &opt_service, &opt_run, &opt_login};
        int at = g_focus - ID_CHK_SHORTCUT;
        if (at >= 0 && at < 4) *targets[at] = !*targets[at];
        InvalidateRect(hwnd, nullptr, FALSE);
        return;
    }
    default:
        return;
    }
}

static LRESULT WINAPI proc(HWND hwnd, UINT msg, WPARAM wp, LPARAM lp) {
    switch (msg) {
    case WM_ERASEBKGND: return 1;
    case WM_PAINT: {
        PAINTSTRUCT ps;
        HDC dc = BeginPaint(hwnd, &ps);
        paint(hwnd, dc);
        EndPaint(hwnd, &ps);
        return 0;
    }
    case WM_CREATE:
        sync_focus(hwnd);
        // Drives the confirmation timeout only; progress arrives as messages.
        SetTimer(hwnd, 1, 1000, nullptr);
        return 0;
    case WM_TIMER:
        if (g_confirmer.expired(static_cast<long long>(GetTickCount64()))) InvalidateRect(hwnd, nullptr, FALSE);
        return 0;
    case WM_SIZE:
        InvalidateRect(hwnd, nullptr, FALSE);
        return 0;
    // The wizard handles its own Tab/arrow/Enter navigation, so a dialog manager
    // must not consume those keys if this window is ever placed in one.
    case WM_GETDLGCODE:
        return DLGC_WANTALLKEYS | DLGC_WANTARROWS | DLGC_WANTTAB;
    case WM_SETFOCUS:
        if (g_focus_order.empty()) g_focus = ID_NONE;
        else if (g_focus == ID_NONE) g_focus = g_focus_order.front();
        g_has_focus = true;
        InvalidateRect(hwnd, nullptr, FALSE);
        return 0;
    case WM_KILLFOCUS:
        g_has_focus = false;
        InvalidateRect(hwnd, nullptr, FALSE);
        return 0;
    case WM_KEYDOWN: {
        key_result key = key_handle(g_focus_order, g_focus, (UINT)wp, (GetKeyState(VK_SHIFT) & 0x8000) != 0,
                                    (lp & 0x40000000) != 0, g_page);
        if (key.event == event_activate) activate_selected(hwnd);
        else if (key.event == event_dismiss) DestroyWindow(hwnd);
        if (key.focus != g_focus) {
            g_focus = key.focus;
            InvalidateRect(hwnd, nullptr, FALSE);
        }
        return 0;
    }
    case WM_SETUP_PROGRESS: {
        const int phase = static_cast<int>(wp);
        g_percent = static_cast<int>(lp);
        if (g_job.removing) {
            g_step = ug_uninstall_text(static_cast<ug_uninstall_step>(phase));
        } else {
            g_install_phase = static_cast<ug_install_step>(phase);
            g_step = ug_install_text(g_install_phase);
            // A cancel that arrived after the last cancellable boundary cannot be
            // honoured; drop it here so the window stops claiming it is cancelling.
            if (g_cancel_requested.load() && !ug_install_cancel_safe(g_install_phase)) g_cancel_requested = false;
        }
        InvalidateRect(hwnd, nullptr, FALSE);
        return 0;
    }
    case WM_SETUP_DONE: {
        if (g_thread) {
            WaitForSingleObject(g_thread, 5000);
            CloseHandle(g_thread);
            g_thread = nullptr;
        }
        g_busy = false;
        g_percent = 100;
        g_note = g_job.log;
        g_verdict = g_job.verdict;
        g_outcome = g_job.cancelled ? outcome::cancelled : (g_job.ok ? outcome::ok : outcome::failed);
        set_page(hwnd, PAGE_DONE);
        return 0;
    }
    case WM_DPICHANGED: {
        g_scale = (float)LOWORD(wp) / 96.0f;
        const RECT* suggested = reinterpret_cast<const RECT*>(lp);
        SetWindowPos(hwnd, nullptr, suggested->left, suggested->top, suggested->right - suggested->left,
                     suggested->bottom - suggested->top, SWP_NOZORDER | SWP_NOACTIVATE);
        InvalidateRect(hwnd, nullptr, FALSE);
        return 0;
    }
    case WM_MOUSEMOVE: {
        RECT client = {};
        GetClientRect(hwnd, &client);
        float x = (float)GET_X_LPARAM(lp) / g_scale, y = (float)GET_Y_LPARAM(lp) / g_scale;
        int hover = hit_test(client.right / g_scale, client.bottom / g_scale, x, y);
        if (hover != g_hover) {
            g_hover = hover;
            InvalidateRect(hwnd, nullptr, FALSE);
        }
        return 0;
    }
    case WM_LBUTTONUP: {
        RECT client = {};
        GetClientRect(hwnd, &client);
        float x = (float)GET_X_LPARAM(lp) / g_scale, y = (float)GET_Y_LPARAM(lp) / g_scale;
        int id = hit_test(client.right / g_scale, client.bottom / g_scale, x, y);
        if (id == ID_NONE) return 0;
        g_focus = id;
        activate_selected(hwnd);
        return 0;
    }
    case WM_CLOSE:
        if (g_page == PAGE_BUSY) {
            // Closing would abandon a worker mid-install; offer the cancel that the
            // worker can honour instead of hiding the work behind a dead window.
            if (busy_cancel_possible()) g_cancel_requested = true;
            return 0;
        }
        DestroyWindow(hwnd);
        return 0;
    case WM_DESTROY:
        if (g_thread) {
            WaitForSingleObject(g_thread, 5000);
            CloseHandle(g_thread);
            g_thread = nullptr;
        }
        ug_acc_shutdown();
        PostQuitMessage(0);
        return 0;
    }
    return DefWindowProcW(hwnd, msg, wp, lp);
}

static void load_install_dir() {
    HKEY key = nullptr;
    if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, k_uninstall_key, 0, KEY_QUERY_VALUE, &key) != ERROR_SUCCESS) return;
    wchar_t buf[MAX_PATH] = {};
    DWORD size = sizeof(buf);
    DWORD type = 0;
    if (RegQueryValueExW(key, L"InstallLocation", nullptr, &type, reinterpret_cast<LPBYTE>(buf), &size) == ERROR_SUCCESS &&
        type == REG_SZ && buf[0])
        g_install_dir = buf;
    RegCloseKey(key);
}

static int run_gui() {
    GdiplusStartupInput in;
    ULONG_PTR token = 0;
    GdiplusStartup(&token, &in, nullptr);
    CoInitializeEx(nullptr, COINIT_APARTMENTTHREADED);

    WNDCLASSEXW wc = {sizeof(wc)};
    wc.style = CS_HREDRAW | CS_VREDRAW;
    wc.lpfnWndProc = proc;
    wc.hInstance = GetModuleHandleW(nullptr);
    wc.hCursor = LoadCursorW(nullptr, IDC_ARROW);
    wc.hIcon = LoadIconW(wc.hInstance, MAKEINTRESOURCEW(1));
    wc.hIconSm = wc.hIcon;
    wc.lpszClassName = L"UpdateGateSetup";
    RegisterClassExW(&wc);

    const DWORD style = WS_CAPTION | WS_SYSMENU | WS_MINIMIZEBOX | WS_MAXIMIZEBOX | WS_THICKFRAME | WS_POPUP;
    const UINT dpi = GetDpiForSystem();
    g_scale = dpi / 96.0f;
    RECT rc = {0, 0, (LONG)(640 * g_scale), (LONG)(448 * g_scale)};
    AdjustWindowRectExForDpi(&rc, style, FALSE, 0, dpi);
    g_hwnd = CreateWindowExW(0, L"UpdateGateSetup", L"نصب UpdateGate", style, CW_USEDEFAULT, CW_USEDEFAULT,
                             rc.right - rc.left, rc.bottom - rc.top, nullptr, nullptr, wc.hInstance, nullptr);
    if (!g_hwnd) return 1;
    BOOL dark = TRUE;
    DwmSetWindowAttribute(g_hwnd, 20, &dark, sizeof(dark));
    DWORD corners = 2;
    DwmSetWindowAttribute(g_hwnd, 33, &corners, sizeof(corners));
    ShowWindow(g_hwnd, SW_SHOWDEFAULT);
    UpdateWindow(g_hwnd);
    SetFocus(g_hwnd);
    MSG msg;
    while (GetMessageW(&msg, nullptr, 0, 0) > 0) {
        TranslateMessage(&msg);
        DispatchMessageW(&msg);
    }
    ug_acc_shutdown();
    CoUninitialize();
    GdiplusShutdown(token);
    return 0;
}

int WINAPI wWinMain(HINSTANCE, HINSTANCE, PWSTR, int) {
    int argc = 0;
    LPWSTR* argv = CommandLineToArgvW(GetCommandLineW(), &argc);
    std::wstring arg = (argv && argc > 1) ? std::wstring(argv[1]) : L"";
    if (argv) LocalFree(argv);

    load_install_dir();
    if (arg == L"--install" || arg == L"--uninstall") {
        CoInitializeEx(nullptr, COINIT_APARTMENTTHREADED);
        std::wstring log;
        bool ok = false;
        if (arg == L"--install") {
            ok = do_install(log);
        } else {
            ug_restore_verdict verdict;
            ok = do_uninstall(log, verdict, nullptr);
        }
        CoUninitialize();
        return ok ? 0 : 1;
    }
    if (arg == L"--status") return installed() ? 0 : 1;
    return run_gui();
}
