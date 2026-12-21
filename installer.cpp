// language: C++, file: installer.cpp, target: Windows 10/11 x64, MSVC
// The installer's core: where the app goes, the files it writes, the guard service
// it registers, the Add/Remove Programs entry, the restore that frees updates
// before anything is deleted, and the install/uninstall step sequences. No window
// and no GDI+ here; the wizard in setup_ui.cpp drives these functions.
#include "installer.h"

#include "aclcheck.h"
#include "arp.h"
#include "autostart.h"
#include "servicecfg.h"
#include "setup_flow.h"
#include "version.h"

#include <objbase.h>
#include <shlobj.h>
#include <string>
#include <tlhelp32.h>
#include <vector>
#include <windows.h>

#pragma comment(lib, "user32.lib")
#pragma comment(lib, "advapi32.lib")
#pragma comment(lib, "shell32.lib")
#pragma comment(lib, "ole32.lib")
#pragma comment(lib, "uuid.lib")

// The payload resources setup.rc embeds: the app image, its icon and the README.
#define PAYLOAD_EXE 201
#define PAYLOAD_ICO 202
#define PAYLOAD_README 203

std::wstring g_install_dir = L"C:\\Program Files\\UpdateGate";
std::wstring app_version() {
    return std::to_wstring(APP_VER_MAJOR) + L"." + std::to_wstring(APP_VER_MINOR) + L"." +
           std::to_wstring(APP_VER_PATCH);
}
static const wchar_t* k_service = L"UpdateGateGuard";
std::wstring app_path() { return g_install_dir + L"\\UpdateGate.exe"; }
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

bool installed() {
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
bool install_path_secure(const std::wstring& dir, std::wstring& why) {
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
bool do_install_steps(bool want_service, bool want_shortcut, bool want_login,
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

// An upgrade must land where the old copy is, so the existing Add/Remove Programs
// entry decides the folder before the wizard draws anything.
void load_install_dir() {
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

bool do_install(std::wstring& log) {
    bool cancelled = false;
    return do_install_steps(true, true, true, nullptr, nullptr, log, cancelled);
}

bool do_uninstall(std::wstring& log, ug_restore_verdict& verdict,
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