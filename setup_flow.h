// language: C++, file: setup_flow.h, target: Windows 10/11 x64, MSVC
// The installer's work items, their published progress, the cancel policy and the
// verified uninstall verdict, kept free of Win32 calls so the harness can prove
// them. 1.1.x ran the whole install on WM_LBUTTONUP (frozen window, Cancel did
// nothing in BUSY) and reported "removed" without ever reading back what the
// restore did.
//
// Cancel policy: a cancel request is honoured at the start of a step only while
// stopping before that step leaves nothing half-done. The teardown of an older
// install happens in close_previous, so that step is still cancellable; from
// write_files on the old install is gone and half a new one on disk is worse than
// finishing, so those boundaries refuse and the window says so instead of
// pretending the click worked.
#ifndef UG_SETUP_FLOW_H
#define UG_SETUP_FLOW_H
#include <windows.h>
#include <string>

enum class ug_install_step { path, directory, close_previous, write_files, install_service, shortcut, login, arp, done };

inline constexpr int ug_install_percent(ug_install_step step) {
    switch (step) {
    case ug_install_step::path: return 3;
    case ug_install_step::directory: return 8;
    case ug_install_step::close_previous: return 18;
    case ug_install_step::write_files: return 46;
    case ug_install_step::install_service: return 70;
    case ug_install_step::shortcut: return 86;
    case ug_install_step::login: return 90;
    case ug_install_step::arp: return 94;
    case ug_install_step::done: return 100;
    }
    return 0;
}

inline const wchar_t* ug_install_text(ug_install_step step) {
    switch (step) {
    case ug_install_step::path: return L"بررسی امنیت مسیر نصب";
    case ug_install_step::directory: return L"آماده‌سازی پوشه‌ی نصب";
    case ug_install_step::close_previous: return L"بستن نسخه‌ی قبلی";
    case ug_install_step::write_files: return L"نوشتن فایل‌های برنامه";
    case ug_install_step::install_service: return L"ثبت سرویس نگهبان";
    case ug_install_step::shortcut: return L"ساخت شورتکات منوی استارت";
    case ug_install_step::login: return L"ثبت اجرای خودکار در ورود";
    case ug_install_step::arp: return L"ثبت در «برنامه‌ها و ویژگی‌ها»";
    case ug_install_step::done: return L"پایان";
    }
    return L"";
}

inline constexpr bool ug_install_cancel_safe(ug_install_step step) {
    return step == ug_install_step::path || step == ug_install_step::directory ||
           step == ug_install_step::close_previous;
}

enum class ug_uninstall_step { restore, stop_guard, delete_service, remove_files, done };

inline constexpr int ug_uninstall_percent(ug_uninstall_step step) {
    switch (step) {
    case ug_uninstall_step::restore: return 5;
    case ug_uninstall_step::stop_guard: return 40;
    case ug_uninstall_step::delete_service: return 55;
    case ug_uninstall_step::remove_files: return 70;
    case ug_uninstall_step::done: return 100;
    }
    return 0;
}

inline const wchar_t* ug_uninstall_text(ug_uninstall_step step) {
    switch (step) {
    case ug_uninstall_step::restore: return L"آزادکردن آپدیت‌ها";
    case ug_uninstall_step::stop_guard: return L"توقف سرویس نگهبان";
    case ug_uninstall_step::delete_service: return L"پاک‌کردن سرویس نگهبان";
    case ug_uninstall_step::remove_files: return L"حذف فایل‌ها و ثبت‌ها";
    case ug_uninstall_step::done: return L"پایان";
    }
    return L"";
}

// What the restore actually left behind: the exit code of the --allow it ran and
// what the SCM holds for the service that Windows Update needs. A green tick
// without these two facts is what 1.1.x showed.
struct ug_restore_verdict {
    bool attempted = false;
    DWORD allow_exit = 0;
    bool wuauserv_ok = false;
    DWORD wuauserv_start = SERVICE_NO_CHANGE;
};

inline const wchar_t* ug_service_start_text(DWORD start) {
    switch (start) {
    case SERVICE_BOOT_START: return L"بوت";
    case SERVICE_SYSTEM_START: return L"سیستم";
    case SERVICE_AUTO_START: return L"خودکار";
    case SERVICE_DEMAND_START: return L"دستی";
    case SERVICE_DISABLED: return L"غیرفعال";
    }
    return L"نامشخص";
}

inline bool ug_restore_verified(const ug_restore_verdict& v) {
    if (!v.wuauserv_ok) return false;
    if (v.wuauserv_start == SERVICE_DISABLED) return false;
    if (!v.attempted) return true;
    return v.allow_exit == 0;
}

inline std::wstring ug_restore_line(const ug_restore_verdict& v) {
    if (!v.wuauserv_ok) return L"وضعیت سرویس Windows Update خوانده نشد؛ آزادسازی تأیید نشد.";
    const std::wstring service = L"wuauserv=" + std::to_wstring(v.wuauserv_start) + L" (" +
                                 ug_service_start_text(v.wuauserv_start) + L")";
    if (!v.attempted) {
        if (v.wuauserv_start == SERVICE_DISABLED) return L"آزادسازی تأیید نشد: " + service + L".";
        return L"نیازی به آزادسازی نبود: " + service + L".";
    }
    const std::wstring exit = L"کد خروج " + std::to_wstring(v.allow_exit);
    if (ug_restore_verified(v)) return L"تأیید شد: " + exit + L"، " + service + L".";
    return L"تأیید نشد: " + exit + L"، " + service + L"؛ آپدیت‌ها ممکن است هنوز قفل باشند.";
}

#endif // UG_SETUP_FLOW_H
