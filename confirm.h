// language: C++, file: confirm.h, target: Windows 10/11 x64, MSVC
// Two-step confirmation for the actions that change the whole machine.
// Clicking the red button locks Windows Update for every user on the box and takes
// Store, Defender definitions and drivers with it; removing the guard service ends
// the protection that keeps the lock closed. Neither had a confirmation, and the
// consequences were nowhere in the UI.
//
// The machine is deliberately tiny and free of Windows calls so the harness can
// drive every transition: first click on a destructive action arms it, a second
// click on the same action within UG_CONFIRM_TIMEOUT_MS runs it, and any other
// click cancels the arm without running anything. A late second click re-arms
// rather than running, so a stale panel can never execute its action.
//
// The CLI (--block/--allow/--install-guard/--remove-guard) stays unconfirmed: it is
// the scripted path and asking a script to click twice would only teach people to
// pipe "yes".
#ifndef UG_CONFIRM_H
#define UG_CONFIRM_H
#include <string>

enum class ug_confirm_action { none, block, uninstall, guard_remove };

inline constexpr long long UG_CONFIRM_TIMEOUT_MS = 10000;

inline constexpr bool ug_confirm_destructive(ug_confirm_action action) {
    return action == ug_confirm_action::block || action == ug_confirm_action::uninstall ||
           action == ug_confirm_action::guard_remove;
}

enum class ug_confirm_event {
    idle,     // nothing to do
    proceed,  // run the clicked action
    armed,    // first click: the action is armed, nothing ran
    disarmed  // the click cancelled the armed action, nothing ran
};

struct ug_confirmer {
    ug_confirm_action armed = ug_confirm_action::none;
    long long armed_at = 0;

    ug_confirm_event click(ug_confirm_action action, long long now_ms) {
        if (armed != ug_confirm_action::none && now_ms - armed_at > UG_CONFIRM_TIMEOUT_MS) {
            armed = ug_confirm_action::none;
        }
        if (armed != ug_confirm_action::none) {
            const ug_confirm_action target = armed;
            armed = ug_confirm_action::none;
            return action == target ? ug_confirm_event::proceed : ug_confirm_event::disarmed;
        }
        if (!ug_confirm_destructive(action)) return ug_confirm_event::proceed;
        armed = action;
        armed_at = now_ms;
        return ug_confirm_event::armed;
    }

    // Called from the UI timer so a panel that timed out stops asking. Safety does
    // not depend on it: click() re-checks the deadline by itself.
    bool expired(long long now_ms) {
        if (armed == ug_confirm_action::none) return false;
        if (now_ms - armed_at <= UG_CONFIRM_TIMEOUT_MS) return false;
        armed = ug_confirm_action::none;
        return true;
    }

    void cancel() { armed = ug_confirm_action::none; }
};

inline std::wstring ug_confirm_title(ug_confirm_action action) {
    switch (action) {
    case ug_confirm_action::block:
        return L"قفل‌کردن آپدیت‌ها روی همه‌ی کاربران این دستگاه اثر می‌گذارد";
    case ug_confirm_action::uninstall:
        return L"حذف UpdateGate و آزادکردن آپدیت‌ها";
    case ug_confirm_action::guard_remove:
        return L"حذف سرویس نگهبان، محافظت را خاموش می‌کند";
    default:
        return std::wstring();
    }
}

inline std::wstring ug_confirm_body(ug_confirm_action action) {
    switch (action) {
    case ug_confirm_action::block:
        return L"تا وقتی قفل باز نشود، Microsoft Store، تعریف‌های Defender و برخی درایورها هم به‌روز "
               L"نمی‌شوند و ویندوز ممکن است در Settings «آپدیت ناموفق» نشان دهد.";
    case ug_confirm_action::uninstall:
        return L"سرویس نگهبان پاک می‌شود، آپدیت‌های ویندوز آزاد می‌شوند و فایل‌های برنامه حذف "
               L"می‌شوند. اگر آزادسازی آپدیت‌ها تأیید نشود، فایل‌ها حذف نمی‌شوند.";
    case ug_confirm_action::guard_remove:
        return L"بدون نگهبان هیچ‌چیز جلوی ویندوز یا یک ادمین را که بخواهد قفل را باز کند نمی‌گیرد؛ "
               L"قفل دیگر تضمین‌شده نیست.";
    default:
        return std::wstring();
    }
}

// One line, always shown with the body: what the user does to get back.
inline std::wstring ug_confirm_undo(ug_confirm_action action) {
    switch (action) {
    case ug_confirm_action::block:
        return L"برای برگشت: دکمه‌ی سبز «فعال کردن آپدیت‌ها» یا UpdateGate.exe --allow.";
    case ug_confirm_action::uninstall:
        return L"برای برگشت دوباره همین نصب‌کننده را اجرا کنید.";
    case ug_confirm_action::guard_remove:
        return L"برای برگشت: دکمه‌ی «نصب سرویس نگهبان» یا UpdateGate.exe --install-guard.";
    default:
        return std::wstring();
    }
}

// Label of the button that is armed, so the second click is not a guess.
inline std::wstring ug_confirm_armed_label(ug_confirm_action action) {
    switch (action) {
    case ug_confirm_action::block:
        return L"تأیید قفل آپدیت‌ها";
    case ug_confirm_action::uninstall:
        return L"تأیید حذف نصب";
    case ug_confirm_action::guard_remove:
        return L"تأیید حذف نگهبان";
    default:
        return std::wstring();
    }
}

#endif // UG_CONFIRM_H
