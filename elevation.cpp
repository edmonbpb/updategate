// language: C++, file: elevation.cpp, target: Windows 10/11 x64, MSVC
// The elevation path: which operations need an administrator token, the launch of
// the same image with the runas verb, the notes and exit code the child leaves
// behind, and the state the window paints while it waits.
#include "elevation.h"

#include "unique_handle.h"

#include "restore_handshake.h"
#include "state.h"

#include <shellapi.h>

#include <cstdio>

namespace ug_elevation {

// The child's report. One file, one name: the parent never chooses a path, so an
// elevated process is never asked to write somewhere a caller picked.
static const wchar_t* const k_result_leaf = L"last_op.txt";

// A transition through the guard can take minutes; the child itself stops waiting
// after its own --wait budget, so this is only the net under a child that hangs.
static const DWORD k_default_timeout_ms = 300000;

// How often the wait wakes up to repaint the window and answer the tray.
static const DWORD k_poll_ms = 100;

bool requires_elevation(action a) {
    switch (a) {
    case action::block:
    case action::allow:
    case action::install_guard:
    case action::remove_guard:
        return true;
    case action::none:
        break;
    }
    return false;
}

const wchar_t* switch_for(action a) {
    switch (a) {
    case action::block: return L"--block";
    case action::allow: return L"--allow";
    case action::install_guard: return L"--install-guard";
    case action::remove_guard: return L"--remove-guard";
    case action::none: break;
    }
    return L"";
}

bool process_is_elevated() {
    ug::unique_handle token;
    if (!OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, token.put())) return false;
    TOKEN_ELEVATION elevation = {};
    DWORD size = sizeof(elevation);
    bool elevated = false;
    if (GetTokenInformation(token.get(), TokenElevation, &elevation, sizeof(elevation), &size))
        elevated = elevation.TokenIsElevated != 0;
    return elevated;
}

static probe g_probe = &process_is_elevated;

probe& current_probe() { return g_probe; }

void set_probe(probe fn) { g_probe = fn ? fn : &process_is_elevated; }

std::wstring new_nonce() {
    LARGE_INTEGER counter = {};
    QueryPerformanceCounter(&counter);
    wchar_t buf[80];
    swprintf_s(buf, L"%llx-%lx-%llx", static_cast<unsigned long long>(GetTickCount64()),
               static_cast<unsigned long>(GetCurrentProcessId()),
               static_cast<unsigned long long>(counter.QuadPart));
    return buf;
}

bool write_result(const std::wstring& nonce, int exit_code, const std::vector<std::wstring>& notes) {
    if (nonce.empty()) return false;
    if (!ensure_data_dir()) return false;
    std::wstring text = L"nonce=" + nonce + L"\r\n";
    text += L"exit=" + std::to_wstring(exit_code) + L"\r\n";
    for (const auto& note : notes) {
        // One note per line: a note that carried a line break would otherwise read
        // back as two notes, or as a key the reader does not know.
        std::wstring line = note;
        for (auto& c : line)
            if (c == L'\r' || c == L'\n') c = L' ';
        text += L"note=" + line + L"\r\n";
    }
    return write_text(data_path(k_result_leaf), text);
}

reported_result read_result(const std::wstring& nonce) {
    reported_result out;
    if (nonce.empty()) return out;
    const std::wstring text = read_text(data_path(k_result_leaf));
    if (text.empty()) return out;
    std::wstring found;
    bool have_exit = false;
    for (const auto& line : ug_split_lines(text)) {
        const size_t eq = line.find(L'=');
        if (eq == std::wstring::npos) continue;
        const std::wstring key = line.substr(0, eq);
        const std::wstring value = line.substr(eq + 1);
        if (key == L"nonce") {
            found = value;
        } else if (key == L"exit") {
            long long number = 0;
            if (ug_parse_seconds(value, number)) {
                out.exit_code = static_cast<int>(number);
                have_exit = true;
            }
        } else if (key == L"note") {
            out.notes.push_back(value);
        }
    }
    // A file from an earlier operation is not this operation's answer, and neither
    // is a file that never got its exit line.
    out.present = have_exit && found == nonce;
    if (!out.present) {
        out.exit_code = 0;
        out.notes.clear();
    }
    return out;
}

launch_result launch_elevated(const launch_request& req) {
    launch_result r;
    SHELLEXECUTEINFOW sei = {};
    sei.cbSize = sizeof(sei);
    // NOASYNC: the call must not return before the prompt is answered, or the parent
    // would read a result the child has not written yet. NO_UI: the shell's own error
    // box would be a second, worse report of what this function returns.
    sei.fMask = SEE_MASK_NOCLOSEPROCESS | SEE_MASK_NOASYNC | SEE_MASK_FLAG_NO_UI;
    sei.lpVerb = L"runas";
    sei.lpFile = req.exe.c_str();
    sei.lpParameters = req.args.empty() ? nullptr : req.args.c_str();
    sei.nShow = SW_HIDE;
    if (!ShellExecuteExW(&sei)) {
        r.error = GetLastError();
        r.status = r.error == ERROR_CANCELLED ? launch_status::cancelled : launch_status::refused;
        return r;
    }
    if (!sei.hProcess) {
        r.status = launch_status::failed;
        r.error = ERROR_INVALID_HANDLE;
        return r;
    }
    // The child is never killed here, so the handle is only ever closed.
    ug::unique_handle child(sei.hProcess);
    if (req.notify) req.notify(req.context);

    const DWORD timeout = req.timeout_ms ? req.timeout_ms : k_default_timeout_ms;
    const ULONGLONG deadline = GetTickCount64() + timeout;
    bool exited = false;
    for (;;) {
        HANDLE child_handle = child.get();
        const DWORD wait = MsgWaitForMultipleObjects(1, &child_handle, FALSE, k_poll_ms, QS_ALLINPUT);
        if (wait == WAIT_OBJECT_0) {
            exited = true;
            break;
        }
        if (wait == WAIT_OBJECT_0 + 1) {
            // The window stays alive while the child works: it repaints the pending
            // state and keeps answering the tray instead of freezing for the length
            // of the operation.
            MSG msg;
            while (PeekMessageW(&msg, nullptr, 0, 0, PM_REMOVE)) {
                TranslateMessage(&msg);
                DispatchMessageW(&msg);
            }
        } else if (wait == WAIT_FAILED) {
            r.status = launch_status::failed;
            r.error = GetLastError();
            return r;
        }
        if (GetTickCount64() >= deadline) break;
    }
    if (!exited) {
        // The child is left running: it may be in the middle of a transition, and
        // killing it would turn a slow operation into a half-done one.
        r.status = launch_status::timed_out;
        r.error = ERROR_TIMEOUT;
        return r;
    }
    DWORD code = 0;
    if (GetExitCodeProcess(child.get(), &code)) {
        r.status = launch_status::started;
        r.exit_code = code;
    } else {
        r.status = launch_status::failed;
        r.error = GetLastError();
    }
    return r;
}

static launcher g_launcher = &launch_elevated;

launcher& current_launcher() { return g_launcher; }

void set_launcher(launcher fn) { g_launcher = fn ? fn : &launch_elevated; }

pending_op pending_begin(action a) {
    pending_op s;
    s.act = a;
    s.p = requires_elevation(a) ? phase::prompting : phase::idle;
    return s;
}

pending_op pending_prompted(pending_op s) {
    if (s.p == phase::prompting) s.p = phase::running;
    return s;
}

pending_op pending_finished(pending_op s, int exit_code, const std::vector<std::wstring>& notes) {
    s.p = phase::done;
    s.exit_code = exit_code;
    s.notes = notes;
    return s;
}

pending_op pending_cancelled(pending_op s) {
    s.p = phase::cancelled;
    s.exit_code = 0;
    s.notes.clear();
    return s;
}

pending_op pending_failed(pending_op s, DWORD error) {
    s.p = phase::failed;
    s.error = error;
    return s;
}

bool pending_busy(const pending_op& s) { return s.p == phase::prompting || s.p == phase::running; }

std::wstring pending_title(const pending_op& s) {
    switch (s.p) {
    case phase::prompting: return L"در انتظار تأیید مدیر";
    case phase::running: return L"عملیات در حال اجرا";
    case phase::cancelled: return L"لغو شد";
    case phase::failed: return L"عملیات اجرا نشد";
    default: return std::wstring();
    }
}

std::vector<std::wstring> pending_lines(const pending_op& s) {
    std::vector<std::wstring> lines;
    switch (s.p) {
    case phase::prompting:
        lines.push_back(L"ویندوز پنجره‌ی تأیید مدیر (UAC) را نشان می‌دهد؛ برای ادامه «بله» را بزن.");
        lines.push_back(L"اگر لغو کنی هیچ تغییری اعمال نمی‌شود و قفل همان است که بود.");
        break;
    case phase::running:
        lines.push_back(L"درخواست با دسترسی مدیر اجرا شد؛ منتظر نتیجه‌ام.");
        lines.push_back(L"این پنجره تا پایان کار پاسخ می‌دهد و بعد وضعیت سنجیده‌شده را نشان می‌دهد.");
        break;
    case phase::cancelled:
        lines.push_back(L"تأیید مدیر داده نشد؛ هیچ تغییری اعمال نشد.");
        lines.push_back(L"وضعیت قفل همان است که بود. هر وقت خواستی دوباره امتحان کن.");
        break;
    case phase::failed:
        lines.push_back(L"اجرای نسخه‌ی مدیر ممکن نشد (خطای " + std::to_wstring(s.error) + L").");
        lines.push_back(L"هیچ تغییری اعمال نشد. اگر تکرار شد، همان دستور را در خط فرمان Administrator اجرا کن.");
        break;
    default:
        break;
    }
    return lines;
}

}  // namespace ug_elevation
