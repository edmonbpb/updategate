// language: C++, file: tests/test_tray_balloon.cpp, target: Windows 10/11 x64, MSVC
// Drives the balloon sequence through its seam: the shell call is a recorder, so the
// test sees exactly what the product would send, in order.
//
// The 1.2.4 defect was a second NIM_MODIFY with an empty szInfo right after the
// balloon. Shell_NotifyIcon returned TRUE for both calls and the balloon never
// rendered, so no return value and no window state could catch it; only the call
// sequence can. This harness asserts that sequence:
//   - one episode is exactly one call, carrying NIF_INFO and its text;
//   - nothing follows that call (the clear that closed the balloon);
//   - a second episode replaces the balloon in place, with no clear before it;
//   - the record is emptied only on the two documented events: the person
//     interacting with the icon, and the icon going away.
//
// It creates no window and touches no notification area: the send callback records
// into a vector.
//
// Build and run: tests\build_tests.bat
#include "../tray_balloon.h"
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

static std::string narrow(const std::wstring& text) {
    if (text.empty()) return std::string();
    const int size = WideCharToMultiByte(CP_UTF8, 0, text.c_str(), (int)text.size(), nullptr, 0, nullptr, nullptr);
    std::string out((size_t)size, '\0');
    WideCharToMultiByte(CP_UTF8, 0, text.c_str(), (int)text.size(), out.data(), size, nullptr, nullptr);
    return out;
}

static void check_w(bool ok, const std::wstring& what) { check(ok, narrow(what).c_str()); }

struct recorded_call {
    DWORD message = 0;
    bool info = false;  // NIF_INFO was set
    DWORD info_flags = 0;
    std::wstring title;
    std::wstring text;
};

static std::vector<recorded_call> g_calls;
static bool g_shell_accepts = true;

static bool record(DWORD message, NOTIFYICONDATAW& nid) {
    recorded_call call;
    call.message = message;
    call.info = (nid.uFlags & NIF_INFO) != 0;
    call.info_flags = nid.dwInfoFlags;
    call.title = nid.szInfoTitle;
    call.text = nid.szInfo;
    g_calls.push_back(call);
    return g_shell_accepts;
}

static const wchar_t* op_name(const recorded_call& call) {
    if (call.message == NIM_DELETE) return L"delete";
    if (call.message == NIM_MODIFY) return call.text.empty() ? L"clear" : L"show";
    return L"other";
}

static std::wstring sequence() {
    std::wstring out;
    for (size_t i = 0; i < g_calls.size(); i++) {
        if (i) out += L' ';
        out += op_name(g_calls[i]);
    }
    return out;
}

static NOTIFYICONDATAW base_icon() {
    NOTIFYICONDATAW nid = {};
    nid.cbSize = sizeof(nid);
    nid.hWnd = reinterpret_cast<HWND>(static_cast<INT_PTR>(0x1234));
    nid.uID = 1;
    nid.uFlags = NIF_ICON | NIF_MESSAGE | NIF_TIP | NIF_STATE | NIF_SHOWTIP;
    nid.uCallbackMessage = WM_APP + 10;
    nid.dwStateMask = NIS_HIDDEN;
    lstrcpynW(nid.szTip, L"UpdateGate", 128);
    return nid;
}

static void test_one_balloon_per_episode() {
    const NOTIFYICONDATAW icon = base_icon();
    ug_balloon_state state;
    g_calls.clear();
    g_shell_accepts = true;

    const wchar_t* text = L"وضعیت ناقص مانده: service:WaaSMedicSvc";
    check(ug_balloon_announce(state, icon, 1060, L"UpdateGate", text, record), "the episode's balloon is sent");
    check(g_calls.size() == 1, "one episode is exactly one shell call (1.2.4 sent two)");
    check(g_calls[0].message == NIM_MODIFY, "the balloon is a NIM_MODIFY");
    check(g_calls[0].info && (g_calls[0].info_flags & NIIF_WARNING) != 0,
          "it carries NIF_INFO with the warning icon");
    check(g_calls[0].text == text, "the balloon carries the alert text");
    check(g_calls[0].title == L"UpdateGate", "the balloon carries the title");
    check_w(sequence() == L"show", L"nothing follows the balloon: no clearing call (" + sequence() + L")");
    check(state.shown && state.episode == 1060, "the sequence remembers the episode it is showing");

    // The poll's own record is the first guard against a repeat; this is the second,
    // so a poll that lost its in-memory record cannot show the alert twice.
    check(!ug_balloon_announce(state, icon, 1060, L"UpdateGate", text, record),
          "the same episode is not announced twice");
    check(g_calls.size() == 1 && sequence() == L"show", "the repeat sends nothing at all");
}

static void test_second_episode_replaces() {
    const NOTIFYICONDATAW icon = base_icon();
    ug_balloon_state state;
    g_calls.clear();
    g_shell_accepts = true;

    ug_balloon_announce(state, icon, 1060, L"UpdateGate", L"وضعیت ناقص مانده: service:WaaSMedicSvc", record);
    check(ug_balloon_announce(state, icon, 2000, L"UpdateGate", L"وضعیت ناقص مانده: service:UsoSvc", record),
          "the second episode is announced");
    check(g_calls.size() == 2, "the second episode is one more call, not a clear plus a show");
    check_w(sequence() == L"show show", L"the replacement is a balloon call, with no clear before it (" + sequence() + L")");
    check(g_calls[1].text.find(L"UsoSvc") != std::wstring::npos, "the replacement carries the new text");
    check(g_calls[1].text.find(L"WaaSMedicSvc") == std::wstring::npos, "the old text is gone");
    check(state.episode == 2000, "the sequence follows the new episode");
}

static void test_refused_balloon_is_retried() {
    const NOTIFYICONDATAW icon = base_icon();
    ug_balloon_state state;
    g_calls.clear();
    g_shell_accepts = false;
    check(!ug_balloon_announce(state, icon, 3000, L"UpdateGate", L"x", record), "a refused balloon reports failure");
    check(!state.shown, "a refused balloon is not remembered as shown");
    g_shell_accepts = true;
    check(ug_balloon_announce(state, icon, 3000, L"UpdateGate", L"x", record),
          "the same episode can be retried after a refusal");
    check(g_calls.size() == 2 && sequence() == L"show show", "the retry is one balloon call");
    check(!ug_balloon_announce(state, icon, 0, L"UpdateGate", L"x", record), "episode 0 is not an episode");
    check(g_calls.size() == 2, "an episode id of 0 sends nothing");
}

static void test_interaction_clears() {
    const NOTIFYICONDATAW icon = base_icon();
    ug_balloon_state state;
    g_calls.clear();
    g_shell_accepts = true;
    ug_balloon_announce(state, icon, 1060, L"UpdateGate", L"t", record);
    g_calls.clear();

    ug_balloon_dismiss(state, icon, record);
    check(g_calls.size() == 1, "a click on the icon clears the balloon once");
    check(g_calls[0].message == NIM_MODIFY && g_calls[0].info, "the clear is a NIM_MODIFY carrying NIF_INFO");
    check(g_calls[0].text.empty() && g_calls[0].title.empty(), "the clear empties the text");
    check(!state.shown, "the balloon is no longer shown");
    ug_balloon_dismiss(state, icon, record);
    check(g_calls.size() == 1, "a second click does not clear again");
}

static void test_shutdown_clears_then_removes() {
    const NOTIFYICONDATAW icon = base_icon();
    ug_balloon_state state;
    g_calls.clear();
    g_shell_accepts = true;
    ug_balloon_announce(state, icon, 1060, L"UpdateGate", L"t", record);
    g_calls.clear();

    ug_balloon_shutdown(state, icon, record);
    check(g_calls.size() == 2, "shutdown after a balloon is a clear and a delete");
    check_w(sequence() == L"clear delete", L"the record is emptied before the icon is removed (" + sequence() + L")");
    check(g_calls[1].message == NIM_DELETE && !g_calls[1].info, "the delete carries no balloon text");

    ug_balloon_state empty;
    g_calls.clear();
    ug_balloon_shutdown(empty, icon, record);
    check(g_calls.size() == 1 && sequence() == L"delete", "shutdown without a balloon only removes the icon");
}

static void test_lifecycle() {
    const NOTIFYICONDATAW icon = base_icon();
    ug_balloon_state state;
    g_calls.clear();
    g_shell_accepts = true;

    ug_balloon_announce(state, icon, 1060, L"UpdateGate", L"episode one", record);
    ug_balloon_announce(state, icon, 1060, L"UpdateGate", L"episode one", record);  // the poll repeats
    ug_balloon_announce(state, icon, 2000, L"UpdateGate", L"episode two", record);
    ug_balloon_dismiss(state, icon, record);   // the person clicks the icon
    ug_balloon_shutdown(state, icon, record);  // the app exits
    check_w(sequence() == L"show show clear delete",
            L"the whole life of the balloon is show, replace, clear, delete (" + sequence() + L")");
    check(g_calls.size() == 4, "four calls for two episodes, one click and one exit");

    // A long text fills the fixed field and stops, instead of overflowing it.
    ug_balloon_state long_state;
    g_calls.clear();
    const std::wstring huge(400, L'x');
    ug_balloon_announce(long_state, icon, 5000, L"UpdateGate", huge.c_str(), record);
    check(g_calls.size() == 1 && g_calls[0].text.size() == ARRAYSIZE(icon.szInfo) - 1,
          "a long text fills the field and stops");
}

int main() {
    test_one_balloon_per_episode();
    test_second_episode_replaces();
    test_refused_balloon_is_retried();
    test_interaction_clears();
    test_shutdown_clears_then_removes();
    test_lifecycle();
    std::printf("\n%d checks, %d failed\n", g_checks, g_failed);
    return g_failed == 0 ? 0 : 1;
}
