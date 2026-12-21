// language: C++, file: elevation.h, target: Windows 10/11 x64, MSVC
// The window runs unelevated (app.manifest asks for asInvoker) and only the
// operations that change the machine ask for an administrator token: block, allow,
// and the guard service's install and remove. Each of them is one CLI switch this
// image already has, launched through ShellExecuteExW with the runas verb, so the
// UAC prompt appears when the person triggers the operation instead of at launch.
//
// Everything here is pure except launch_elevated(): the decision, the pending state
// machine and the result file are driven by the harnesses without a UAC prompt.
#ifndef UG_ELEVATION_H
#define UG_ELEVATION_H

#include <windows.h>
#include <string>
#include <vector>

namespace ug_elevation {

// The operations that need an administrator token. `none` stands for everything
// that does not: reading the status, the run-at-login toggle (HKCU), copying the
// status text and opening the log viewer.
enum class action { none, block, allow, install_guard, remove_guard };

bool requires_elevation(action a);
// The CLI switch the elevated child runs: L"--block", L"--allow", ...
const wchar_t* switch_for(action a);

// True when this process holds an elevated token. A standard user's process and an
// administrator's unelevated process both answer false.
bool process_is_elevated();

// The answer the window acts on. It is process_is_elevated() in the product; a
// harness swaps it, because a CI runner's own process is already elevated and the
// launch path has to be drivable there too.
using probe = bool (*)();
probe& current_probe();
void set_probe(probe fn);  // nullptr restores process_is_elevated

// The child's answer, as the parent can see it.
enum class launch_status {
    started,    // the child ran to completion; exit_code is its own code
    cancelled,  // the person dismissed the UAC prompt: nothing ran
    refused,    // the shell would not start it (policy, no consent UI, ...)
    failed,     // it started but its exit code could not be read
    timed_out   // it is still running; the parent stopped waiting, it did not stop it
};

struct launch_result {
    launch_status status = launch_status::failed;
    DWORD exit_code = 0;
    DWORD error = 0;                  // Win32 error behind refused/failed/timed_out
    std::vector<std::wstring> notes;  // what the child reported, in its own words
};

// Called once the UAC prompt has been answered and the child is running, so the
// window can say which of the two it is waiting for.
using notify_fn = void (*)(void* context);

struct launch_request {
    std::wstring exe;
    std::wstring args;
    DWORD timeout_ms = 0;
    notify_fn notify = nullptr;
    void* context = nullptr;
};

using launcher = launch_result (*)(const launch_request&);

// The real launcher: ShellExecuteExW with the runas verb, then a wait that pumps
// messages so the window keeps painting and the tray keeps answering. A harness
// swaps it for one that answers without a UAC prompt.
launch_result launch_elevated(const launch_request& req);
launcher& current_launcher();
void set_launcher(launcher fn);  // nullptr restores launch_elevated

// The elevated child cannot hand its stdout back through the shell, so it writes
// its notes and its exit code into the data folder and the parent reads them. The
// nonce belongs to the parent: a file left by an earlier run does not match it and
// is ignored, so a stale result can never be shown as this operation's.
struct reported_result {
    bool present = false;
    int exit_code = 0;
    std::vector<std::wstring> notes;
};

std::wstring new_nonce();
bool write_result(const std::wstring& nonce, int exit_code, const std::vector<std::wstring>& notes);
reported_result read_result(const std::wstring& nonce);

// The window's state while an elevated operation is in flight. `prompting` is the
// UAC dialog, `running` the child itself; both are busy, and neither claims
// anything about the machine.
enum class phase { idle, prompting, running, done, cancelled, failed };

struct pending_op {
    phase p = phase::idle;
    action act = action::none;
    int exit_code = 0;
    DWORD error = 0;
    std::vector<std::wstring> notes;
};

pending_op pending_begin(action a);
pending_op pending_prompted(pending_op s);
pending_op pending_finished(pending_op s, int exit_code, const std::vector<std::wstring>& notes);
pending_op pending_cancelled(pending_op s);
pending_op pending_failed(pending_op s, DWORD error);
bool pending_busy(const pending_op& s);

// What the notes card says while the operation is in flight: what is happening and
// what the person can do about it. Empty for a phase that is not busy.
std::wstring pending_title(const pending_op& s);
std::vector<std::wstring> pending_lines(const pending_op& s);

}  // namespace ug_elevation

#endif  // UG_ELEVATION_H
