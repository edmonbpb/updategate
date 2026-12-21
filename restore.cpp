// language: C++, file: restore.cpp, target: Windows 10/11 x64, MSVC
// The restore handshake between the app and the guard service, the progress the
// guard publishes while it works, and the wait that turns both into one exit code.
#include "restore.h"

#include "engine.h"
#include "guard_service.h"
#include "log.h"
#include "state.h"

#include <string>
#include <vector>

// How often the caller prints the guard's progress while it waits for a verdict.
static const DWORD k_progress_print_ms = 5000;

// ---------------------------------------------------------------- transition progress
//
// A transition of the protected tasks takes minutes, and the caller waits for a
// verdict the whole time, so silence is indistinguishable from a hang. While the
// guard works through a request it publishes restore.progress in the same
// administrator-only folder as the request: the guard is the only writer, the
// caller only reads it to print "still working" lines, and it never decides an
// exit code. Every line the operation records becomes one progress step, so the
// caller sees the actual work (a task disabled, a service stopped) instead of a
// budget silently expiring.
static ug_restore_progress g_progress;

static void progress_publish() {
    g_progress.updated = ug_now_seconds();
    // Progress is a courtesy: losing it must never stop the restore.
    ug_write_progress(g_data_dir, g_progress);
}

void progress_begin(const std::wstring& id, bool allow) {
    g_progress = ug_restore_progress();
    g_progress.id = id;
    g_progress.allow = allow;
    g_progress.phase = L"accepted";
    g_progress.started = ug_now_seconds();
    g_progress.updated = g_progress.started;
    ug_write_progress(g_data_dir, g_progress);
}

void progress_step(const std::wstring& detail) {
    if (g_progress.id.empty()) return;
    g_progress.phase = L"applying";
    g_progress.steps++;
    g_progress.detail = detail;
    progress_publish();
}

void progress_phase(const std::wstring& phase) {
    if (g_progress.id.empty()) return;
    g_progress.phase = phase;
    progress_publish();
}

void progress_end() {
    if (g_progress.id.empty()) return;
    ug_remove_progress(g_data_dir);
    g_progress = ug_restore_progress();
}

// "45s", "4m 33s": the waiting user reads seconds, not a raw count.
std::wstring elapsed_text(long long seconds) {
    if (seconds < 0) seconds = 0;
    if (seconds < 60) return std::to_wstring(seconds) + L"s";
    return std::to_wstring(seconds / 60) + L"m " + std::to_wstring(seconds % 60) + L"s";
}

// Guard side of the handshake: consume restore.req if one is pending. Returns true
// when a request was handled, so the caller can skip enforcement for that tick.
// The two ACL facts are computed here, where the state-folder policy lives.
ug_request_state read_pending_request(ug_restore_request& req, std::wstring& why) {
    const std::wstring path = data_path(UG_REQUEST_FILE);
    if (GetFileAttributesW(path.c_str()) == INVALID_FILE_ATTRIBUTES) return UG_REQUEST_NONE;
    std::wstring text;
    if (!ug_read_request_text(g_data_dir, text, why)) return UG_REQUEST_REJECTED;
    const bool dir_locked = ug_dir_acl_is_locked(g_data_dir);
    const bool file_admin_only = ug_file_is_admin_only(path, why);
    const ug_request_state state = ug_check_request(text, dir_locked, file_admin_only, ug_now_seconds(), req, why);
    return state;
}

// App side: writes the request only if the file the caller created is one no
// unprivileged principal can write to. A request that cannot be authenticated that
// way is deleted instead of being left for the guard to refuse.
bool write_pending_request(const ug_restore_request& req, std::wstring& why) {
    const std::wstring path = data_path(UG_REQUEST_FILE);
    if (!ug_write_file_text(path, ug_request_text(req), &why)) return false;
    std::wstring acl_why;
    if (!ug_file_is_admin_only(path, acl_why)) {
        DeleteFileW(path.c_str());
        why = L"the request file is not administrator-only: " + acl_why;
        return false;
    }
    return true;
}

#ifdef UPDATEGATE_HARNESS
// Harness build only: collects the progress lines instead of writing to stdout.
static void (*g_harness_progress_out)(const std::wstring&) = nullptr;
#endif

// Progress goes to stdout with the rest of the CLI output; the harness captures it
// through the same function, so no test output is redirected around the product.
static void progress_out(const std::wstring& line) {
#ifdef UPDATEGATE_HARNESS
    if (g_harness_progress_out) {
        g_harness_progress_out(line);
        return;
    }
#endif
    out(line);
}

// One line per visible step: the elapsed wait, how many steps the guard has
// recorded, how long ago it last moved (a single protected schtasks change can take
// tens of seconds), and what it did.
static std::wstring progress_line(const ug_restore_progress& p, long long elapsed_s) {
    long long age = ug_now_seconds() - p.updated;
    if (age < 0) age = 0;
    std::wstring line = L"[+" + elapsed_text(elapsed_s) + L"] guard: ";
    line += p.allow ? L"allow" : L"block";
    line += L", " + std::to_wstring(p.steps) + (p.steps == 1 ? L" step" : L" steps");
    if (p.phase == L"finishing") line += L", writing the verdict";
    line += L", last step " + elapsed_text(age) + L" ago";
    if (!p.detail.empty()) line += L": " + p.detail;
    return line + L"\r\n";
}

static void report_progress(const ug_restore_progress& p, long long elapsed_s, void* ctx) {
    (void)ctx;
    progress_out(progress_line(p, elapsed_s));
}

// Why the wait ended without a verdict, in terms a person can act on. The request
// may still be queued, may have expired, or may already be in the guard's hands;
// the three read differently and none of them is a failure. One short line each, so
// the window's result card can show the first four and the CLI can print them all.
std::vector<std::wstring> pending_lines(const ug_restore_request& req, long long wait_s,
                                        const ug_restore_progress* last) {
    const long long now = ug_now_seconds();
    const std::wstring op = req.allow ? L"allow" : L"block";
    std::vector<std::wstring> lines;
    lines.push_back(L"the guard is still applying the " + op + L" after " + elapsed_text(wait_s) +
                    L": no verdict yet - pending, not failed");
    std::wstring request_text;
    std::wstring why;
    ug_restore_request on_disk;
    if (ug_read_request_text(g_data_dir, request_text, why) && !request_text.empty()) {
        if (ug_parse_request(request_text, on_disk, why) && on_disk.id == req.id) {
            if (now > on_disk.expires) {
                lines.push_back(L"the request expired before the guard started it; re-run the command");
            } else {
                lines.push_back(L"the request is still queued for the guard (expires in " +
                                elapsed_text(on_disk.expires - now) + L")");
            }
        } else {
            lines.push_back(L"another request is on disk now; this command's request is no longer queued");
        }
    } else {
        lines.push_back(L"the request is no longer on disk: the guard has taken it");
    }
    lines.push_back(L"the guard keeps working in the background; run --status in a minute to see the result");
    lines.push_back(L"pass --wait=<seconds> (" + std::to_wstring(UG_WAIT_MIN_S) + L".." +
                    std::to_wstring(UG_WAIT_MAX_S) + L") to wait longer next time");
    if (last && !last->id.empty()) {
        std::wstring trace = L"last progress " + elapsed_text(now - last->updated) + L" ago: " +
                             std::to_wstring(last->steps) + L" steps";
        if (!last->detail.empty()) trace += L" - " + last->detail;
        lines.push_back(trace);
    }
    return lines;
}

// One gate operation for the CLI and both window buttons. With the guard installed
// and reachable the work runs there, as SYSTEM, and this call returns the guard's
// verdict; otherwise the operation runs in this process and says what an
// administrator token cannot change. Returns the process exit code.
//
// wait_s is the whole budget for the verdict. A transition of the protected tasks
// takes minutes, so the caller waits while the guard publishes progress and exits 3
// only when the budget is spent with no verdict - never on the first quiet second.
int gate_op(bool allow, bool force, op_result& r, long long wait_s) {
    r = op_result();
    // The app checks before it asks anyone, so a refused block is reported at once
    // with exit code 6 instead of travelling to the guard and back. The guard checks
    // again on its own side, because the request file could be older or written by
    // another caller.
    if (!allow && !block_allowed_by_activity(force, r)) {
        r.summary = L"block refused: Windows is servicing an update";
        r.ok = false;
        return UG_EXIT_UPDATE_IN_PROGRESS;
    }
    std::wstring why_here;
    if (guard_service_ready(true)) {
        ug_restore_request req;
        req.id = ug_new_request_id();
        req.allow = allow;
        req.force = force;
        req.created = ug_now_seconds();
        req.expires = req.created + UG_HANDSHAKE_TTL_S;
        std::wstring why;
        if (write_pending_request(req, why)) {
            nudge_guard();
            progress_out(L"[+0s] guard: " + std::wstring(allow ? L"allow" : L"block") +
                         L" request written; waiting up to " + elapsed_text(wait_s) +
                         L" for the verdict (--wait=<seconds> changes that)\r\n");
            ug_restore_ack ack;
            ug_restore_progress last;
            const DWORD budget_ms = static_cast<DWORD>(wait_s > 0 ? wait_s * 1000 : 1000);
            if (ug_wait_for_ack_ex(g_data_dir, req, budget_ms, 250, k_progress_print_ms, report_progress,
                                   nullptr, ack, why, &last)) {
                r.ok = ack.status == L"ok";
                r.summary = L"mode: " + ack.mode;
                r.note(r.summary);
                r.note(L"applied by the guard service, as SYSTEM");
                for (const auto& note : ack.notes) r.notes.push_back(note);
                if (!r.ok) {
                    r.failures.push_back(L"the guard reported: " + ack.status);
                    r.note(r.failures.back());
                }
                return ug_ack_exit_code(ack);
            }
            // The request is left in place: the guard may still be working on it, and
            // removing it would turn a slow restore into a half-done one.
            const std::vector<std::wstring> pending = pending_lines(req, wait_s, &last);
            if (!pending.empty()) {
                r.fail(pending.front());
                for (size_t i = 1; i < pending.size(); ++i) r.note(pending[i]);
            }
            r.pending = true;
            return UG_EXIT_NO_VERDICT;
        }
        why_here = L"the guard service could not be asked (" + why + L")";
    } else {
        why_here = L"the guard service is not installed or not running";
    }
    // No guard: do what an administrator can do here, and name what is out of reach.
    op_result local = allow ? apply_allow() : apply_block(force);
    local.notes.push_back(why_here +
                          L"; this operation ran as an administrator. Tasks Windows protects from "
                          L"administrators and launch-protected services can only be changed by the guard "
                          L"service, so install it (--install-guard) for a complete restore");
    r = local;
    return r.ok ? UG_EXIT_OK : UG_EXIT_INCOMPLETE;
}
