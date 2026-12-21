// language: C++, file: restore.h, target: Windows 10/11 x64, MSVC
// The restore handshake between the app and the guard service: the request file,
// the verdict, the progress the guard publishes while it works, and the wait that
// turns all three into one exit code. Also the progress publisher the engine
// records its steps through.
#pragma once

#include "restore_handshake.h"

#include <string>
#include <vector>

struct op_result;

// Progress of a transition the guard is running. The guard is the only writer; the
// caller reads it to print "still working" lines, and it never decides an exit code.
void progress_begin(const std::wstring& id, bool allow);
void progress_step(const std::wstring& detail);
void progress_phase(const std::wstring& phase);
void progress_end();

// "45s", "4m 33s": the waiting user reads seconds, not a raw count.
std::wstring elapsed_text(long long seconds);

// Guard side of the handshake: consume restore.req if one is pending. The two ACL
// facts are computed here, where the state-folder policy lives.
ug_request_state read_pending_request(ug_restore_request& req, std::wstring& why);
// App side: writes the request only if the file the caller created is one no
// unprivileged principal can write to. A request that cannot be authenticated that
// way is deleted instead of being left for the guard to refuse.
bool write_pending_request(const ug_restore_request& req, std::wstring& why);

// Why the wait ended without a verdict, in terms a person can act on. The request
// may still be queued, may have expired, or may already be in the guard's hands;
// the three read differently and none of them is a failure. One short line each, so
// the window's result card can show the first four and the CLI can print them all.
std::vector<std::wstring> pending_lines(const ug_restore_request& req, long long wait_s,
                                        const ug_restore_progress* last);

// One gate operation for the CLI and both window buttons. With the guard installed
// and reachable the work runs there, as SYSTEM, and this call returns the guard's
// verdict; otherwise the operation runs in this process and says what an
// administrator token cannot change. Returns the process exit code.
//
// wait_s is the whole budget for the verdict. A transition of the protected tasks
// takes minutes, so the caller waits while the guard publishes progress and exits 3
// only when the budget is spent with no verdict - never on the first quiet second.
int gate_op(bool allow, bool force, op_result& r, long long wait_s);
