// Scratch harness for the restore handshake wait contract, the guard's progress
// entry, status counters and the shared service-recovery registration. Not part of
// the repository.
//
// It includes the product source directly. Two binaries are built from this file:
//   - with UG_TEST_REAL_ACL: the real aclcheck.h predicates, to show the fail-closed
//     direction (a request in a folder the user owns is refused, not honoured);
//   - without it: the ACL facts are stubbed, so the protocol, the guard-side
//     executor, the wait budget, the progress entry, the exit-code mapping and the
//     counter provenance can be exercised on temporary directories with no
//     elevation and no live change.
//
// The guard is scripted on a worker thread: it publishes progress like the real
// guard and answers with a verdict after a chosen delay, so a transition that takes
// longer than the caller's budget can be tested in seconds instead of minutes.
//
// Nothing here touches C:\ProgramData\UpdateGate, the guard service or any Windows
// service or task: every case runs in its own directory under %TEMP%.
#include "aclcheck.h"
#include "servicecfg.h"
#include "restore_handshake.h"

#ifdef UG_TEST_REAL_ACL
// Real predicates on purpose: no stubs.
#else
// The ACL predicates are compiled for real above; these macros only rewrite the call
// sites inside updategate.cpp, so the protocol can run in a temporary folder.
#define ug_secure_data_dir(path) (true)
#define ug_dir_acl_is_locked(path) (true)
#define ug_file_is_admin_only(path, why) (true)
#endif


#define wWinMain updategate_entry_unused
#include "ug_app_unit.h"
#undef wWinMain

static int g_pass = 0;
static int g_fail = 0;

static void check(bool cond, const wchar_t* what) {
    if (cond) {
        ++g_pass;
    } else {
        ++g_fail;
        wprintf(L"FAIL %s\n", what);
    }
}

static std::wstring temp_root() {
    wchar_t tmp[MAX_PATH] = {};
    GetTempPathW(MAX_PATH, tmp);
    std::wstring root = std::wstring(tmp) + L"updategate-handshake-" + std::to_wstring(GetCurrentProcessId());
    CreateDirectoryW(root.c_str(), nullptr);
    return root;
}

static std::wstring make_case(const std::wstring& root, const wchar_t* name) {
    std::wstring dir = root + L"\\" + name;
    CreateDirectoryW(dir.c_str(), nullptr);
    g_data_dir = dir;
    return dir;
}

static void write_raw_utf8(const std::wstring& path, const std::wstring& text) {    HANDLE h = CreateFileW(path.c_str(), GENERIC_WRITE, 0, nullptr, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (h == INVALID_HANDLE_VALUE) return;
    const std::string data = ug_wide_to_utf8(text);
    DWORD wrote = 0;
    WriteFile(h, data.data(), (DWORD)data.size(), &wrote, nullptr);
    CloseHandle(h);
}

static bool file_exists(const std::wstring& path) {
    return GetFileAttributesW(path.c_str()) != INVALID_FILE_ATTRIBUTES;
}

static op_result g_script;
static bool g_script_called = false;
static bool g_script_allow = false;

#ifndef UG_TEST_REAL_ACL

static bool contains(const std::wstring& haystack, const std::wstring& needle) {
    return haystack.find(needle) != std::wstring::npos;
}

// ---------------------------------------------------------------- scripted guard op

static op_result scripted_gate_op(bool allow, bool force) {
    (void)force;
    g_script_called = true;
    g_script_allow = allow;
    return g_script;
}

// The doorbell would open the live guard service; the harness never does.
static bool stub_nudge() {
    return true;
}

struct guard_thread {
    std::wstring dir;
    bool handled = false;
};

static DWORD WINAPI guard_thread_proc(LPVOID param) {
    auto* ctx = static_cast<guard_thread*>(param);
    g_data_dir = ctx->dir;
    for (int i = 0; i < 400; ++i) {
        if (file_exists(ctx->dir + L"\\" + UG_REQUEST_FILE)) break;
        Sleep(5);
    }
    ctx->handled = svc_process_restore_request();
    return 0;
}

// ---------------------------------------------------------------- protocol cases

// --block reads the servicing state Windows keeps for itself. The machine may
// legitimately have an update staged, so the harness answers "nothing in progress"
// unless a case says otherwise; the refusal path has its own harness.
static update_activity g_activity;
static bool stub_activity(bool, update_activity& out) {
    out = g_activity;
    return true;
}

static void test_protocol(const std::wstring& root) {
    const long long now = ug_now_seconds();

    ug_restore_request req;
    req.id = ug_new_request_id();
    req.allow = true;
    req.created = now;
    req.expires = now + 60;
    ug_restore_request parsed;
    std::wstring why;
    check(ug_parse_request(ug_request_text(req), parsed, why), L"protocol: request text round-trips");
    check(parsed.id == req.id && parsed.allow && parsed.created == req.created && parsed.expires == req.expires,
          L"protocol: round-trip keeps every field");
    check(req.id.size() <= 40 && req.id.find(L'-') == std::wstring::npos, L"protocol: generated id is plain hex");

    ug_restore_request ignored;
    check(!ug_parse_request(L"", ignored, why), L"protocol: empty request is rejected");
    check(!ug_parse_request(L"Request=allow\r\nCreated=1\r\nExpires=2\r\n", ignored, why),
          L"protocol: request without an Id is rejected");
    check(!ug_parse_request(L"Request=allow\r\nId=zz-not-hex\r\nCreated=1\r\nExpires=2\r\n", ignored, why),
          L"protocol: id with unexpected characters is rejected");
    check(!ug_parse_request(L"Request=allow\r\nId=abcdef01\r\nCreated=1\r\n", ignored, why),
          L"protocol: request without Expires is rejected");
    check(!ug_parse_request(L"Request=allow\r\nId=abcdef01\r\nCreated=100\r\nExpires=1000\r\n", ignored, why),
          L"protocol: lifetime above 300 s is rejected");
    check(!ug_parse_request(L"Request=allow\r\nId=abcdef01\r\nCreated=100\r\nExpires=100\r\n", ignored, why),
          L"protocol: an expiry at creation time is rejected");
    check(!ug_parse_request(L"Request=delete\r\nId=abcdef01\r\nCreated=100\r\nExpires=200\r\n", ignored, why),
          L"protocol: an unknown operation is rejected");
    check(!ug_parse_request(L"Request=allow\r\nId=abcdef01\r\nCreated=1\r\nExpires=2\r\nno-equals-here\r\n",
                            ignored, why),
          L"protocol: a line without '=' is rejected");

    ug_restore_request checked;
    check(ug_check_request(ug_request_text(req), true, true, now, checked, why) == UG_REQUEST_VALID,
          L"protocol: a fresh administrator-only request is accepted");
    check(ug_check_request(ug_request_text(req), false, true, now, checked, why) == UG_REQUEST_REJECTED,
          L"protocol: a request in an unlocked folder is rejected");
    check(ug_check_request(ug_request_text(req), true, false, now, checked, why) == UG_REQUEST_REJECTED,
          L"protocol: a request file an untrusted principal can write is rejected");
    check(ug_check_request(ug_request_text(req), true, true, req.expires + 1, checked, why) == UG_REQUEST_REJECTED,
          L"protocol: an expired request is rejected");
    check(ug_check_request(ug_request_text(req), true, true, now - 120, checked, why) == UG_REQUEST_REJECTED,
          L"protocol: a request dated in the future is rejected");
    check(ug_check_request(L"", true, true, now, checked, why) == UG_REQUEST_REJECTED,
          L"protocol: an empty request file is rejected");

    ug_restore_ack ack;
    ack.id = req.id;
    ack.status = L"ok";
    ack.mode = L"allowed";
    ack.finished = now;
    ack.notes.push_back(L"line one\r\nline two");
    std::wstring long_note(400, L'x');
    ack.notes.push_back(long_note);
    ug_restore_ack ack_back;
    check(ug_parse_ack(ug_ack_text(ack), ack_back, why), L"verdict: ack text round-trips");
    check(ack_back.id == ack.id && ack_back.status == L"ok" && ack_back.mode == L"allowed",
          L"verdict: round-trip keeps id, status and mode");
    check(ack_back.notes.size() == 2 && ack_back.notes[0] == L"line oneline two",
          L"verdict: newlines inside a note are stripped");
    check(ack_back.notes.size() == 2 && ack_back.notes[1].size() == UG_HANDSHAKE_MAX_NOTE_LEN,
          L"verdict: a long note is truncated");
    check(!ug_parse_ack(L"Id=abc\r\nStatus=ok\r\n", ack_back, why), L"verdict: ack without Finished is rejected");
    check(!ug_parse_ack(L"Id=abc\r\nStatus=bogus\r\nFinished=1\r\n", ack_back, why),
          L"verdict: ack with an unknown status is rejected");

    const std::wstring dir = make_case(root, L"files");
    check(write_pending_request(req, why), L"files: request is written");
    check(file_exists(dir + L"\\" + UG_REQUEST_FILE), L"files: request file exists");
    check(read_pending_request(checked, why) == UG_REQUEST_VALID, L"files: request reads back as valid");
    check(!ug_remove_request(dir, L"0000000000000000"), L"files: another id does not remove the request");
    check(file_exists(dir + L"\\" + UG_REQUEST_FILE), L"files: the request survives a foreign remove");
    check(ug_remove_request(dir, req.id), L"files: the owning id removes the request");
    check(!file_exists(dir + L"\\" + UG_REQUEST_FILE), L"files: request file is gone");

    // A request that cannot even be parsed is still removed, so it cannot be retried.
    write_raw_utf8(dir + L"\\" + UG_REQUEST_FILE, L"this is not a request");
    check(read_pending_request(checked, why) == UG_REQUEST_REJECTED,
          L"files: a malformed request is rejected");
    check(ug_remove_request(dir, req.id), L"files: garbage is deleted even without a matching id");
    check(!file_exists(dir + L"\\" + UG_REQUEST_FILE), L"files: the garbage does not survive");
}

// ---------------------------------------------------------------- executor cases

static void test_executor(const std::wstring& root) {
    const long long now = ug_now_seconds();
    ug_restore_request req;
    req.id = ug_new_request_id();
    req.allow = true;
    req.created = now;
    req.expires = now + 60;
    std::wstring why;

    // 1. Success.
    {
        const std::wstring dir = make_case(root, L"exec_ok");
        g_script = op_result();
        g_script.summary = L"mode: allowed";
        g_script.note(g_script.summary);
        g_script.note(L"service wuauserv: start type 3");
        g_script_called = false;
        check(write_pending_request(req, why), L"executor: request written");
        check(svc_process_restore_request(), L"executor: processes a pending request");
        check(g_script_called && g_script_allow, L"executor: runs the allow operation");
        ug_restore_ack ack;
        check(ug_read_ack(dir, ack, why), L"executor: writes a verdict");
        check(ack.id == req.id && ack.status == L"ok", L"executor: verdict carries the request id and ok");
        check(!ack.notes.empty() && ack.notes[0] == L"mode: allowed", L"executor: verdict carries the operation notes");
        check(!file_exists(dir + L"\\" + UG_REQUEST_FILE), L"executor: request is consumed");
        check(contains(read_text(dir + L"\\guard.log"), L"restore request"), L"executor: the log records the request");
    }

    // 2. Block requests are passed through as block.
    {
        const std::wstring dir = make_case(root, L"exec_block");
        ug_restore_request block = req;
        block.id = ug_new_request_id();
        block.allow = false;
        g_script = op_result();
        g_script_called = false;
        g_script_allow = true;
        check(write_pending_request(block, why), L"executor: block request written");
        check(svc_process_restore_request(), L"executor: processes a block request");
        check(g_script_called && !g_script_allow, L"executor: runs the block operation");
    }

    // 3. Refused tasks (the administrator-only case): the guard reports partial.
    {
        const std::wstring dir = make_case(root, L"exec_refused");
        ug_restore_request refused = req;
        refused.id = ug_new_request_id();
        g_script = op_result();
        g_script.fail(L"task \\Microsoft\\Windows\\UpdateOrchestrator\\Schedule Scan: enable refused");
        check(write_pending_request(refused, why), L"refusal: request written");
        check(svc_process_restore_request(), L"refusal: request processed");
        ug_restore_ack ack;
        check(ug_read_ack(dir, ack, why), L"refusal: verdict written");
        check(ack.status == L"partial", L"refusal: verdict status is partial");
        check(ug_ack_exit_code(ack) == UG_EXIT_INCOMPLETE, L"refusal: exit code is 1");
        bool named = false;
        for (const auto& note : ack.notes) named = named || contains(note, L"enable refused");
        check(named, L"refusal: verdict names the refused task");
    }

    // 4. The WaaSMedicSvc exception: a successful restore that names the exception.
    {
        const std::wstring dir = make_case(root, L"exec_exception");
        ug_restore_request exempt = req;
        exempt.id = ug_new_request_id();
        g_script = op_result();
        g_script.summary = L"mode: allowed";
        g_script.except(L"exception: service WaaSMedicSvc is launch-protected (level 2); it stays disabled");
        check(write_pending_request(exempt, why), L"exception: request written");
        check(svc_process_restore_request(), L"exception: request processed");
        ug_restore_ack ack;
        check(ug_read_ack(dir, ack, why), L"exception: verdict written");
        check(ack.status == L"ok", L"exception: a documented exception still counts as success");
        check(ug_ack_exit_code(ack) == UG_EXIT_OK, L"exception: exit code is 0");
        bool mentioned = false;
        for (const auto& note : ack.notes) mentioned = mentioned || contains(note, L"launch-protected");
        check(mentioned, L"exception: the verdict explains the launch-protected service");
    }

    // 5. An expired request is refused without running anything.
    {
        const std::wstring dir = make_case(root, L"exec_expired");
        ug_restore_request stale = req;
        stale.id = ug_new_request_id();
        stale.created = now - 600;
        stale.expires = now - 300;
        g_script_called = false;
        // Written raw: ug_write_request would still accept it (the file is well
        // formed), and the guard's freshness check is what must refuse it.
        write_raw_utf8(dir + L"\\" + UG_REQUEST_FILE, ug_request_text(stale));
        check(svc_process_restore_request(), L"expired: the guard looks at the request");
        check(!g_script_called, L"expired: no restore is attempted");
        ug_restore_ack ack;
        check(ug_read_ack(dir, ack, why), L"expired: verdict written");
        check(ack.id == stale.id && ack.status == L"rejected", L"expired: verdict is rejected");
        check(ug_ack_exit_code(ack) == UG_EXIT_REFUSED, L"expired: exit code is 4");
        check(!file_exists(dir + L"\\" + UG_REQUEST_FILE), L"expired: the request is removed");
    }

    // 6. A request with a bad operation but a valid id still gets a verdict.
    {
        const std::wstring dir = make_case(root, L"exec_badop");
        ug_restore_request bad = req;
        bad.id = ug_new_request_id();
        write_raw_utf8(dir + L"\\" + UG_REQUEST_FILE,
                       L"Request=delete\r\nId=" + bad.id + L"\r\nCreated=" + std::to_wstring(now) +
                           L"\r\nExpires=" + std::to_wstring(now + 60) + L"\r\n");
        g_script_called = false;
        check(svc_process_restore_request(), L"bad op: the guard looks at the request");
        ug_restore_ack ack;
        check(ug_read_ack(dir, ack, why) && ack.status == L"rejected",
              L"bad op: the caller gets a rejected verdict instead of a timeout");
        check(!g_script_called, L"bad op: nothing is restored");
    }

    // 7. Garbage without an id is removed and produces no verdict.
    {
        const std::wstring dir = make_case(root, L"exec_garbage");
        write_raw_utf8(dir + L"\\" + UG_REQUEST_FILE, L"garbage");
        check(svc_process_restore_request(), L"garbage: the guard looks at the request");
        check(!file_exists(dir + L"\\" + UG_REQUEST_FILE), L"garbage: the file is removed");
        ug_restore_ack ack;
        check(!ug_read_ack(dir, ack, why), L"garbage: no verdict is written without an id");
    }

    // 8. No request means no work.
    {
        const std::wstring dir = make_case(root, L"exec_none");
        g_script_called = false;
        check(!svc_process_restore_request(), L"idle: no request, no work");
        check(!g_script_called, L"idle: the restore is not run");
    }
}

// ---------------------------------------------------------------- wait + exit codes

static void test_wait(const std::wstring& root) {
    const long long now = ug_now_seconds();
    ug_restore_request req;
    req.id = ug_new_request_id();
    req.allow = true;
    req.created = now;
    req.expires = now + 60;
    std::wstring why;

    // A guard on the other thread answers while the caller polls.
    {
        const std::wstring dir = make_case(root, L"wait_ok");
        g_script = op_result();
        g_script.summary = L"mode: allowed";
        guard_thread ctx;
        ctx.dir = dir;
        check(write_pending_request(req, why), L"wait: request written");
        HANDLE thread = CreateThread(nullptr, 0, guard_thread_proc, &ctx, 0, nullptr);
        ug_restore_ack ack;
        const bool got = ug_wait_for_ack(dir, req, 5000, 20, ack, why);
        if (thread) {
            WaitForSingleObject(thread, 5000);
            CloseHandle(thread);
        }
        check(got, L"wait: the caller receives the verdict");
        check(got && ack.id == req.id && ack.status == L"ok", L"wait: verdict belongs to this request");
        check(ctx.handled, L"wait: the guard thread handled the request");
    }

    // No guard: the wait times out and says so, and the request stays for a late guard.
    {
        const std::wstring dir = make_case(root, L"wait_timeout");
        check(write_pending_request(req, why), L"timeout: request written");
        ug_restore_ack ack;
        const ULONGLONG started = GetTickCount64();
        const bool got = ug_wait_for_ack(dir, req, 300, 20, ack, why);
        const ULONGLONG spent = GetTickCount64() - started;
        check(!got, L"timeout: no verdict, no success");
        check(spent >= 250 && spent < 3000, L"timeout: the wait is bounded by the timeout");
        check(file_exists(dir + L"\\" + UG_REQUEST_FILE), L"timeout: the request is left for a late guard");
    }

    // A verdict from an earlier request is not accepted.
    {
        const std::wstring dir = make_case(root, L"wait_stale");
        ug_restore_request first = req;
        first.id = ug_new_request_id();
        ug_restore_ack old;
        old.id = first.id;
        old.status = L"ok";
        old.mode = L"allowed";
        old.finished = now;
        check(ug_write_ack(dir, old, why), L"stale ack: an old verdict is on disk");
        check(write_pending_request(req, why), L"stale ack: new request written");
        ug_restore_ack ack;
        check(!ug_wait_for_ack(dir, req, 300, 20, ack, why), L"stale ack: another request's verdict is ignored");
    }

    // Exit codes.
    {
        ug_restore_ack ack;
        ack.id = L"abc";
        ack.finished = now;
        ack.status = L"ok";
        check(ug_ack_exit_code(ack) == 0, L"exit: ok is 0");
        ack.status = L"partial";
        check(ug_ack_exit_code(ack) == 1, L"exit: partial is 1");
        ack.status = L"failed";
        check(ug_ack_exit_code(ack) == 1, L"exit: failed is 1");
        ack.status = L"expired";
        check(ug_ack_exit_code(ack) == 4, L"exit: expired is 4");
        ack.status = L"rejected";
        check(ug_ack_exit_code(ack) == 4, L"exit: rejected is 4");
    }
}

// ---------------------------------------------------------------- progress protocol

static void test_progress_protocol(const std::wstring& root) {
    const long long now = ug_now_seconds();
    ug_restore_progress p;
    p.id = ug_new_request_id();
    p.allow = false;
    p.phase = L"applying";
    p.steps = 7;
    p.detail = L"task disabled: \\Microsoft\\Windows\\UpdateOrchestrator\\Schedule Scan";
    p.started = now - 30;
    p.updated = now - 2;
    std::wstring why;
    ug_restore_progress back;
    check(ug_parse_progress(ug_progress_text(p), back, why), L"progress: text round-trips");
    check(back.id == p.id && !back.allow && back.phase == L"applying" && back.steps == 7 && back.detail == p.detail &&
              back.started == p.started && back.updated == p.updated,
          L"progress: round-trip keeps every field");

    // The detail is one line by construction: a newline inside it would split the
    // entry into a line a reader could not use.
    ug_restore_progress multiline = p;
    multiline.detail = L"first line\r\nsecond line";
    check(ug_parse_progress(ug_progress_text(multiline), back, why) && back.detail == L"first linesecond line",
          L"progress: a newline inside the detail is stripped");

    check(!ug_parse_progress(L"", back, why), L"progress: an empty entry is rejected");
    check(!ug_parse_progress(L"Op=block\r\nPhase=applying\r\nSteps=1\r\nStarted=1\r\nUpdated=2\r\n", back, why),
          L"progress: an entry without an Id is rejected");
    check(!ug_parse_progress(L"Op=delete\r\nId=abcdef01\r\nPhase=applying\r\nSteps=1\r\nStarted=1\r\nUpdated=2\r\n",
                             back, why),
          L"progress: an unknown operation is rejected");
    check(!ug_parse_progress(L"Op=block\r\nId=abcdef01\r\nPhase=zombie\r\nSteps=1\r\nStarted=1\r\nUpdated=2\r\n",
                             back, why),
          L"progress: an unknown phase is rejected");
    check(!ug_parse_progress(L"Op=block\r\nId=abcdef01\r\nPhase=applying\r\nSteps=x\r\nStarted=1\r\nUpdated=2\r\n",
                             back, why),
          L"progress: a step count that is not a number is rejected");
    check(!ug_parse_progress(L"Op=block\r\nId=abcdef01\r\nPhase=applying\r\nSteps=1\r\nStarted=5\r\nUpdated=2\r\n",
                             back, why),
          L"progress: an update older than the start is rejected");
    check(ug_parse_progress(
              L"Op=block\r\nId=abcdef01\r\nPhase=applying\r\nSteps=1\r\nStarted=1\r\nUpdated=2\r\nFuture=x\r\n", back,
              why),
          L"progress: an unknown key is ignored so a newer writer cannot break an older reader");

    const std::wstring dir = make_case(root, L"progress_files");
    check(ug_write_progress(dir, p), L"progress: the guard publishes an entry");
    check(ug_read_progress(dir, back, why) && back.id == p.id && back.steps == 7, L"progress: the entry reads back");
    ug_remove_progress(dir);
    check(!ug_read_progress(dir, back, why), L"progress: the entry is removed when the verdict is published");
}

// ---------------------------------------------------------------- scripted guard for gate_op

static bool g_guard_available = true;

static bool stub_guard_ready(bool) {
    return g_guard_available;
}

static std::vector<std::wstring> g_lines;
static void collect_line(const std::wstring& line) {
    g_lines.push_back(line);
}

struct slow_guard {
    std::wstring dir;
    DWORD ack_after_ms = 0;  // 0: never answers (the guard is still working)
    DWORD life_ms = 4000;    // how long the thread lives when it never answers
    DWORD progress_every_ms = 100;
    bool publish_progress = true;
    std::wstring status = L"ok";
    std::wstring mode = L"blocked";
    bool answered = false;
};

// Stands in for the guard service loop: waits for the request, publishes one
// progress entry per interval, and answers with a verdict after ack_after_ms. The
// progress entry it leaves behind is removed with the verdict, like the real guard.
static DWORD WINAPI slow_guard_proc(LPVOID param) {
    auto* g = static_cast<slow_guard*>(param);
    for (int i = 0; i < 4000; ++i) {
        if (file_exists(g->dir + L"\\" + UG_REQUEST_FILE)) break;
        Sleep(5);
    }
    std::wstring text;
    std::wstring why;
    ug_restore_request req;
    if (!ug_read_file_text(g->dir + L"\\" + UG_REQUEST_FILE, UG_HANDSHAKE_MAX_REQUEST_BYTES, text, why) ||
        !ug_parse_request(text, req, why)) {
        return 0;
    }
    const ULONGLONG started = GetTickCount64();
    const long long epoch_started = ug_now_seconds();
    for (;;) {
        const ULONGLONG now = GetTickCount64();
        const DWORD limit = g->ack_after_ms != 0 ? g->ack_after_ms : g->life_ms;
        if (now - started >= limit) break;
        if (g->publish_progress) {
            ug_restore_progress p;
            p.id = req.id;
            p.allow = req.allow;
            p.phase = L"applying";
            p.steps = static_cast<int>((now - started) / g->progress_every_ms) + 1;
            p.detail = L"task disabled: step " + std::to_wstring(p.steps);
            p.started = epoch_started;
            p.updated = ug_now_seconds();
            ug_write_progress(g->dir, p);
        }
        Sleep(25);
    }
    if (g->ack_after_ms != 0) {
        ug_restore_ack ack;
        ack.id = req.id;
        ack.status = g->status;
        ack.mode = g->mode;
        ack.finished = ug_now_seconds();
        ack.notes.push_back(L"scripted verdict");
        std::wstring ack_why;
        ug_write_ack(g->dir, ack, ack_why);
        ug_remove_progress(g->dir);
        g->answered = true;
    }
    return 0;
}

static std::wstring steps_token(const std::wstring& line) {
    const size_t at = line.find(L" step");
    if (at == std::wstring::npos) return L"";
    size_t begin = at;
    while (begin > 0 && line[begin - 1] >= L'0' && line[begin - 1] <= L'9') --begin;
    return line.substr(begin, at - begin);
}

// ---------------------------------------------------------------- gate_op wait contract

static void test_gate_op(const std::wstring& root) {
    g_harness_guard_ready = stub_guard_ready;
    g_harness_nudge = stub_nudge;
    g_harness_progress_out = collect_line;

    // 1. The guard needs longer than the budget: the caller must say "pending", print
    //    progress, leave the request for the guard and exit 3 - never 0 and never a
    //    bare timeout with no output.
    {
        const std::wstring dir = make_case(root, L"gate_slow");
        g_lines.clear();
        slow_guard g;
        g.dir = dir;
        g.ack_after_ms = 6000;
        g.progress_every_ms = 120;
        HANDLE thread = CreateThread(nullptr, 0, slow_guard_proc, &g, 0, nullptr);
        op_result r;
        const ULONGLONG started = GetTickCount64();
        // Three seconds of budget: the caller reads progress once a second, so it
        // prints at least two lines even on a loaded machine.
        const int code = gate_op(true, false, r, 3);
        const ULONGLONG spent = GetTickCount64() - started;
        if (thread) {
            WaitForSingleObject(thread, 12000);
            CloseHandle(thread);
        }
        check(code == UG_EXIT_NO_VERDICT, L"gate: a slow guard ends the wait with exit 3");
        check(spent >= 2900 && spent < 8000, L"gate: exit 3 comes at the budget, not before it");
        bool pending = false, status = false, wait_hint = false;
        for (const auto& n : r.notes) {
            pending = pending || contains(n, L"pending, not failed");
            status = status || contains(n, L"run --status");
            wait_hint = wait_hint || contains(n, L"--wait=");
        }
        check(pending, L"gate: the message says pending, not failed");
        check(status, L"gate: the message says to re-run --status");
        check(wait_hint, L"gate: the message names --wait");
        check(!r.ok, L"gate: a pending transition is not reported as success");
        check(g_lines.size() >= 3, L"gate: a slow transition prints progress lines");
        bool saw_steps = false, saw_detail = false;
        std::vector<std::wstring> tokens;
        for (const auto& line : g_lines) {
            saw_steps = saw_steps || contains(line, L" step");
            saw_detail = saw_detail || contains(line, L"task disabled: step");
            const std::wstring token = steps_token(line);
            if (!token.empty() && std::find(tokens.begin(), tokens.end(), token) == tokens.end())
                tokens.push_back(token);
        }
        check(saw_steps && saw_detail, L"gate: progress lines carry the step count and the last step");
        check(tokens.size() >= 2, L"gate: progress lines show the transition moving, not one frozen line");
        check(g.answered, L"gate: the guard finished the work after the caller gave up");
        check(file_exists(dir + L"\\" + UG_ACK_FILE), L"gate: the verdict lands after exit 3");
        check(file_exists(dir + L"\\" + UG_REQUEST_FILE), L"gate: the request is left for a late guard");
        if (GetEnvironmentVariableW(L"UG_SHOW_PROGRESS", nullptr, 0) > 0) {
            wprintf(L"--- the caller saw ---\n");
            for (const auto& line : g_lines) wprintf(L"%s", line.c_str());
            wprintf(L"--- exit 3 notes ---\n");
            for (const auto& note : r.notes) wprintf(L"%s\n", note.c_str());
        }
    }

    // 2. A verdict inside the budget: exit 0, as soon as the verdict is there.
    {
        const std::wstring dir = make_case(root, L"gate_ok");
        g_lines.clear();
        slow_guard g;
        g.dir = dir;
        g.ack_after_ms = 250;
        g.mode = L"allowed";
        HANDLE thread = CreateThread(nullptr, 0, slow_guard_proc, &g, 0, nullptr);
        op_result r;
        const ULONGLONG started = GetTickCount64();
        const int code = gate_op(true, false, r, 30);
        const ULONGLONG spent = GetTickCount64() - started;
        if (thread) {
            WaitForSingleObject(thread, 8000);
            CloseHandle(thread);
        }
        check(code == UG_EXIT_OK, L"gate: an ok verdict is exit 0");
        check(r.ok && contains(r.summary, L"mode: allowed"), L"gate: the verdict's mode is reported");
        check(spent < 3000, L"gate: exit 0 does not wait for the budget");
    }

    // 3. The repeat that the live run measured: the machine is already in the
    //    requested state, so the guard answers in well under a second. The default
    //    budget must not add latency to it.
    {
        const std::wstring dir = make_case(root, L"gate_already_blocked");
        g_lines.clear();
        slow_guard g;
        g.dir = dir;
        g.ack_after_ms = 150;
        g.mode = L"blocked";
        HANDLE thread = CreateThread(nullptr, 0, slow_guard_proc, &g, 0, nullptr);
        op_result r;
        const ULONGLONG started = GetTickCount64();
        const int code = gate_op(false, false, r, UG_WAIT_DEFAULT_S);
        const ULONGLONG spent = GetTickCount64() - started;
        if (thread) {
            WaitForSingleObject(thread, 8000);
            CloseHandle(thread);
        }
        check(code == UG_EXIT_OK, L"repeat: an already-applied request is exit 0");
        check(spent < 2000, L"repeat: an already-applied request returns fast");
        check(contains(r.summary, L"mode: blocked"), L"repeat: the verdict keeps the requested mode");
    }

    // 4. The guard reports a partial restore: exit 1, and the note says why.
    {
        const std::wstring dir = make_case(root, L"gate_partial");
        g_lines.clear();
        slow_guard g;
        g.dir = dir;
        g.ack_after_ms = 150;
        g.status = L"partial";
        g.mode = L"partial";
        HANDLE thread = CreateThread(nullptr, 0, slow_guard_proc, &g, 0, nullptr);
        op_result r;
        const int code = gate_op(true, false, r, 10);
        if (thread) {
            WaitForSingleObject(thread, 8000);
            CloseHandle(thread);
        }
        check(code == UG_EXIT_INCOMPLETE, L"gate: a partial verdict is exit 1");
        check(!r.ok, L"gate: a partial verdict is not success");
        bool named = false;
        for (const auto& n : r.notes) named = named || contains(n, L"the guard reported: partial");
        check(named, L"gate: the note names the verdict");
    }

    // 5. The guard refuses the request (malformed, expired, wrong ACL): exit 4.
    {
        const std::wstring dir = make_case(root, L"gate_refused");
        g_lines.clear();
        slow_guard g;
        g.dir = dir;
        g.ack_after_ms = 150;
        g.status = L"rejected";
        g.mode = L"unchanged";
        HANDLE thread = CreateThread(nullptr, 0, slow_guard_proc, &g, 0, nullptr);
        op_result r;
        const int code = gate_op(true, false, r, 10);
        if (thread) {
            WaitForSingleObject(thread, 8000);
            CloseHandle(thread);
        }
        check(code == UG_EXIT_REFUSED, L"gate: a refused request is exit 4");
        check(!r.ok, L"gate: a refused request is not success");
    }

    // 6. A progress entry from another request is never shown as this one's work.
    {
        const std::wstring dir = make_case(root, L"gate_foreign_progress");
        g_lines.clear();
        ug_restore_progress foreign;
        foreign.id = L"deadbeefdeadbeef";
        foreign.allow = true;
        foreign.phase = L"applying";
        foreign.steps = 5;
        foreign.detail = L"someone else's task";
        foreign.started = ug_now_seconds() - 10;
        foreign.updated = ug_now_seconds();
        ug_write_progress(dir, foreign);
        slow_guard g;
        g.dir = dir;
        g.ack_after_ms = 150;
        g.publish_progress = false;
        g.mode = L"allowed";
        HANDLE thread = CreateThread(nullptr, 0, slow_guard_proc, &g, 0, nullptr);
        op_result r;
        const int code = gate_op(true, false, r, 10);
        if (thread) {
            WaitForSingleObject(thread, 8000);
            CloseHandle(thread);
        }
        check(code == UG_EXIT_OK, L"foreign progress: the verdict still decides the exit code");
        check(g_lines.size() == 1, L"foreign progress: only the opening line is printed");
    }

    // 7. --wait parsing: whole seconds only, inside the documented range.
    {
        long long seconds = 0;
        check(parse_wait_seconds(L"900", seconds) && seconds == 900, L"wait: 900 is accepted");
        check(parse_wait_seconds(L"10", seconds) && seconds == 10, L"wait: the minimum is accepted");
        check(parse_wait_seconds(L"3600", seconds) && seconds == 3600, L"wait: the maximum is accepted");
        check(!parse_wait_seconds(L"9", seconds), L"wait: below the minimum is refused");
        check(!parse_wait_seconds(L"3601", seconds), L"wait: above the maximum is refused");
        check(!parse_wait_seconds(L"", seconds), L"wait: an empty value is refused");
        check(!parse_wait_seconds(L"1m", seconds), L"wait: minutes are not guessed");
        check(!parse_wait_seconds(L"-5", seconds), L"wait: a negative value is refused");
        check(UG_WAIT_DEFAULT_S >= 300, L"wait: the default budget covers the measured 273 s worst case");
        check(UG_WAIT_DEFAULT_S == 600, L"wait: the documented default is 600 s");
        check(UG_WAIT_MIN_S < UG_WAIT_DEFAULT_S && UG_WAIT_DEFAULT_S < UG_WAIT_MAX_S,
              L"wait: the default sits inside the accepted range");
    }

    // 8. The command line itself: the default budget reaches gate_op, --wait= wins,
    //    and a malformed option is refused before the guard is asked (exit 4).
    {
        std::vector<std::wstring> args;
        args.push_back(L"--block");
        gate_args parsed = parse_gate_args(args);
        check(parsed.ok && !parsed.allow && parsed.wait_s == UG_WAIT_DEFAULT_S,
              L"args: --block alone waits the documented default");

        args.push_back(L"--wait=900");
        parsed = parse_gate_args(args);
        check(parsed.ok && parsed.wait_s == 900, L"args: --wait=900 overrides the budget");

        args.clear();
        args.push_back(L"--allow");
        args.push_back(L"--wait=9");
        parsed = parse_gate_args(args);
        check(!parsed.ok && contains(parsed.error, L"--wait expects"), L"args: a budget below the minimum is refused");

        args[1] = L"--wait=abc";
        parsed = parse_gate_args(args);
        check(!parsed.ok && contains(parsed.error, L"--wait expects"), L"args: a budget that is not a number is refused");

        args[1] = L"--wait=";
        parsed = parse_gate_args(args);
        check(!parsed.ok, L"args: an empty budget is refused");

        args[1] = L"--status";
        parsed = parse_gate_args(args);
        check(!parsed.ok && contains(parsed.error, L"unknown argument"), L"args: an unknown option is refused");

        args.clear();
        args.push_back(L"--allow");
        parsed = parse_gate_args(args);
        check(parsed.ok && parsed.allow, L"args: --allow asks for allow");
        check(k_exit_usage == 2, L"args: a command line error has its own documented code");
        check(k_exit_usage != UG_EXIT_OK && k_exit_usage != UG_EXIT_INCOMPLETE &&
                  k_exit_usage != UG_EXIT_NO_VERDICT && k_exit_usage != UG_EXIT_REFUSED,
              L"args: the usage code cannot be mistaken for a verdict state");
    }
}

// ---------------------------------------------------------------- pending message

static std::wstring join_lines(const std::vector<std::wstring>& lines) {
    std::wstring text;
    for (const auto& line : lines) {
        if (!text.empty()) text += L"\n";
        text += line;
    }
    return text;
}

static bool all_short(const std::vector<std::wstring>& lines, size_t max_len) {
    for (const auto& line : lines) {
        if (line.size() > max_len) return false;
    }
    return true;
}

static void test_pending_message(const std::wstring& root) {
    const std::wstring dir = make_case(root, L"pending_message");
    const long long now = ug_now_seconds();
    std::wstring why;

    ug_restore_request req;
    req.id = ug_new_request_id();
    req.allow = false;
    req.created = now;
    req.expires = now + 240;
    check(write_pending_request(req, why), L"pending: request written for the message");
    std::vector<std::wstring> lines = pending_lines(req, 600, nullptr);
    std::wstring text = join_lines(lines);
    check(contains(text, L"still applying the block"), L"pending: the lines name the operation");
    check(contains(text, L"after 10m 0s"), L"pending: the lines name the budget it spent");
    check(contains(text, L"pending, not failed"), L"pending: the lines say pending, not failed");
    check(contains(text, L"still queued"), L"pending: the lines say the request is still queued");
    check(contains(text, L"run --status"), L"pending: the lines say how to see the result");
    check(contains(text, L"--wait="), L"pending: the lines name the override");
    check(!contains(text, L"no verdict within") && !contains(text, L"did not answer"),
          L"pending: the lines do not accuse the guard of failing");
    check(lines.size() >= 4, L"pending: one short line per fact, not one long paragraph");
    check(all_short(lines, 108), L"pending: every line fits the window's result card");

    ug_restore_progress last;
    last.id = req.id;
    last.allow = false;
    last.steps = 12;
    last.detail = L"task disabled: X";
    last.started = now - 40;
    last.updated = ug_now_seconds() - 6;
    lines = pending_lines(req, 600, &last);
    text = join_lines(lines);
    check(contains(text, L"last progress ") && contains(text, L"ago: 12 steps"),
          L"pending: the last progress age and step count are named");
    check(contains(text, L" - task disabled: X"), L"pending: the last step is named");

    ug_restore_request expired = req;
    expired.id = ug_new_request_id();
    expired.created = now - 600;
    expired.expires = now - 300;
    write_raw_utf8(dir + L"\\" + UG_REQUEST_FILE, ug_request_text(expired));
    text = join_lines(pending_lines(expired, 600, nullptr));
    check(contains(text, L"expired before the guard started it"), L"pending: an expired request is named");

    ug_restore_request other = req;
    other.id = ug_new_request_id();
    write_raw_utf8(dir + L"\\" + UG_REQUEST_FILE, ug_request_text(other));
    text = join_lines(pending_lines(req, 600, nullptr));
    check(contains(text, L"another request is on disk now"), L"pending: a concurrent request is named");

    DeleteFileW((dir + L"\\" + UG_REQUEST_FILE).c_str());
    text = join_lines(pending_lines(req, 600, nullptr));
    check(contains(text, L"no longer on disk"), L"pending: a consumed request is named");
}

// ---------------------------------------------------------------- guard publishes progress

static bool g_progress_at_start = false;
static bool g_progress_after_step = false;

static op_result progress_writing_gate_op(bool allow, bool force) {
    (void)allow;
    (void)force;
    ug_restore_progress p;
    std::wstring why;
    g_progress_at_start =
        ug_read_progress(g_data_dir, p, why) && p.phase == L"accepted" && p.steps == 0 && !p.id.empty();
    op_result r;
    r.note(L"service wuauserv: stopped and disabled");
    g_progress_after_step = ug_read_progress(g_data_dir, p, why) && p.phase == L"applying" && p.steps == 1 &&
                            contains(p.detail, L"wuauserv");
    r.note(L"task disabled: \\Microsoft\\Windows\\UpdateOrchestrator\\Schedule Scan");
    return r;
}

static void test_guard_progress(const std::wstring& root) {
    const std::wstring dir = make_case(root, L"guard_progress");
    const long long now = ug_now_seconds();
    ug_restore_request req;
    req.id = ug_new_request_id();
    req.allow = false;
    req.created = now;
    req.expires = now + 60;
    std::wstring why;
    g_harness_gate_op = progress_writing_gate_op;
    check(write_pending_request(req, why), L"guard progress: request written");
    check(svc_process_restore_request(), L"guard progress: the request is processed");
    check(g_progress_at_start, L"guard progress: the entry exists before the first step, as accepted");
    check(g_progress_after_step, L"guard progress: every recorded line becomes one step");
    check(!file_exists(dir + L"\\" + UG_PROGRESS_FILE), L"guard progress: the entry is removed with the verdict");
    ug_restore_ack ack;
    check(ug_read_ack(dir, ack, why) && ack.status == L"ok", L"guard progress: the verdict is still written");
    check(g_progress.id.empty() && g_progress.steps == 0, L"guard progress: the publisher is reset afterwards");
    g_harness_gate_op = scripted_gate_op;
}

// ---------------------------------------------------------------- transition view in --status

static void test_transition_view(const std::wstring& root) {
    {
        make_case(root, L"transition_none");
        check(transition_status_text().empty(), L"status view: no transition, no line");
    }
    {
        const std::wstring dir = make_case(root, L"transition_running");
        ug_restore_progress p;
        p.id = ug_new_request_id();
        p.allow = false;
        p.phase = L"applying";
        p.steps = 4;
        p.detail = L"task disabled: X";
        p.started = ug_now_seconds() - 40;
        p.updated = ug_now_seconds() - 3;
        ug_write_progress(dir, p);
        const std::wstring text = transition_status_text();
        check(contains(text, L"in progress") && contains(text, L"block") && contains(text, L"4 steps"),
              L"status view: a running transition is shown");
        check(contains(text, L"last step 3s ago"), L"status view: the line says when the guard last moved");
        check(contains(text, L"task disabled: X"), L"status view: the line names the last step");
    }
    {
        const std::wstring dir = make_case(root, L"transition_finished");
        ug_restore_progress p;
        p.id = ug_new_request_id();
        p.allow = true;
        p.phase = L"finishing";
        p.steps = 3;
        p.started = ug_now_seconds() - 900;
        p.updated = ug_now_seconds() - 700;
        ug_write_progress(dir, p);
        ug_restore_ack ack;
        ack.id = p.id;
        ack.status = L"ok";
        ack.mode = L"allowed";
        ack.finished = ug_now_seconds() - 700;
        std::wstring why;
        check(ug_write_ack(dir, ack, why), L"status view: a verdict is on disk");
        const std::wstring text = transition_status_text();
        check(contains(text, L"finished with status ok"), L"status view: a finished transition is named as finished");
        check(!contains(text, L"stopped") && !contains(text, L"no verdict"),
              L"status view: a finished transition is not reported as stopped");
    }
    {
        const std::wstring dir = make_case(root, L"transition_abandoned");
        ug_restore_progress p;
        p.id = ug_new_request_id();
        p.allow = false;
        p.phase = L"applying";
        p.steps = 9;
        p.started = ug_now_seconds() - 900;
        p.updated = ug_now_seconds() - 900;
        ug_write_progress(dir, p);
        const std::wstring text = transition_status_text();
        check(contains(text, L"left no verdict"), L"status view: an abandoned transition says so");
    }
    {
        const std::wstring dir = make_case(root, L"transition_queued");
        ug_restore_request req;
        req.id = ug_new_request_id();
        req.allow = true;
        req.created = ug_now_seconds();
        req.expires = req.created + 60;
        std::wstring why;
        check(write_pending_request(req, why), L"status view: a request is queued");
        check(contains(transition_status_text(), L"queued for the guard"), L"status view: a queued request is shown");
    }
}

// ---------------------------------------------------------------- status counters

static void test_counters(const std::wstring& root) {
    const long long now = ug_now_seconds();
    const std::wstring dir = make_case(root, L"counters");

    // A caller that measured 19/23 publishes it.
    g_tasks_disabled = 19;
    g_tasks_total = 23;
    g_tasks_measured_at = now - 5;
    g_tasks_stale = false;
    write_status_file();
    published_counters p = read_published_counters();
    check(p.present && p.disabled == 19 && p.total == 23, L"counters: a measurement is published");
    check(!p.stale && p.measured_at == now - 5, L"counters: the measurement time is published with it");

    // A process that never measured (the 1.1.0 service with 23/23 in memory) writes
    // status.ini and must not overwrite the fresher numbers.
    g_tasks_disabled = 23;
    g_tasks_total = 23;
    g_tasks_measured_at = 0;
    g_tasks_stale = true;
    write_status_file();
    p = read_published_counters();
    check(p.present && p.disabled == 19 && p.total == 23,
          L"counters: an older in-memory copy does not overwrite a fresher measurement");
    check(p.measured_at == now - 5, L"counters: the older writer keeps the fresher timestamp");

    // A new measurement wins.
    g_tasks_disabled = 20;
    g_tasks_total = 23;
    g_tasks_measured_at = now;
    g_tasks_stale = false;
    write_status_file();
    p = read_published_counters();
    check(p.disabled == 20 && p.measured_at == now, L"counters: a newer measurement replaces the old one");

    // A pass that could not measure keeps the numbers but marks them stale.
    g_tasks_stale = true;
    write_status_file();
    p = read_published_counters();
    check(p.stale, L"counters: a failed measurement is published as stale");
    check(p.disabled == 20 && p.measured_at == now, L"counters: a failed measurement keeps the last numbers");
    const std::wstring text = read_text(dir + L"\\status.ini");
    check(contains(text, L"tasks_stale=1"), L"counters: status.ini says stale=1");
    check(contains(text, L"tasks_measured_at=" + std::to_wstring(now)),
          L"counters: status.ini carries the measurement time");

    // A 1.1.0 status.ini (no timestamp) is not treated as a measurement, and a writer
    // with no measurement of its own publishes "unknown" instead of a made-up 0/0.
    const std::wstring legacy = make_case(root, L"counters_legacy");
    write_raw_utf8(legacy + L"\\status.ini",
                   L"mode=blocked\r\nsvc=wuauserv=4\r\ntasks_disabled=23\r\ntasks_total=23\r\n");
    p = read_published_counters();
    check(!p.present, L"counters: a status.ini without a timestamp is not a measurement");
    g_tasks_disabled = 0;
    g_tasks_total = 0;
    g_tasks_measured_at = 0;
    g_tasks_stale = true;
    write_status_file();
    p = read_published_counters();
    check(!p.present, L"counters: without any measurement there is nothing to publish");
    check(contains(read_text(legacy + L"\\status.ini"), L"tasks_stale=1"),
          L"counters: without any measurement the file says stale, not fresh 0/0");
    p = read_published_counters();
    check(!p.present, L"counters: without any measurement there is nothing to publish");
    check(contains(read_text(legacy + L"\\status.ini"), L"tasks_stale=1"),
          L"counters: without any measurement the file says stale, not fresh 0/0");
}

static void test_counter_view(const std::wstring& root) {
    (void)root;
    const long long now = 1700000000;
    counter_view view = evaluate_counters(23, false, now - 10, now);
    check(view.fresh && view.usable && view.age_s == 10, L"view: a ten-second-old measurement is current");
    view = evaluate_counters(23, false, now - 500, now);
    check(!view.fresh && view.usable, L"view: an eight-minute-old measurement is usable but no longer fresh");
    view = evaluate_counters(23, false, now - 4000, now);
    check(!view.fresh && !view.usable, L"view: an hour-old measurement decides nothing");
    view = evaluate_counters(23, true, now, now);
    check(!view.fresh && !view.usable, L"view: a stale flag wins over a fresh timestamp");
    view = evaluate_counters(0, false, now, now);
    check(!view.fresh && !view.usable && view.age_s < 0, L"view: no counters means no measurement");
    view = evaluate_counters(23, false, now + 500, now);
    check(view.fresh && view.age_s == 0, L"view: a clock that jumped back still reads as current");
}

// ---------------------------------------------------------------- mode + classification

static void test_mode_and_service_rules() {
    check(derive_gate_mode(3, 3, 1, 23, 0) == gate_mode::blocked, L"mode: all services and tasks off is blocked");
    check(derive_gate_mode(3, 1, 1, 23, 23) == gate_mode::allowed,
          L"mode: the launch-protected service is exempt, so the gate is allowed");
    check(derive_gate_mode(3, 0, 0, 23, 23) == gate_mode::allowed, L"mode: everything restored is allowed");
    check(derive_gate_mode(3, 1, 0, 23, 23) == gate_mode::partial,
          L"mode: a disabled service that could be restored is partial");
    check(derive_gate_mode(3, 1, 1, 23, 21) == gate_mode::partial, L"mode: enabled tasks make it partial");
    check(derive_gate_mode(2, 0, 0, 23, 23) == gate_mode::partial, L"mode: an unreadable service is partial");

    check(classify_service_restore(true, 3, 3, 0, 0) == service_restore::restored, L"service: matching start is restored");
    check(classify_service_restore(true, 4, 3, ERROR_ACCESS_DENIED, 2) == service_restore::protected_denied,
          L"service: denied on a launch-protected service is the documented exception");
    check(classify_service_restore(true, 4, 3, ERROR_ACCESS_DENIED, 0) == service_restore::refused,
          L"service: denied on an unprotected service is a failure");
    check(classify_service_restore(true, 4, 3, ERROR_INVALID_DATA, 2) == service_restore::refused,
          L"service: a failed verification is not explained away");
    check(classify_service_restore(false, 0, 3, 0, 0) == service_restore::unverified,
          L"service: an unreadable service is unverified");
}

// ---------------------------------------------------------------- recovery actions

static void test_recovery(const std::wstring& repo) {
    SERVICE_FAILURE_ACTIONSW good = {};
    good.dwResetPeriod = 24 * 60 * 60;
    good.lpsaActions = const_cast<SC_ACTION*>(ug_recovery_actions());
    good.cActions = 3;
    check(ug_recovery_actions_ok(&good), L"recovery: the expected three restarts verify");

    SERVICE_FAILURE_ACTIONSW wrong_reset = good;
    wrong_reset.dwResetPeriod = 0;
    check(!ug_recovery_actions_ok(&wrong_reset), L"recovery: a zero reset period is refused");

    SERVICE_FAILURE_ACTIONSW wrong_count = good;
    wrong_count.cActions = 2;
    check(!ug_recovery_actions_ok(&wrong_count), L"recovery: a missing action is refused");

    SC_ACTION actions[3] = {{SC_ACTION_RESTART, 5000}, {SC_ACTION_RESTART, 60000}, {SC_ACTION_RESTART, 60}};
    SERVICE_FAILURE_ACTIONSW wrong_delay = good;
    wrong_delay.lpsaActions = actions;
    check(!ug_recovery_actions_ok(&wrong_delay), L"recovery: a wrong delay is refused");

    SERVICE_FAILURE_ACTIONSW empty = {};
    check(!ug_recovery_actions_ok(&empty), L"recovery: a service without actions is refused");
    check(!ug_recovery_actions_ok(nullptr), L"recovery: a missing block is refused");

    // Both TUs must go through the one shared service module, which registers and
    // verifies the recovery actions once; neither file builds its own copy.
    const std::wstring setup_text = read_text(repo + L"\\installer.cpp");
    const std::wstring app_text = read_text(repo + L"\\guard_service.cpp");
    const std::wstring ctl_text = read_text(repo + L"\\service_ctl.h");
    check(contains(setup_text, L"#include \"service_ctl.h\"") && contains(app_text, L"#include \"service_ctl.h\""),
          L"recovery: both translation units include the shared header");
    check(contains(setup_text, L"ug_service_ctl::install(") &&
              contains(ctl_text, L"ug_set_service_recovery(svc.get())"),
          L"recovery: the installer registers and verifies the actions");
    check(contains(app_text, L"ug_service_ctl::install(") &&
              contains(ctl_text, L"ug_verify_service_recovery(svc.get()"),
          L"recovery: --install-guard registers and verifies the actions");
    check(!contains(setup_text, L"ChangeServiceConfig2W(svc, SERVICE_CONFIG_FAILURE_ACTIONS") &&
              !contains(app_text, L"ChangeServiceConfig2W(svc, SERVICE_CONFIG_FAILURE_ACTIONS"),
          L"recovery: neither file builds its own failure-actions block");
}

#endif

// ---------------------------------------------------------------- real-ACL direction

#ifdef UG_TEST_REAL_ACL
static void test_real_acl(const std::wstring& root) {
    const std::wstring dir = make_case(root, L"real_acl");
    const std::wstring path = dir + L"\\probe.txt";
    write_raw_utf8(path, L"probe");
    std::wstring why;
    check(!ug_dir_acl_is_locked(dir), L"acl: an ordinary temp folder is not locked");
    check(!ug_file_is_admin_only(path, why), L"acl: a file the user owns is not administrator-only");
    ug_restore_request req;
    req.id = ug_new_request_id();
    req.created = ug_now_seconds();
    req.expires = req.created + 60;
    check(!write_pending_request(req, why), L"acl: writing a request into an unlocked folder is refused");
    check(!file_exists(dir + L"\\" + UG_REQUEST_FILE), L"acl: no request is left behind");

    // A well-formed request planted in an unlocked folder must be refused by the
    // guard, and the caller must get a verdict instead of a timeout.
    write_raw_utf8(dir + L"\\" + UG_REQUEST_FILE, ug_request_text(req));
    g_script_called = false;
    check(svc_process_restore_request(), L"acl: the guard looks at the planted request");
    check(!g_script_called, L"acl: the planted request does not run a restore");
    ug_restore_ack ack;
    check(ug_read_ack(dir, ack, why) && ack.status == L"rejected", L"acl: the guard answers rejected");
    check(!file_exists(dir + L"\\" + UG_REQUEST_FILE), L"acl: the planted request is removed");
}
#endif

int wmain(int argc, wchar_t** argv) {
    setvbuf(stdout, nullptr, _IONBF, 0);
    const std::wstring root = temp_root();
    const std::wstring repo = argc > 1 ? argv[1] : L".";
    g_data_dir = root;

#ifdef UG_TEST_REAL_ACL
    wprintf(L"real-ACL build (fail-closed direction)\n");
    test_real_acl(root);
#else
    wprintf(L"stubbed-ACL build (protocol, executor, wait, counters, rules)\n");
    g_harness_gate_op = scripted_gate_op;
    g_harness_nudge = stub_nudge;
    g_harness_activity = stub_activity;
    test_protocol(root);
    test_executor(root);
    test_wait(root);
    test_progress_protocol(root);
    test_gate_op(root);
    test_pending_message(root);
    test_guard_progress(root);
    test_transition_view(root);
    test_counters(root);
    test_counter_view(root);
    test_mode_and_service_rules();
    test_recovery(repo);
#endif

    wprintf(L"%d checks, %d failed\n", g_pass + g_fail, g_fail);
    return g_fail == 0 ? 0 : 1;
}
