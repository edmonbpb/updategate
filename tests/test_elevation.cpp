// language: C++, file: test_elevation.cpp, target: Windows 10/11 x64, MSVC
// The elevation path, without a UAC prompt and without touching the machine:
//
//  * which operations need an administrator token and which do not;
//  * the launch of the elevated child through an injected launcher, including the
//    cancel path, a refused launch, a timeout and the exit code and notes the child
//    reports back through the data folder;
//  * the pending state machine the window paints while it waits, and the fact that
//    a second click during a pending operation is ignored;
//  * the notes card actually painting the pending state.
//
// Nothing here runs the built binaries, opens a real service or touches
// C:\ProgramData\UpdateGate: the data folder is a temporary directory and the
// launcher is a function this file supplies.
#include "aclcheck.h"
// The data folder is a temporary directory: the ACL predicates are stubbed the way
// the other file-backed harnesses stub them, so ensure_data_dir() succeeds there.
#define ug_secure_data_dir(path) (true)
#define wWinMain updategate_entry_unused
#include "ug_app_unit.h"
#undef wWinMain

#include <cstdio>
#include <cstring>
#include <string>
#include <vector>

static int g_checks = 0;
static int g_failures = 0;

static void check(bool ok, const char* what) {
    g_checks++;
    if (!ok) {
        g_failures++;
        std::printf("FAIL: %s\n", what);
    }
}

static std::wstring make_temp_dir() {
    wchar_t base[MAX_PATH] = {};
    GetTempPathW(MAX_PATH, base);
    wchar_t dir[MAX_PATH] = {};
    swprintf_s(dir, L"%sug-elevation-%lu", base, GetCurrentProcessId());
    CreateDirectoryW(dir, nullptr);
    return dir;
}

// ---------------------------------------------------------------- the fake child

// The harness decides the elevation answer: a CI runner's own process is already
// elevated, and the launch path has to be drivable there too.
static bool never_elevated() { return false; }

static ug_elevation::launch_request g_request;
static int g_launch_calls = 0;
static ug_elevation::launch_result g_answer;
static std::vector<std::wstring> g_child_notes;
static bool g_child_writes_report = true;
static ug_elevation::phase g_phase_at_notify = ug_elevation::phase::idle;

// The nonce the window put on the child's command line: the fake child reports
// through it exactly the way the real one does.
static std::wstring nonce_from(const std::wstring& args) {
    const size_t at = args.find(L"--report=");
    if (at == std::wstring::npos) return {};
    const size_t end = args.find(L' ', at);
    return args.substr(at + 9, end == std::wstring::npos ? std::wstring::npos : end - (at + 9));
}

static ug_elevation::launch_result fake_launcher(const ug_elevation::launch_request& req) {
    g_launch_calls++;
    g_request = req;
    if (req.notify) {
        req.notify(req.context);
        g_phase_at_notify = g_pending.p;
    }
    if (g_child_writes_report && g_answer.status == ug_elevation::launch_status::started)
        ug_elevation::write_result(nonce_from(req.args), (int)g_answer.exit_code, g_child_notes);
    return g_answer;
}

// The window's own message pump re-entering activate() while the child runs: the
// second click must not start a second operation.
static ug_elevation::launch_result reentrant_launcher(const ug_elevation::launch_request& req) {
    g_launch_calls++;
    g_request = req;
    activate(nullptr, ui::id_allow);
    return g_answer;
}

static void reset_launch(ug_elevation::launch_status status, DWORD exit_code = 0, DWORD error = 0) {
    g_launch_calls = 0;
    g_request = ug_elevation::launch_request();
    g_answer = ug_elevation::launch_result();
    g_answer.status = status;
    g_answer.exit_code = exit_code;
    g_answer.error = error;
    g_child_notes.clear();
    g_child_writes_report = true;
    g_phase_at_notify = ug_elevation::phase::idle;
    g_pending = ug_elevation::pending_op();
    DeleteFileW(data_path(L"last_op.txt").c_str());
}

// ---------------------------------------------------------------- the decision

static void test_decision() {
    std::printf("-- which operations need an administrator token\n");
    check(ug_elevation::requires_elevation(ug_elevation::action::block), "block needs elevation");
    check(ug_elevation::requires_elevation(ug_elevation::action::allow), "allow needs elevation");
    check(ug_elevation::requires_elevation(ug_elevation::action::install_guard),
          "installing the guard needs elevation");
    check(ug_elevation::requires_elevation(ug_elevation::action::remove_guard),
          "removing the guard needs elevation");
    check(!ug_elevation::requires_elevation(ug_elevation::action::none),
          "reading the status, the run-at-login toggle and the log viewer do not");

    check(wcscmp(ug_elevation::switch_for(ug_elevation::action::block), L"--block") == 0, "block switch");
    check(wcscmp(ug_elevation::switch_for(ug_elevation::action::allow), L"--allow") == 0, "allow switch");
    check(wcscmp(ug_elevation::switch_for(ug_elevation::action::install_guard), L"--install-guard") == 0,
          "install-guard switch");
    check(wcscmp(ug_elevation::switch_for(ug_elevation::action::remove_guard), L"--remove-guard") == 0,
          "remove-guard switch");
    check(*ug_elevation::switch_for(ug_elevation::action::none) == L'\0', "no switch for a non-privileged action");

    // The four privileged operations are exactly the four switches that change the
    // machine; --status, --tray and --enforce are not among them.
    const wchar_t* privileged[] = {L"--block", L"--allow", L"--install-guard", L"--remove-guard"};
    int privileged_count = 0;
    for (const wchar_t* sw : privileged)
        for (auto a : {ug_elevation::action::block, ug_elevation::action::allow,
                       ug_elevation::action::install_guard, ug_elevation::action::remove_guard})
            if (wcscmp(ug_elevation::switch_for(a), sw) == 0) privileged_count++;
    check(privileged_count == 4, "the privileged set is exactly the four machine-changing switches");
    check(wcscmp(ug_elevation::switch_for(ug_elevation::action::none), L"--status") != 0 &&
              wcscmp(ug_elevation::switch_for(ug_elevation::action::none), L"--tray") != 0,
          "reading the status and the tray start are not privileged");

    // The window asks the probe, not the token, so the launch path is drivable on a
    // runner whose own process is already elevated.
    check(ug_elevation::current_probe() == &never_elevated, "the harness decides the elevation answer");
    ug_elevation::set_probe(nullptr);
    check(ug_elevation::current_probe() == &ug_elevation::process_is_elevated,
          "and the product's own probe is what a cleared override restores");
    ug_elevation::set_probe(&never_elevated);
}

// ---------------------------------------------------------------- the report file

static void test_report_file() {
    std::printf("-- the notes and exit code the child leaves behind\n");
    const std::wstring nonce = ug_elevation::new_nonce();
    check(!nonce.empty(), "a nonce is generated");
    check(ug_elevation::new_nonce() != nonce, "two nonces differ");

    DeleteFileW(data_path(L"last_op.txt").c_str());
    check(!ug_elevation::read_result(nonce).present, "no file, no result");

    std::vector<std::wstring> notes = {L"mode: blocked", L"applied by the guard service, as SYSTEM"};
    check(ug_elevation::write_result(nonce, 0, notes), "the child writes its report");
    ug_elevation::reported_result read = ug_elevation::read_result(nonce);
    check(read.present, "the parent reads it back");
    check(read.exit_code == 0, "with the exit code");
    check(read.notes.size() == 2 && read.notes[0] == notes[0] && read.notes[1] == notes[1],
          "and the notes in the order the CLI printed them");

    // A file left by an earlier operation is not this operation's answer.
    ug_elevation::reported_result stale = ug_elevation::read_result(L"another-nonce");
    check(!stale.present, "a report from another operation is ignored");
    check(stale.notes.empty() && stale.exit_code == 0, "and contributes nothing");

    // A note with a line break stays one note.
    std::vector<std::wstring> multiline = {L"first line\r\nsecond line"};
    check(ug_elevation::write_result(nonce, 5, multiline), "a note with a line break is written");
    read = ug_elevation::read_result(nonce);
    check(read.present && read.exit_code == 5, "the exit code survives");
    check(read.notes.size() == 1, "and the note is still one note");
    check(read.notes.size() == 1 && read.notes[0].find(L'\n') == std::wstring::npos,
          "with no line break left in it");
}

// ---------------------------------------------------------------- the launch

static void test_cancelled() {
    std::printf("-- a dismissed UAC prompt changes nothing\n");
    reset_launch(ug_elevation::launch_status::cancelled, 0, ERROR_CANCELLED);
    const op_result r = run_privileged(ug_elevation::action::block, false, nullptr);
    check(g_launch_calls == 1, "the launcher was asked once");
    check(r.cancelled, "the result is a cancel, not a failure");
    check(!r.ok, "and not a success");
    check(!r.pending, "and not a pending transition");
    check(r.notes.size() >= 1 && r.notes[0].find(L"هیچ تغییری اعمال نشد") != std::wstring::npos,
          "the notes say nothing was changed");
    check(g_pending.p == ug_elevation::phase::cancelled, "the window's pending state is cancelled");
    check(!ug_elevation::pending_busy(g_pending), "and it is no longer busy");

    // The request the window built: this image, the CLI switch, the window's short
    // wait and the nonce.
    check(g_request.exe == g_exe_path, "the child is this image");
    check(g_request.args.compare(0, 7, L"--block") == 0, "with the block switch");
    check(g_request.args.find(L"--wait=30") != std::wstring::npos, "the window's short wait");
    check(g_request.args.find(L"--report=") != std::wstring::npos, "and the nonce it reports through");
    check(g_request.timeout_ms > 0, "with a bounded wait");
}

static void test_refused_and_failed() {
    std::printf("-- a launch the shell refuses\n");
    reset_launch(ug_elevation::launch_status::refused, 0, ERROR_ACCESS_DENIED);
    op_result r = run_privileged(ug_elevation::action::install_guard, false, nullptr);
    check(!r.ok && !r.cancelled && !r.pending, "a refused launch is a failure, not a cancel");
    check(!r.notes.empty() && r.notes[0].find(L"5") != std::wstring::npos, "the Win32 error is named");
    check(g_pending.p == ug_elevation::phase::failed, "the window's pending state is failed");

    std::printf("-- a child whose exit code cannot be read\n");
    reset_launch(ug_elevation::launch_status::failed, 0, ERROR_INVALID_HANDLE);
    r = run_privileged(ug_elevation::action::remove_guard, false, nullptr);
    check(!r.ok && !r.pending, "an unreadable exit code is not a success");
    check(g_pending.p == ug_elevation::phase::failed, "the window says the operation did not run");

    std::printf("-- a child still running when the wait ends\n");
    reset_launch(ug_elevation::launch_status::timed_out, 0, ERROR_TIMEOUT);
    r = run_privileged(ug_elevation::action::block, false, nullptr);
    check(!r.ok, "a timeout is not a success");
    check(r.pending, "and it is reported as still running, not as a verdict");
    check(r.summary.find(L"هنوز در حال اجرا") != std::wstring::npos,
          "the card says the operation is still running");
}

static void test_exit_codes() {
    std::printf("-- the CLI's exit code and notes reach the window\n");
    reset_launch(ug_elevation::launch_status::started, 0);
    g_child_notes = {L"mode: blocked", L"applied by the guard service, as SYSTEM"};
    op_result r = run_privileged(ug_elevation::action::block, false, nullptr);
    check(r.ok, "exit 0 is a success");
    check(!r.pending && !r.cancelled, "and neither pending nor cancelled");
    check(r.notes.size() == 2, "the child's notes are carried");
    check(r.summary == L"mode: blocked", "the first note is the summary");
    check(g_pending.p == ug_elevation::phase::done, "the window's pending state is done");
    check(g_pending.exit_code == 0, "with the exit code");
    check(g_pending.notes.size() == 2, "and the notes");
    check(g_phase_at_notify == ug_elevation::phase::running,
          "the window says the operation is running once the prompt is answered");

    std::printf("-- a failed operation reports the CLI's exit code\n");
    reset_launch(ug_elevation::launch_status::started, 1);
    g_child_notes = {L"mode: partial", L"2 tasks could not be disabled"};
    r = run_privileged(ug_elevation::action::block, false, nullptr);
    check(!r.ok, "exit 1 is a failure");
    check(r.notes.size() == 3, "the child's notes plus the exit code");
    check(r.notes.back() == L"کد خروج: 1", "the exit code is the last line");
    check(r.summary == L"mode: partial", "the summary is the child's first note");

    std::printf("-- exit 3 is a transition the guard is still running\n");
    reset_launch(ug_elevation::launch_status::started, UG_EXIT_NO_VERDICT);
    g_child_notes = {L"the guard is still working on the request"};
    r = run_privileged(ug_elevation::action::allow, false, nullptr);
    check(!r.ok, "exit 3 is not a success");
    check(r.pending, "it is a pending transition");
    check(!r.cancelled, "not a cancel");

    std::printf("-- exit 6 is a refused block\n");
    reset_launch(ug_elevation::launch_status::started, UG_EXIT_UPDATE_IN_PROGRESS);
    g_child_notes = {L"block refused: Windows is servicing an update"};
    r = run_privileged(ug_elevation::action::block, false, nullptr);
    check(!r.ok && !r.pending, "exit 6 is a refusal");
    check(r.notes.back() == L"کد خروج: 6", "and the code is shown");

    std::printf("-- a child that left no report\n");
    reset_launch(ug_elevation::launch_status::started, 0);
    g_child_writes_report = false;
    r = run_privileged(ug_elevation::action::allow, false, nullptr);
    check(r.ok, "the exit code alone still decides success");
    check(r.summary.find(L"کد خروج") != std::wstring::npos,
          "and the window says it only has the exit code");
    check(g_pending.p == ug_elevation::phase::done && g_pending.notes.empty(),
          "the pending state carries no notes it did not receive");
}

static void test_force_and_reentry() {
    std::printf("-- Shift+click is the window's --block --force\n");
    reset_launch(ug_elevation::launch_status::cancelled, 0, ERROR_CANCELLED);
    run_privileged(ug_elevation::action::block, true, nullptr);
    check(g_request.args.find(L"--force") != std::wstring::npos, "force is passed to the child");
    reset_launch(ug_elevation::launch_status::cancelled, 0, ERROR_CANCELLED);
    run_privileged(ug_elevation::action::allow, true, nullptr);
    check(g_request.args.find(L"--force") == std::wstring::npos, "and only for block");

    std::printf("-- a second click while the operation is in flight\n");
    reset_launch(ug_elevation::launch_status::started, 0);
    ug_elevation::set_launcher(&reentrant_launcher);
    g_pending = ug_elevation::pending_op();
    activate(nullptr, ui::id_allow);
    check(g_launch_calls == 1, "the re-entrant click did not start a second operation");
    ug_elevation::set_launcher(&fake_launcher);
}

// ---------------------------------------------------------------- the state machine

static void test_pending_machine() {
    std::printf("-- the pending state machine\n");
    ug_elevation::pending_op s = ug_elevation::pending_begin(ug_elevation::action::block);
    check(s.p == ug_elevation::phase::prompting, "a launch starts by waiting for the prompt");
    check(ug_elevation::pending_busy(s), "which is busy");
    check(!ug_elevation::pending_title(s).empty(), "with a title for the card");
    check(ug_elevation::pending_lines(s).size() >= 2, "and the two lines that explain it");

    s = ug_elevation::pending_prompted(s);
    check(s.p == ug_elevation::phase::running, "an answered prompt moves to running");
    check(ug_elevation::pending_busy(s), "which is still busy");
    check(!ug_elevation::pending_lines(s).empty(), "and says the operation is running");

    s = ug_elevation::pending_finished(s, 0, {L"mode: blocked"});
    check(s.p == ug_elevation::phase::done, "a verdict ends it");
    check(!ug_elevation::pending_busy(s), "and it is no longer busy");
    check(s.exit_code == 0 && s.notes.size() == 1, "with the exit code and the notes");

    s = ug_elevation::pending_cancelled(ug_elevation::pending_begin(ug_elevation::action::allow));
    check(s.p == ug_elevation::phase::cancelled, "a cancel is its own phase");
    check(!ug_elevation::pending_busy(s), "and not busy");
    check(s.notes.empty(), "with no notes from a child that never ran");
    check(!ug_elevation::pending_title(s).empty() && !ug_elevation::pending_lines(s).empty(),
          "and its own text for the card");

    s = ug_elevation::pending_failed(ug_elevation::pending_begin(ug_elevation::action::block), 5);
    check(s.p == ug_elevation::phase::failed, "a refused launch is its own phase");
    check(s.error == 5, "with the Win32 error kept");
    check(!ug_elevation::pending_busy(s), "and not busy");

    s = ug_elevation::pending_begin(ug_elevation::action::none);
    check(s.p == ug_elevation::phase::idle, "a non-privileged action never enters the machine");
    check(!ug_elevation::pending_busy(s), "and is never busy");

    // A prompt that was never answered cannot be moved to running by a late notify.
    s = ug_elevation::pending_cancelled(ug_elevation::pending_begin(ug_elevation::action::block));
    s = ug_elevation::pending_prompted(s);
    check(s.p == ug_elevation::phase::cancelled, "a cancelled operation stays cancelled");
}

// ---------------------------------------------------------------- the window

static void test_window_model() {
    std::printf("-- what the window shows after a cancel\n");
    reset_launch(ug_elevation::launch_status::cancelled, 0, ERROR_CANCELLED);
    g_model = ui::model();
    g_model.mode = gate_mode::blocked;
    record_result(run_privileged(ug_elevation::action::allow, false, nullptr));
    check(g_model.has_result, "the window has a result");
    check(g_model.last_cancelled, "it is marked cancelled");
    check(!g_model.last_ok, "and not a success");
    check(!g_model.last_pending, "and not a pending transition");
    check(g_model.mode == gate_mode::blocked, "the measured mode is untouched by the cancel");
    check(!g_model.notes.empty(), "the card has the cancel text");

    // The signature changes with the pending phase, so the timer repaints the card
    // when the prompt is answered.
    g_pending = ug_elevation::pending_begin(ug_elevation::action::block);
    const std::wstring prompting = ui::signature(g_model);
    g_pending = ug_elevation::pending_prompted(g_pending);
    const std::wstring running = ui::signature(g_model);
    check(prompting != running, "the repaint signature follows the pending phase");
}

static void test_render() {
    std::printf("-- the notes card paints the pending state\n");
    GdiplusStartupInput input;
    ULONG_PTR token = 0;
    if (GdiplusStartup(&token, &input, nullptr) != Gdiplus::Status::Ok) {
        check(false, "GDI+ starts");
        return;
    }
    ui::model m;
    m.mode = gate_mode::blocked;
    m.wu.start = SERVICE_DISABLED;
    m.wu.ok = true;
    m.uso.start = SERVICE_DISABLED;
    m.uso.ok = true;
    m.medic.start = SERVICE_DISABLED;
    m.medic.ok = true;
    m.tasks_disabled = 23;
    m.tasks_total = 23;
    m.tasks_fresh = true;
    m.guard_installed = true;
    m.guard_running = true;

    auto render = [&](const Gdiplus::Bitmap& bmp) {
        std::vector<BYTE> pixels(720 * 660 * 4);
        Gdiplus::Rect rect(0, 0, 720, 660);
        Gdiplus::BitmapData data = {};
        auto* mutable_bmp = const_cast<Gdiplus::Bitmap*>(&bmp);
        if (mutable_bmp->LockBits(&rect, Gdiplus::ImageLockModeRead, PixelFormat32bppARGB, &data) !=
            Gdiplus::Status::Ok)
            return pixels;
        for (int y = 0; y < 660; y++) {
            const BYTE* row = static_cast<const BYTE*>(data.Scan0) + (size_t)y * data.Stride;
            memcpy(pixels.data() + (size_t)y * 720 * 4, row, 720 * 4);
        }
        mutable_bmp->UnlockBits(&data);
        return pixels;
    };

    auto draw_with = [&](const ug_elevation::pending_op& pending) {
        g_pending = pending;
        Gdiplus::Bitmap bmp(720, 660, PixelFormat32bppARGB);
        Gdiplus::Graphics g(&bmp);
        ui::draw(g, 720, 660, m, 0, 0, ug_confirm_action::none);
        return render(bmp);
    };

    const std::vector<BYTE> idle = draw_with(ug_elevation::pending_op());
    const std::vector<BYTE> prompting = draw_with(ug_elevation::pending_begin(ug_elevation::action::block));
    const std::vector<BYTE> running =
        draw_with(ug_elevation::pending_prompted(ug_elevation::pending_begin(ug_elevation::action::block)));

    // The notes card starts at y=522 in the 720x660 layout; the pending card must
    // change pixels there and the two pending phases must differ from each other.
    auto changed_in_notes_card = [](const std::vector<BYTE>& a, const std::vector<BYTE>& b) {
        int changed = 0;
        for (int y = 522; y < 640; y++)
            for (int x = 28; x < 692; x++) {
                const size_t at = ((size_t)y * 720 + x) * 4;
                if (a[at] != b[at] || a[at + 1] != b[at + 1] || a[at + 2] != b[at + 2]) changed++;
            }
        return changed;
    };
    check(changed_in_notes_card(idle, prompting) > 200, "the pending card paints over the idle card");
    check(changed_in_notes_card(prompting, running) > 50, "and the two phases read differently");

    g_pending = ug_elevation::pending_op();
    Gdiplus::GdiplusShutdown(token);
}

// ---------------------------------------------------------------- the CLI

static void test_cli_parsing() {
    std::printf("-- the CLI keeps its switches and accepts the window's nonce\n");
    gate_args parsed = parse_gate_args({L"--block", L"--wait=60", L"--force", L"--report=abc123"});
    check(parsed.ok, "a block with the window's nonce parses");
    check(!parsed.allow, "as a block");
    check(parsed.force, "with force");
    check(parsed.wait_s == 60, "and its wait");
    check(parsed.report == L"abc123", "and the nonce");

    parsed = parse_gate_args({L"--allow"});
    check(parsed.ok && parsed.allow && parsed.report.empty(), "a plain --allow still parses with no nonce");

    parsed = parse_gate_args({L"--block", L"--bogus"});
    check(!parsed.ok, "an unknown argument is still refused");

    parsed = parse_gate_args({L"--block", L"--wait=1"});
    check(!parsed.ok, "a wait below the minimum is still refused");

    check(report_nonce({L"--install-guard", L"--report=xyz"}) == L"xyz", "the guard commands read the nonce");
    check(report_nonce({L"--install-guard"}).empty(), "and a plain one has none");
}

int main() {
    const std::wstring dir = make_temp_dir();
    g_data_dir = dir;
    // The child is this image in the product; here it is a path that does not exist,
    // so a case that forgot to inject the launcher could never start anything.
    g_exe_path = L"C:\\nonexistent\\ug-elevation-harness.exe";
    ug_elevation::set_launcher(&fake_launcher);
    ug_elevation::set_probe(&never_elevated);

    test_decision();
    test_report_file();
    test_cancelled();
    test_refused_and_failed();
    test_exit_codes();
    test_force_and_reentry();
    test_pending_machine();
    test_window_model();
    test_render();
    test_cli_parsing();

    ug_elevation::set_launcher(nullptr);
    ug_elevation::set_probe(nullptr);
    std::printf("checks: %d, failures: %d\n", g_checks, g_failures);

    DeleteFileW(data_path(L"last_op.txt").c_str());
    RemoveDirectoryW(dir.c_str());
    return g_failures == 0 ? 0 : 1;
}
