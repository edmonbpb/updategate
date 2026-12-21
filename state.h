// language: C++, file: state.h, target: Windows 10/11 x64, MSVC
// The gate's own state on disk: the administrator-only data folder, the atomic
// text replace every state file uses, state.ini (the mode and its reasons),
// snapshot.ini (the machine before the first block), the blocked-task ledger and
// the status.ini the guard publishes for other processes to read.
#pragma once

#include "winupdate.h"

#include <string>
#include <vector>

// status.ini is rewritten whenever its contents change, and the task measurement
// inside it changes every full guard pass (~5 minutes), so a file younger than
// this still describes the machine. Older than this, the window and --status
// measure instead of trusting it.
extern const long long k_status_fresh_s;

// The administrator-only folder every state file lives in. Empty until
// ensure_data_dir() resolved it.
extern std::wstring g_data_dir;

std::wstring data_path(const wchar_t* leaf);
bool ensure_data_dir();

std::wstring read_text(const std::wstring& path);
// Reads only the tail of a text file. The window shows the last log line, and
// rereading a growing guard.log in full every refresh was pure I/O.
std::wstring read_text_tail(const std::wstring& path, DWORD max_bytes);
long long file_modified_seconds(const std::wstring& path);
// The last complete line of a log tail. A trailing line without its newline may
// still be in flight from the writer, so it is not shown as the last event.
std::wstring last_complete_line(const std::wstring& text);
// Temp file + atomic replace so readers never observe a truncated state file.
bool write_text(const std::wstring& path, const std::wstring& text);

enum class gate_mode { allowed, partial, blocked };

const wchar_t* mode_text(gate_mode mode);
gate_mode read_mode();
std::vector<std::wstring> read_mode_reasons();
// The guard keeps enforcing while the gate is blocked or only partly blocked.
bool mode_blocked();
bool write_mode(gate_mode mode, const std::vector<std::wstring>& reasons);

struct snapshot {
    std::vector<std::pair<std::wstring, DWORD>> services;
    std::vector<std::pair<std::wstring, std::wstring>> tasks;
    reg_value no_auto_update = {false, 0};
    reg_value au_options = {false, 0};
    // A pre-1.2 snapshot recorded the policy values that build itself wrote, and
    // restoring it must undo them. A snapshot this version takes records no policy
    // at all: 1.2 writes none, so there is nothing to put back.
    bool policies_recorded = false;
    bool valid = false;
};

bool snapshot_complete(const snapshot& s);
snapshot load_snapshot_file(const wchar_t* leaf);
snapshot load_snapshot(std::vector<std::wstring>* notes = nullptr);
bool save_snapshot(const snapshot& s);
snapshot take_snapshot();

// snapshot.ini remembers what the tracked tasks looked like before the first block.
// That is enough for the tasks Windows had then, but not for a task created or
// renamed while the gate is already blocking: it is not in the snapshot, so a
// restore driven by the snapshot alone would leave it disabled for good. This
// ledger is the exact set of tasks the gate disabled and has not re-enabled yet.
struct blocked_task {
    std::wstring name;
    long long since = 0;
};

struct blocked_tasks {
    std::vector<blocked_task> entries;
    bool present = false;  // false on a pre-1.2 install that never wrote the ledger
};

blocked_tasks load_blocked_tasks();
bool save_blocked_tasks(const blocked_tasks& ledger);
bool ledger_note_disabled(const std::vector<std::wstring>& names);
// Removes the entries that were restored in this pass. A failed enable keeps its
// entry, so the next restore retries it and the ledger keeps naming what is still
// blocked.
bool ledger_forget_many(const std::vector<std::wstring>& names);

struct published_counters {
    bool present = false;
    int disabled = 0;
    int total = 0;
    long long measured_at = 0;
    bool stale = true;
};

// status.ini is the machine-readable picture the guard publishes for other
// processes: the mode it measured, the items that keep it from being complete, the
// start type of each gated service, the task counters with their measurement time,
// and the partial-state alert episode. The window reads this file instead of
// opening the SCM six times per refresh, and --status uses the counters while the
// file is fresh. `modified_at` is the last content change, which is also the last
// full task measurement while the guard runs.
//
// `mode` is a measurement, never the intent in state.ini: it is derived from the
// service start types and the task states on the pass that wrote the file. A file
// written by 1.2.2 or older carries the intent in that field instead, so `mode_known`
// only says the line was there; every reader that reports a mode measures it itself
// through measure_mode(). A `partial` mode carries the item names and the reasons, so
// a reader can say what is wrong instead of only that something is.
struct status_file {
    bool present = false;
    long long modified_at = 0;
    bool starts_known[k_gated_service_count] = {false, false, false};
    DWORD starts[k_gated_service_count] = {0, 0, 0};
    bool medic_protected = false;
    bool mode_known = false;
    gate_mode mode = gate_mode::partial;
    std::vector<std::wstring> mode_items;
    std::vector<std::wstring> mode_reasons;
    // An open alert episode: the measured state has stayed partial for more
    // enforcement passes than the settling time allows.
    bool alert = false;
    long long alert_since = 0;
    std::vector<std::wstring> alert_items;
    published_counters counters;
};

status_file read_status_file();
published_counters read_published_counters();
