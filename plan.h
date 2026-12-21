// language: C++, file: plan.h, target: Windows 10/11 x64, MSVC
// The pure half of a gate operation: what a block would change and what a restore
// would change, computed from a state snapshot with no I/O and no mutable state.
// The executors in engine.cpp take these plans as data, so the decisions can be
// tested without a machine, a service manager or a task scheduler.
#pragma once

#include "state.h"
#include "winupdate.h"

#include <string>
#include <vector>

// What --block changes: every gated service, and every tracked task that is not
// already disabled. A task that is already disabled is left alone (and is not
// re-recorded in the ledger).
struct block_plan {
    std::vector<std::wstring> services;
    std::vector<std::wstring> tasks;
};

block_plan compute_block_plan(const std::vector<task_info>& tasks);

// What --allow restores. A valid snapshot names the original start type of each
// gated service and the original status of each tracked task; without one the
// Windows defaults are used. `policies_recorded` marks a legacy snapshot that also
// carries the two policy values an old build wrote.
struct restore_plan {
    std::vector<std::pair<std::wstring, DWORD>> services;
    std::vector<std::pair<std::wstring, std::wstring>> tasks;
    reg_value no_auto_update = {false, 0};
    reg_value au_options = {false, 0};
    bool policies_recorded = false;  // legacy snapshot: undo the values an old build wrote
    bool from_snapshot = false;
};

restore_plan compute_restore_plan(const snapshot& snap);

struct task_restore_decision {
    std::wstring name;
    bool restore = true;    // every disabled tracked task is restored (see below)
    bool ledgered = false;  // the gate recorded disabling it
    bool recorded = false;  // the snapshot knows this task at all
};

// Restore decision for one disabled tracked task. The tracked folders are exactly
// the Windows Update task set, so every disabled task in them is restored: that
// covers a task created or renamed after the snapshot, which the ledger may or may
// not have seen, and it is the only rule that needs no stable task identity. The
// snapshot and the ledger decide the wording and the retry list, not the direction:
//   - the ledger names a task the enumeration missed: restore it if it still exists;
//   - the snapshot knows the task: say "restored", otherwise "created or renamed
//     after the snapshot".
// A task disabled by the user before the first block is restored too; the README
// says so instead of pretending the snapshot can tell the gate's change from the
// user's.
std::vector<task_restore_decision> plan_task_restore(const restore_plan& plan,
                                                     const blocked_tasks& ledger,
                                                     const std::vector<task_info>& current);
