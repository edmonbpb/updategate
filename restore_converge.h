// language: C++, file: restore_converge.h, target: Windows 10/11 x64, MSVC
// The policy that makes one `--allow` converge, and the accounting that decides
// where the transition ends.
//
// Why it exists: 1.2.0 enabled each snapshot task exactly once. On the live
// machine the SYSTEM guard's first enable of
// \Microsoft\Windows\UpdateOrchestrator\StartOobeAppsScanAfterUpdate was refused,
// the whole restore was declared incomplete, mode stayed blocked, and the guard
// re-disabled wuauserv and UsoSvc on its next pass while the services the restore
// had already changed stayed restored. A second `--allow` succeeded. Two rules fix
// that:
//   1. a refused item is retried a bounded number of times with a short wait;
//   2. the restore always ends in a consistent mode - either allowed (with an
//      explicit list of tasks Windows refused to enable), or blocked again with the
//      exact items that failed - never in the half-restored state.
// A task that stays disabled is an exception the user can read, like the
// launch-protected WaaSMedicSvc; a service or policy that stays wrong is fatal,
// because an open gate with a stopped update service is not a state to leave behind.
#ifndef UG_RESTORE_CONVERGE_H
#define UG_RESTORE_CONVERGE_H

#include <windows.h>
#include <string>
#include <vector>

// Three tries per item: the first refusal observed live is transient, and a longer
// loop only extends a transition the caller is watching. The waits stay short
// because a protected schtasks change already takes tens of seconds per call.
inline constexpr int UG_RESTORE_ATTEMPTS = 3;
inline constexpr DWORD UG_RESTORE_RETRY_MS = 250;

inline DWORD ug_restore_retry_ms(int attempt) {
    return UG_RESTORE_RETRY_MS * static_cast<DWORD>(attempt < 1 ? 1 : attempt);
}

enum class ug_item_kind : int {
    service = 0,  // a gated service's start type: a refusal is fatal
    task = 1,     // an update task: a permanent refusal is a documented exception
    policy = 2,   // a legacy registry value: a refusal is fatal
};

enum class ug_item_result : int {
    pending = 0,
    restored = 1,
    excepted = 2,   // launch-protected service: documented, not a failure
    refused = 3,    // every attempt was refused
    unverified = 4, // the change could not be measured
};

struct ug_item_state {
    std::wstring name;
    ug_item_kind kind = ug_item_kind::task;
    ug_item_result result = ug_item_result::pending;
    int attempts = 0;
};

struct ug_convergence {
    std::vector<ug_item_state> items;
};

inline size_t ug_convergence_add(ug_convergence& c, const std::wstring& name, ug_item_kind kind) {
    ug_item_state state;
    state.name = name;
    state.kind = kind;
    c.items.push_back(state);
    return c.items.size() - 1;
}

inline void ug_convergence_record(ug_convergence& c, size_t index, ug_item_result result, int attempts) {
    if (index >= c.items.size()) return;
    c.items[index].result = result;
    c.items[index].attempts = attempts;
}

// A later verification (the re-enumeration after the restore) can contradict an
// earlier success; the machine state wins.
inline void ug_convergence_demote(ug_convergence& c, const std::wstring& name, ug_item_result result) {
    for (auto& item : c.items) {
        if (item.name != name) continue;
        if (item.result == ug_item_result::restored) item.result = result;
        return;
    }
}

inline bool ug_convergence_any_restored(const ug_convergence& c) {
    for (const auto& item : c.items) {
        if (item.result == ug_item_result::restored || item.result == ug_item_result::excepted) return true;
    }
    return false;
}

// True when this restore really changed something. An excepted launch-protected
// service never changed, so it alone does not force a rollback block.
inline bool ug_convergence_any_changed(const ug_convergence& c) {
    for (const auto& item : c.items) {
        if (item.result == ug_item_result::restored) return true;
    }
    return false;
}

enum class ug_transition_outcome : int {
    complete = 0,             // every item is restored or documented as protected
    allowed_with_exceptions = 1,  // tasks Windows refused to enable stay disabled, named
    rollback = 2,             // a service or policy failed: return to blocked
};

inline ug_transition_outcome ug_convergence_outcome(const ug_convergence& c) {
    bool task_exception = false;
    for (const auto& item : c.items) {
        if (item.result == ug_item_result::restored || item.result == ug_item_result::excepted) continue;
        if (item.kind == ug_item_kind::task) {
            task_exception = true;
            continue;
        }
        return ug_transition_outcome::rollback;
    }
    return task_exception ? ug_transition_outcome::allowed_with_exceptions : ug_transition_outcome::complete;
}

// Names that stay behind for the given outcome: the tasks for the exception list,
// the services and policies for the rollback report.
inline std::vector<std::wstring> ug_convergence_task_exceptions(const ug_convergence& c) {
    std::vector<std::wstring> names;
    for (const auto& item : c.items) {
        if (item.kind == ug_item_kind::task && item.result != ug_item_result::restored &&
            item.result != ug_item_result::excepted) {
            names.push_back(item.name);
        }
    }
    return names;
}

inline std::vector<std::wstring> ug_convergence_blocking(const ug_convergence& c) {
    std::vector<std::wstring> names;
    for (const auto& item : c.items) {
        if (item.kind == ug_item_kind::task) continue;
        if (item.result != ug_item_result::restored && item.result != ug_item_result::excepted) {
            names.push_back(item.name);
        }
    }
    return names;
}

inline const wchar_t* ug_outcome_text(ug_transition_outcome outcome) {
    switch (outcome) {
    case ug_transition_outcome::complete: return L"allowed";
    case ug_transition_outcome::allowed_with_exceptions: return L"allowed (documented exceptions)";
    case ug_transition_outcome::rollback: return L"blocked (restore rolled back)";
    }
    return L"unknown";
}

#endif
