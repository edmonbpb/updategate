// language: C++, file: plan.cpp, target: Windows 10/11 x64, MSVC
// The pure half of a gate operation: what a block would change and what a restore
// would change, computed from a state snapshot. No I/O, no mutable state.
#include "plan.h"

#include <string>
#include <utility>
#include <vector>

static const std::pair<const wchar_t*, DWORD> k_default_starts[] = {
    {L"wuauserv", SERVICE_DEMAND_START},
    {L"UsoSvc", SERVICE_AUTO_START},
    {L"WaaSMedicSvc", SERVICE_DEMAND_START},
};

// What --block changes: every gated service, and every tracked task that is not
// already disabled.
block_plan compute_block_plan(const std::vector<task_info>& tasks) {
    block_plan plan;
    for (const wchar_t* name : k_gated_services) plan.services.push_back(name);
    for (const auto& task : tasks) {
        if (task.status == L"Disabled") continue;
        plan.tasks.push_back(task.name);
    }
    return plan;
}

// What --allow restores: the snapshot when it is valid, the Windows defaults when
// it is not. No file is read here; the caller loads the snapshot.
restore_plan compute_restore_plan(const snapshot& snap) {
    restore_plan plan;
    if (snap.valid) {
        plan.services = snap.services;
        plan.tasks = snap.tasks;
        plan.no_auto_update = snap.no_auto_update;
        plan.au_options = snap.au_options;
        plan.policies_recorded = snap.policies_recorded;
        plan.from_snapshot = true;
        return plan;
    }
    for (const auto& [name, start] : k_default_starts) plan.services.push_back({name, start});
    return plan;
}

std::vector<task_restore_decision> plan_task_restore(const restore_plan& plan,
                                                     const blocked_tasks& ledger,
                                                     const std::vector<task_info>& current) {
    std::vector<task_restore_decision> decisions;
    for (const auto& task : current) {
        if (task.status != L"Disabled") continue;
        task_restore_decision decision;
        decision.name = task.name;
        for (const auto& entry : plan.tasks) {
            if (entry.first == task.name) { decision.recorded = true; break; }
        }
        for (const auto& entry : ledger.entries) {
            if (entry.name == task.name) { decision.ledgered = true; break; }
        }
        decisions.push_back(decision);
    }
    return decisions;
}
