// language: C++, file: gated.h, target: Windows 10/11 x64, MSVC
// The one list of what the gate owns: the three services it disables and the
// scheduled-task folders it tracks. The plan (plan.cpp), the engine, the guard, the
// window, the CLI and the installer all read this table, so a service cannot reach
// the block plan without a default start type to restore, and the tracked folders
// cannot drift away from the services they belong to.
//
// The order matters: the service rows come first, in the order status.ini, --status
// and the window show them (wuauserv, UsoSvc, WaaSMedicSvc), because the published
// file and the window's rows are addressed by index.
#pragma once

#include <windows.h>

enum class gated_kind { service, task_folder };

struct gated_item {
    gated_kind kind;
    // The task folder prefix for a task-folder row; nullptr for a service row.
    const wchar_t* path;
    // The service name for a service row; nullptr for a task-folder row.
    const wchar_t* service;
    // The start type --allow restores when there is no valid snapshot. A task folder
    // has no start type, so its rows carry SERVICE_NO_CHANGE.
    DWORD default_start;
};

inline constexpr gated_item k_gated_items[] = {
    {gated_kind::service, nullptr, L"wuauserv", SERVICE_DEMAND_START},
    {gated_kind::service, nullptr, L"UsoSvc", SERVICE_AUTO_START},
    {gated_kind::service, nullptr, L"WaaSMedicSvc", SERVICE_DEMAND_START},
    {gated_kind::task_folder, L"\\Microsoft\\Windows\\UpdateOrchestrator\\", nullptr, SERVICE_NO_CHANGE},
    {gated_kind::task_folder, L"\\Microsoft\\Windows\\WindowsUpdate\\", nullptr, SERVICE_NO_CHANGE},
    {gated_kind::task_folder, L"\\Microsoft\\Windows\\WaaSMedic\\", nullptr, SERVICE_NO_CHANGE},
    {gated_kind::task_folder, L"\\Microsoft\\Windows\\InstallService\\", nullptr, SERVICE_NO_CHANGE},
};

// The number of service rows, which is also the length of every per-service array
// in the state, the snapshot and status.ini.
inline constexpr int k_gated_service_count = 3;

// The launch-protected service (WaaSMedicSvc) is the third row. The state, the
// snapshot, status.ini and the window address it by this index, because its disabled
// state is a documented exception rather than a failure.
inline constexpr int k_gated_medic_index = 2;

inline const wchar_t* gated_service(int index) { return k_gated_items[index].service; }

inline DWORD gated_service_default_start(int index) { return k_gated_items[index].default_start; }
