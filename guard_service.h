// language: C++, file: guard_service.h, target: Windows 10/11 x64, MSVC
// The resident watchdog: its service loop, the recovery actions it registers, the
// enforcement pass that re-disables anything Windows turns back on, and the
// install/remove the app and the installer share.
#pragma once

#include "engine.h"

#include <windows.h>

// User-defined service control code the app sends after writing a restore request,
// so the guard picks it up immediately instead of at its next poll. The request
// file is still the only thing that authorises the work; this is just a doorbell,
// and a guard that ignores it still finds the request within k_idle_poll_ms.
#define UG_SVC_CONTROL_RESTORE 128

op_result guard_install();
op_result guard_remove();

// True when the guard is installed and running, starting it when asked. The guard
// is the only component that can change the SYSTEM-protected tasks, so both the
// CLI and the window go through it whenever it is there.
bool guard_service_ready(bool start);
// Rings the guard's doorbell. The request file is what authorises the work, so a
// failure here only costs latency.
bool guard_wake();
bool nudge_guard();

// One enforcement pass: re-disable the gated services, and on a full pass every
// tracked task, unless Windows is actively servicing an update.
void enforce_quiet(bool full);

int run_as_service();
