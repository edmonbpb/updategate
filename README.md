# UpdateGate

A small native Windows app that turns Windows Update on and off with a single click, and keeps the
decision enforced in the background with a resident service.

No telemetry and no third-party runtime: one C++ `.exe` (441 KiB as built here) plus a single-file
installer (757 KiB) that carries the app, the icon and the uninstaller inside it. The window runs
with the rights of the person who started it: no UAC prompt at launch, no elevated tray process.
Only the four operations that change the machine — block, allow, and installing or removing the
guard service — ask for an administrator token, and they ask when you trigger them. The resident
guard service exists only if you install it.

![UpdateGate window](docs/ui.png)

## What it does

* **One click to block.** Disables the Windows Update service (`wuauserv`), the Update Orchestrator
  (`UsoSvc`) and the Windows Update Medic service (`WaaSMedicSvc`), then disables every tracked
  scheduled task under `\Microsoft\Windows\UpdateOrchestrator\`, `\Microsoft\Windows\WindowsUpdate\`,
  `\Microsoft\Windows\WaaSMedic\` and `\Microsoft\Windows\InstallService\`.
* **One click to allow.** Restores the service start types and task states recorded in
  `snapshot.ini` on the first block, and every tracked task the gate recorded in
  `blocked_tasks.ini`, then verifies each one. A task Windows created or renamed while the gate was
  blocking is not in the snapshot; the ledger and the tracked-folder rule cover it, so it is not
  left disabled forever. With the guard service installed the restore is handed to it through a
  request file and runs as SYSTEM, because Windows refuses part of it to an administrator token
  (see *Known limitations*); the command reports the guard's verdict, not its own optimism. When
  `snapshot.ini` is missing or corrupt it restores `snapshot.bak`; when neither is usable it falls
  back to the Windows defaults (`wuauserv=3`, `UsoSvc=2`, `WaaSMedicSvc=3`) and says so.
* **Guard service.** `UpdateGateGuard` runs as a `LocalSystem` auto-start service. It checks the
  three services every 30 seconds and the full task list every 5 minutes, and re-disables anything
  Windows quietly turns back on, including while nobody is logged in. Each re-disable is one
  `intervention` line in `guard.log` with a counter, so a tamper loop is visible. While Windows is
  actively servicing an update the guard holds its enforcement back instead of stopping services
  underneath the install. Closing the window does not stop it.
* **Live status.** The window refreshes every 5 seconds and derives what it shows from measured
  state — `blocked`, `partial` (some service or task could not be verified) or `allowed` — instead
  of trusting `state.ini`. It reads the service-written `status.ini` (service start types, task
  counters and their measurement time) and opens the service manager once per refresh, only for the
  guard status. If that file is older than ten minutes or the guard is not running, it takes the
  service start types from one live service-manager pass instead of trusting the file. Only the tail
  of `guard.log` is read, not the whole file, and the window says when the counters it shows are
  old. The line above the log tail shows the last intervention (what was re-disabled or re-enabled,
  when, and how many times).
  Idle CPU is low but not zero: while blocked, the guard re-checks the services every 30 seconds and
  runs one full `schtasks /query` per 5-minute cycle (one full query took 2.6 s on the machine we
  measured). `status.ini` is rewritten only when its contents change.
* **Fast, honest status.** `--status` answers from `status.ini` and one live service query when that
  file is fresh, and its `source:` line says which path it took; `--status --full` always measures.
  `--tray` starts the window hidden in the notification area.
* **Installer wizard.** Five pages: welcome → install folder → options → progress → finish. Start
  Menu shortcut, Programs and Features entry, custom folder, run at login (on by default), and an
  uninstall that re-enables Windows Update before removing files. The wizard's own counter reads
  "step x of 3", and Cancel is honoured until the last safe step (before the older install is
  replaced); after that the window says the step cannot be cancelled instead of accepting the click.
* **Stays in the background.** The title-bar close button hides the window to the notification area
  instead of quitting; the tray menu restores it or exits for real. *Run at login* (on by default,
  toggled in the window and set from the installer) writes one per-user
  `HKCU\Software\Microsoft\Windows\CurrentVersion\Run` value and starts the window hidden in the
  notification area at sign-in. It is not a service and does not touch `HKLM`; the installer and the
  uninstaller add and remove the same value. The window runs unelevated, so signing in starts it
  without a UAC prompt.

## Requirements

* Windows 10 or Windows 11, x64.
* Administrator rights for the operations that change the machine. The window itself runs
  unelevated (`app.manifest` asks for `asInvoker`); block, allow and the guard service's install and
  remove are launched from it with the `runas` verb on the same `.exe`, so Windows shows one UAC
  prompt per operation and none at launch. The installer still requires an administrator token
  before it starts. `--status` runs unelevated, but then it cannot see the protected Update
  Orchestrator tasks and undercounts them.
* To build: MSVC (Visual Studio 2022 or the Build Tools) with the standard `vcvars64.bat`.

## Install

Download `UpdateGateSetup.exe` and `SHA256SUMS` from the
[releases page](https://github.com/edmonbpb/updategate/releases) and run the installer. The wizard
installs to `C:\Program Files\UpdateGate` by default, registers the guard service, adds a Start Menu
shortcut and, unless you clear the option, starts UpdateGate at sign-in. The *Run at login* checkbox
writes a per-user `HKCU\...\Run` value (no machine-wide change); the window opens hidden in the
tray. Because the app runs elevated, sign-in shows a UAC prompt.

The wizard installs on a worker thread: the progress page keeps painting, the percentage and step
line move as each step finishes, and *Cancel* is honoured at the step boundaries that leave nothing
half-done (before the older install is torn down). After that the button disappears and the page
says the step cannot be cancelled, instead of accepting a click it cannot honour. The uninstall page
shows the `--allow` exit code and the `wuauserv` start type it read back, not an unconditional green
tick.

The binaries are not code-signed, so SmartScreen and UAC report "Unknown publisher". Verify the
download before running it:

```powershell
Get-FileHash .\UpdateGateSetup.exe -Algorithm SHA256
```

Compare the result with the line in `SHA256SUMS`, or run `sha256sum -c SHA256SUMS` in the folder
where you downloaded the release assets. The Add/Remove Programs entry takes its version from the
same `version.h` as the executables; there is no separate version string to drift.

To remove it, run the installer again (it offers *Uninstall* when the app is already present) or use
*Apps & features* in Windows settings.

## Usage

Two buttons do the work:

| Button | Effect |
| --- | --- |
| Disable updates (red) | Saves a snapshot of the current configuration if no valid one exists, then disables the services, the Medic service and all tracked tasks and reports whatever it could not verify. |
| Enable updates (green) | Restores the snapshot (or `snapshot.bak`, or the Windows defaults when neither is usable), re-enables every disabled tracked task including ones recorded in `blocked_tasks.ini`, and only counts as success when every service and task was verified. |

The guard button installs or removes the background service; the status line below it shows whether
the guard is installed and running. The button on its right toggles *Run at login* (per-user; no
elevation is involved in changing it). The card under the buttons shows the notes of the last operation
and, while the mode is *partial*, the reasons the gate is incomplete; the CLI prints the same notes
and exits non-zero when an operation did not verify.

**One UAC prompt per operation, none at launch.** The window runs with the rights of the person who
started it. Block, allow, and installing or removing the guard service are launched from it with the
`runas` verb on the same `.exe`, so Windows asks for an administrator token at that moment. While the
prompt is up the card says it is waiting for approval; once it is answered the card says the operation
is running and the window keeps painting and answering the tray. Dismissing the prompt changes nothing:
the card says the operation was cancelled, the gate stays exactly as it was, and the mode shown is the
one that was measured. A failed operation shows the CLI's own notes and its exit code, and the mode
above it is always the measured one — the window never reports a transition it did not see the end of.

**Destructive actions ask twice.** The red button, removing the guard service and uninstalling from
the wizard are all armed by the first click: the card states what the action does to the whole
machine (or what removing the guard gives up), names the command that undoes it, and the button
label changes to its confirm label. A second click on the same button within ten seconds runs it;
any other click cancels the arm and does nothing else. Enter or Space on a focused button goes
through the same path, so a keyboard user cannot skip the confirmation either. The CLI is
deliberately single-step so scripts keep working.

**Keyboard and window size.** Tab and Shift+Tab, the arrow keys, Home and End move the focus
between the painted controls; Enter or Space activates the focused control; Escape hides the app to
the notification area. The focused control has a visible ring and a Persian accessible name and
role, so a screen reader can read it (`IAccPropServices` annotation; the default provider exposes
the regions by id, not as a full child enumeration). Both windows are resizable and maximizable down
to the size at which every card still fits, and the notes card grows with the window.

**Inspecting state.** The *Last event* card shows the newest `guard.log` line in full (hover it for
the whole line and the log path) and the last intervention. *Copy status* copies exactly what the
window shows — mode, the three services, the task counters with their age, the guard state, the last
event and the log path — and *Open log* opens a read-only viewer window with the tail of `guard.log`
(the last 400 lines, up to 128 KiB), the full path and a *Refresh* button. The viewer reads the file
itself, so it needs no `.log` handler and no other app; when the file does not exist yet the header says so.

### Closing the window

The close button hides the window to the notification area — the program keeps running. Click the tray
icon (or right-click → *Open UpdateGate*) to bring it back, right-click → *Exit* to really quit. A single
click is enough; the shell reports it as `NIN_SELECT` when the icon uses the current notification version,
and the app also accepts the legacy mouse message. Launching the `.exe` again while it is hidden restores the existing window instead of starting
a second copy.

### CLI

```text
UpdateGate.exe --status          print the current state (fast when status.ini is fresh)
UpdateGate.exe --status --full   force a full task measurement
UpdateGate.exe --block           block Windows Update
UpdateGate.exe --block --force   block even while an update is pending or installing
UpdateGate.exe --allow           restore Windows Update
UpdateGate.exe --install-guard   register and start the guard service
UpdateGate.exe --remove-guard    stop and delete the guard service
UpdateGate.exe --tray            start hidden in the notification area (used at login)
UpdateGate.exe --svc             run as the service entry point (used by the guard)
```

The state-changing commands need an elevated prompt. `--status` works unelevated, but it only sees
the tasks the current user may read, so treat a low count as incomplete rather than as proof that
nothing is disabled. Counts are unique task names, not `schtasks` rows. `--status` answers from
`status.ini` when that file is younger than ten minutes and its counters are fresh; the second line
says `source: status.ini ...`. Otherwise it measures the tasks and says
`source: measured now ...`; `--status --full` always measures.

With the guard service installed, `--block` and `--allow` run as SYSTEM inside the guard, and the
command waits for its verdict. That transition is slow by nature - one protected `schtasks` change
can take tens of seconds, and the slowest cycle measured on the reference machine took 273 seconds
for a 23-task block - so the wait is **600 seconds** by default and `--wait=<seconds>` (10 to 3600)
changes it for a machine that is slower still. The wait is not silent: the guard publishes
`restore.progress` in `C:\ProgramData\UpdateGate` (same administrator-only folder as the request,
one writer) after every step, and the command prints a line per step with the step count and how
long ago the guard last moved. `--status` shows the same line while a transition is running.

`--block --wait=900` and `--allow --wait=60` both work; the option goes after the operation.

`--block` and `--allow` return:

| Code | Meaning |
| --- | --- |
| `0` | the guard's verdict says `ok`, or (without the guard installed) the administrator-level change was applied and verified |
| `1` | something was refused; the notes name it |
| `2` | the command line could not be understood (an unknown option or a bad `--wait` value); nothing was asked of the guard |
| `3` | no verdict within the wait budget: the change is **pending, not failed**. The guard keeps working in the background, so run `--status` in a minute instead of retrying, and pass `--wait=<seconds>` next time to wait longer |
| `4` | the request was refused or had expired (malformed, older than five minutes, or not administrator-only) |
| `6` | `--block` refused because Windows is servicing or waiting to finish an update; nothing was changed, use `--block --force` to block anyway |

A `0` is never printed before the verdict arrives. With the guard installed the exit code is the
guard's verdict, so `0` means the protected items were changed too.

The window keeps a 30-second wait because it cannot repaint while it waits; it says the transition
is pending and the guard carries on.

The installer accepts `--install` and `--uninstall` for silent, windowless operation.

## Build

```bat
build.bat          :: builds UpdateGate.exe
build_setup.bat    :: builds UpdateGateSetup.exe, embedding the app + icons + README
```

Both scripts call `vs_env.bat` first, which finds the MSVC toolchain through `vswhere` (Visual
Studio 2022 / Build Tools) and falls back to the usual install paths, then drive the CMake project
(`CMakeLists.txt` with `CMakePresets.json`) and copy the images to the repository root. The compiler
runs with `/W4 /WX` and no `/wd` suppressions at all: any warning fails the build, and every module
compiles clean at that setting. The same project builds from a shell with CMake on `PATH`:

```bat
cmake --preset windows-x64
cmake --build --preset release
```

`version.h` is the only version source: it drives the
`VERSIONINFO` resource in both executables, the Add/Remove Programs `DisplayVersion`, and the
wizard's version line.

`icon.ps1` and `tray_icon.ps1` regenerate `app.ico` / `tray.ico` (PowerShell + System.Drawing,
multi-size, no external tools). Both scripts currently write to a hard-coded
`C:\Users\edmon\.capy\work\updategate` path — edit `$base`, `$png` and `$ico` before running them
elsewhere.

GitHub Actions builds and smoke-tests the CLI on every push and pull request, then publishes both
executables and `SHA256SUMS` as artifacts; the workflow has `contents: read` and every action is
pinned to a commit SHA. Pushing a `v*` tag runs the release workflow, which checks the tag against
`version.h`, rebuilds, and attaches `UpdateGate.exe`, `UpdateGateSetup.exe` and `SHA256SUMS` to the
GitHub release.

## What this actually changes

| Area | Change on block | Restored from snapshot |
| --- | --- | --- |
| `wuauserv`, `UsoSvc`, `WaaSMedicSvc` | Stopped, start type set to Disabled through the service manager and verified with `QueryServiceConfigW` | Yes — original start type, verified the same way. A launch-protected service (`WaaSMedicSvc` on Windows 10/11) cannot be re-enabled even as SYSTEM and stays disabled, which the app reports as an exception |
| Tasks under `\Microsoft\Windows\UpdateOrchestrator\`, `\Microsoft\Windows\WindowsUpdate\`, `\Microsoft\Windows\WaaSMedic\`, `\Microsoft\Windows\InstallService\` | `schtasks /change /disable`, once per unique task name; each one is also recorded in `blocked_tasks.ini` | Yes — every disabled tracked task is re-enabled, including one created or renamed after the snapshot |
| Policy values under `HKLM\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate\AU` | Nothing. This version writes no policy value; a snapshot from a pre-1.2 build is undone once (see below) | Legacy snapshots only |
| `UpdateGateGuard` service | Started if installed; not installed by default | Left running until the guard button removes it |
| `C:\ProgramData\UpdateGate` | `state.ini`, `status.ini`, `snapshot.ini` / `snapshot.bak`, `blocked_tasks.ini` and `guard.log` updated; the folder is locked to SYSTEM and Administrators (Users read-only) | — |

## How it works

* `state.ini` keeps the requested mode (`blocked` / `partial` / `allowed`) plus the reasons for a
  partial block.
* `snapshot.ini` keeps the original service start types and task states, written on the first
  block; `snapshot.bak` keeps the last known-good copy, and an incomplete snapshot is rejected
  instead of trusted.
* `blocked_tasks.ini` is the exact set of tasks the gate disabled and has not restored, with the
  time each was first disabled. It is written atomically under a file lock (block and the guard can
  both write it) and an entry is removed only after the task was verifiably enabled or no longer
  exists. It closes the window in which a task created or renamed after the snapshot stayed
  disabled.
* `status.ini` is published by the app, the guard and the CLI so the window can show the service
  start types and task counters without opening the service manager per service or re-enumerating
  tasks on every repaint; it is rewritten only when it changes. `mode=` is the mode that was
  measured on the pass that wrote the file (never the intent in `state.ini`), `mode_item=` and
  `mode_reason=` name what keeps a partial state partial, the counters carry `tasks_measured_at` and
  `tasks_stale`, `svc=<name>=<start>` carries the start types, `medic_protected` records the
  documented Medic exception, and `alert=` / `alert_since=` / `alert_item=` publish the open
  partial-state alert episode. A writer publishes the freshest measurement it knows about rather than
  its own older in-memory copy.
* `restore.req` and `restore.ack` carry a restore request and its verdict between the elevated app
  and the SYSTEM guard. A request is single use, expires after five minutes, and is ignored unless
  it sits in the locked state folder and the file itself is administrator-only.
* `restore.progress` is written by the guard while it works on a request: one entry per step, with
  the operation, the step count and the last line it recorded. The command line reads it to show
  that a long transition is alive and deletes nothing; it is removed when the verdict is published.
  It never decides an exit code - only `restore.ack` does.
* `guard.log` is a small human-readable event log. Every corrective change is one compact line,
  `intervention kind=re-disable target=service:wuauserv count=3`, and the newest line is shown by
  `--status` and in the window. The count covers the current log and one rotated file.
* All state lives in `C:\ProgramData\UpdateGate`.

Policy is not a blocking mechanism on Windows 10/11, and this version does not pretend otherwise:
`C:\Windows\PolicyDefinitions\WindowsUpdate.admx` marks `NoAutoUpdate` as supported on Windows XP
only, and `AUOptions` accepts only `2`, `3`, `4`, `5` and `7` — values that enable behavior, not a
value that disables Windows Update. UpdateGate 1.1 and earlier wrote `NoAutoUpdate=1` and
`AUOptions=1`; those writes are gone. The effective block is the disabled services and scheduled
tasks. A snapshot written by a pre-1.2 build still records those two values, and `--allow` restores
or removes them once so an upgrade does not leave the old build's change behind; the notes call
those lines `legacy policy`.

The guard runs the same executable with `--svc`, registered as:

```text
"C:\Program Files\UpdateGate\UpdateGate.exe" --svc
```

## Known limitations

* **Blocking waits for an update that is in progress.** `--block` reads the state Windows writes
  around servicing — `WindowsUpdate\Auto Update\RebootRequired`, Component Based Servicing's
  `RebootPending` and `PackagesPending` keys, a `PendingFileRenameOperations` value that names a
  Windows servicing path, and a running task in the tracked update folders — and refuses with exit
  code `6` when any of them says an update is pending or installing. Stopping and disabling the
  update services in that window can break the install. Let the update finish (reboot if Windows
  asks) and block again, or use `--block --force` (Shift+click the red button in the window) to
  block anyway. While Windows is *actively* servicing, the guard pauses its enforcement instead of
  stopping services underneath the install; a mere pending reboot does not pause it.
* **Enable updates re-enables every tracked task.** The gate does not keep a reliable identity for
  a task across a rename, so it restores every disabled task in the four tracked folders, and the
  snapshot/ledger decide the wording of the notes. A task that was already disabled before the
  first block is restored too; the snapshot records what it saw, but the restore does not treat
  "disabled before UpdateGate" as a reason to leave it off.
* **A lost snapshot restores defaults, not your values.** Without `snapshot.ini` and
  `snapshot.bak`, *Enable updates* falls back to the Windows defaults rather than to the
  configuration the machine had before the first block, and says so. Uninstalling removes the state
  folder and the snapshot with it.
* **Counts are unique task names.** `schtasks /query` returns one row per trigger; the app folds
  those rows into one entry per task name so the counters do not inflate (the machine we measured has
  267 `schtasks` rows for 193 tasks in total).
* **Idle is not zero.** While blocked, the guard re-checks the services every 30 seconds and runs
  one full task enumeration every 5 minutes. CPU use is low, but there is periodic disk and process
  activity.
* **Run at login still asks for UAC.** The window is elevated, so the login start shows the UAC
  prompt (or starts silently where `ConsentPromptBehaviorAdmin=0`). A non-elevated UI is planned; for
  now, clear *Run at login* if the prompt at sign-in is not acceptable. The value lives in the current
  user's hive; it is not installed for other accounts.
* **Unelevated `--status` undercounts.** It cannot read the protected Update Orchestrator tasks, so a
  low task count means "incomplete", not "nothing is disabled".
* **A launch-protected service is disabled through its registry value.** `WaaSMedicSvc` carries
  `LaunchProtected=2`, and the service manager refuses `ChangeServiceConfig` for it even for
  `LocalSystem` (error 5). Windows servicing can also reset its start type behind the gate: it did on
  2026-12-20, and the gate could not put it back for two days. Disabling such a service now falls back
  to writing `Start` in `HKLM\SYSTEM\CurrentControlSet\Services\<name>` directly, and the write is
  verified twice — the value is read back, and the service manager is asked for the same start type
  after a short delay. The fallback is logged as
  `intervention kind=registry target=service:<name>/registry-verified`, and the guard re-applies it on
  its next pass (every 30 seconds) if servicing resets the service again. *Enable updates* still
  reports `allowed` with an explicit exception for the service, because the fallback is for disabling
  only: a restore keeps the SCM-only path. Check the state with `sc qc WaaSMedicSvc` and
  `reg query HKLM\SYSTEM\CurrentControlSet\Services\WaaSMedicSvc /v LaunchProtected`.
* **`status.ini` publishes a measured mode, not the intent.** `mode=` in
  `C:\ProgramData\UpdateGate\status.ini` is derived from the three services' start types and the
  tracked tasks' states on the pass that wrote the file; a `partial` mode carries `mode_item=` and
  `mode_reason=` lines naming what is wrong. `--status` and the window derive their mode through the
  same function, so they agree with the file. The intent stays in `state.ini` (`Mode=`), which is what
  the guard enforces.
* **A partial state that outlives its settling time is announced.** When the measured state stays
  `partial` for more than two enforcement passes (about 90 seconds), the guard opens one alert
  episode: one `intervention kind=partial-alert` line in `guard.log`, a banner in the window naming
  the items, and one tray notification when the window is in the tray. The banner and the
  notification follow the measurement, not the flag: the guard keeps the episode open until its next
  pass sees the recovery, so for those few seconds `status.ini` still says `alert=1` while the
  machine already measures `blocked` or `allowed`, and the window shows the alert only while the mode
  it paints is `partial`. The episode closes when a measurement is complete again, so a condition
  that persists for hours is still one line and one notification. The notification needs the window
  process running, because it owns the tray icon; with the window closed completely, the banner and
  the log line are what remain.
* **The protected items need the guard.** Windows refuses the Update Orchestrator tasks and the
  Medic service to an administrator token. With the guard installed, `--allow` hands the restore to
  it and waits for the verdict; without it, the command restores what an administrator can and lists
  any task Windows refuses to enable as a named exception.
* **One `--allow` converges, and a failure ends in a consistent mode.** A refused service or task is
  retried three times with a short wait, and every retry is one progress line. If an update task still
  refuses, the restore ends `allowed` with an explicit exception list naming it (the gate is open and
  the task stays disabled); if a service or a legacy policy value still fails, the whole transition is
  rolled back to `blocked` with the failing item named, instead of leaving the services half-restored
  for the guard to contradict. A second `--allow` is no longer needed to finish the first one.
* **A slow restore is shown as in progress, not as a failure.** `--block`/`--allow` wait up to 600
  seconds for the guard's verdict (`--wait=<seconds>` changes that) and print one line per step from
  `C:\ProgramData\UpdateGate\restore.progress`. If the budget runs out, the command exits `3`, which
  means *pending, not failed*: the guard keeps working and the request stays queued until it expires
  after five minutes. Run `--status` in a minute; it shows the running transition or the verdict.
  The window only waits 30 seconds, because it cannot repaint while it waits.
* **Intervention counters cover the retained log.** `guard.log` rotates at 1 MiB (one `.1` copy
  kept), and an intervention count reads both files. A count resets only when both files have been
  replaced.
* **A partial block is reported as partial.** When a service or task refuses the change, the app
  keeps the gate but reports `partial` with the reasons and exits non-zero from the CLI instead of
  claiming a block.
* **Blocking also affects Microsoft Store app updates and Windows Defender definition updates**,
  because they use the same services.
* **No code signature.** SmartScreen and UAC show "Unknown publisher"; verify downloads with
  `SHA256SUMS`.
* **Installer text.** The step counter reads "step x of 3" for a five-page wizard. Cancel is
  honoured only at the step boundaries before the older install is removed; after that the button is
  withdrawn and the window says the step cannot be cancelled.

## Project layout

| File | Purpose |
| --- | --- |
| `proc.{h,cpp}` | Process plumbing: this image's own path, the guard's stop flag, child-process capture. |
| `elevation.{h,cpp}` | Which operations need an administrator token, the `runas` launch of this image, the notes and exit code the child reports back, and the pending state the window paints. |
| `winupdate.{h,cpp}` | Services through the SCM, tracked tasks through `schtasks`, the legacy policy values, update-activity probes. |
| `state.{h,cpp}` | The administrator-only data folder, the atomic text replace, `state.ini`, `snapshot.ini`, the blocked-task ledger, `status.ini`. |
| `log.{h,cpp}` | `guard.log`, the intervention trail and console output. |
| `plan.{h,cpp}` | The pure seam: the block plan and the restore plan computed from a state snapshot, and the task-restore decisions. No I/O, no mutable state. |
| `engine.{h,cpp}` | One block or allow operation, the mode assessment, and the task counters published in `status.ini`. |
| `restore.{h,cpp}` | The restore handshake, the progress the guard publishes, and the wait that becomes an exit code. |
| `guard_service.{h,cpp}` | The service loop, recovery registration, the enforcement pass, and install/remove. |
| `ui.{h,cpp}` | The window: layout, painting, hit testing, keyboard focus, accessibility annotations, the tray icon and log viewer it owns. |
| `tray.{h,cpp}` | The notification-area icon and its two-item menu. |
| `log_window.{h,cpp}` | The in-app log viewer window. |
| `cli.cpp` | Argument parsing, the `--status` report and the process entry point. |
| `installer.{h,cpp}` | The installer core: files, guard service, shortcut, ARP entry, restore, install/uninstall steps. |
| `setup_ui.{h,cpp}` | The installer wizard and its entry point. |
| `aclcheck.h` | Install-path and state-folder ACL policy, and the task/service name allowlists. |
| `restore_handshake.h` | The restore request/verdict/progress file formats, their validation, the wait budget and the caller's wait loop. |
| `servicecfg.h` | Recovery actions and launch-protection queries, shared by the app and the installer. |
| `arp.h` | The Programs and Features entry: measured sizes, real `REG_DWORD` flags, read-back verification. |
| `confirm.h` | The two-step confirmation state machine shared by the app and the wizard. |
| `autostart.h` | The per-user `HKCU\...\Run` value for *Run at login*. |
| `setup_flow.h` | The installer's steps, progress percentage, cancel policy and verified uninstall verdict. |
| `uiaccess.h` | Accessible names and roles for the painted controls (`IAccPropServices`). |
| `tray_click.h` | The tray notification decoder: legacy mouse messages and the version-4 `NIN_SELECT` / `WM_CONTEXTMENU` forms. |
| `log_view.h` | The in-app log viewer: the bounded `guard.log` tail read and the open/refresh/close state. |
| `restore_converge.h` | The `--allow` retry budget and the accounting that decides complete, allowed-with-exceptions or rollback. |
| `tests/` | The 16 harnesses (1,885 checks: plans and parsers, state, ledger, handshake, status, DPI, UI, accessibility, tray/log, restore) and their one build script, run by CI. |
| `resource.rc` / `setup.rc` | Icons, manifest, `VERSIONINFO` resources and the installer payload (app, icon, README). |
| `version.h` | The single version source for the resources, the installer and the ARP entry. |
| `CMakeLists.txt` / `CMakePresets.json` | The project file: both executables, `/W4 /WX`, no `/wd`. |
| `build.bat` / `build_setup.bat` | Thin wrappers over the CMake project; they copy the images to the repository root. |
| `icon.ps1` / `tray_icon.ps1` | Regenerate the multi-size icons from code. |
| `.github/workflows/build.yml` | CI: build, `/W4 /WX` gate, CLI smoke test, SHA-256 artifact. |
| `.github/workflows/release.yml` | Tag releases with `SHA256SUMS` attached. |
| `CHANGELOG.md` / `SECURITY.md` | Release history and vulnerability reporting. |

## Notes

* UpdateGate changes system services and scheduled tasks. Read the code before running it on a
  production machine; the uninstall path restores updates first, verifies that `wuauserv` is no
  longer disabled, and only then deletes files, subject to the limitations above.
* No network access, no telemetry, no external dependencies.
* Windows may put a newly registered tray icon into the *hidden icons* (^) overflow; drag it out once
  if you want it permanently visible.

## Persian quick start

A Persian guide lives in [README.fa.md](README.fa.md).

## License

MIT — see [LICENSE](LICENSE).
