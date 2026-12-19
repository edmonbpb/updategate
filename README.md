# UpdateGate

A small native Windows app that turns Windows Update on and off with a single click, and keeps the
decision enforced in the background with a resident service.

No telemetry and no third-party runtime: one C++ `.exe` (299 KiB as built here) plus a single-file
installer (532 KiB) that carries the app, the icon and the uninstaller inside it. The app requests
administrator rights on every launch and keeps a small elevated tray process while it is open; the
resident guard service exists only if you install it.

![UpdateGate window](docs/ui.png)

## What it does

* **One click to block.** Disables the Windows Update service (`wuauserv`), the Update Orchestrator
  (`UsoSvc`) and the Windows Update Medic service (`WaaSMedicSvc`), then disables every tracked
  scheduled task under `\Microsoft\Windows\UpdateOrchestrator\`, `\Microsoft\Windows\WindowsUpdate\`,
  `\Microsoft\Windows\WaaSMedic\` and `\Microsoft\Windows\InstallService\`.
* **One click to allow.** Restores the service start types, task states and the two Windows Update
  policy values recorded in `snapshot.ini` on the first block, then verifies each one. With the
  guard service installed the restore is handed to it through a request file and runs as SYSTEM,
  because Windows refuses part of it to an administrator token (see *Known limitations*); the
  command reports the guard's verdict, not its own optimism. When `snapshot.ini` is missing or
  corrupt it restores `snapshot.bak`; when neither is usable it falls back to the Windows defaults
  (`wuauserv=3`, `UsoSvc=2`, `WaaSMedicSvc=3`, both policy values removed) and says so (see *Known
  limitations*).
* **Guard service.** `UpdateGateGuard` runs as a `LocalSystem` auto-start service. It checks the
  three services every 30 seconds and the full task list every 5 minutes, and re-disables anything
  Windows quietly turns back on, including while nobody is logged in. Closing the window does not
  stop it.
* **Live status.** The window refreshes every 5 seconds and derives what it shows from measured
  state — `blocked`, `partial` (some service or task could not be verified) or `allowed` — instead
  of trusting `state.ini`. It reads the service-written `status.ini` (service start types, task
  counters and their measurement time) and opens the service manager once per refresh, only for the
  guard status. If that file is older than ten minutes or the guard is not running, it takes the
  service start types from one live service-manager pass instead of trusting the file. Only the tail
  of `guard.log` is read, not the whole file, and the window says when the counters it shows are
  old.
  Idle CPU is low but not zero: while blocked, the guard re-checks the services and policies every 30
  seconds and runs one full `schtasks /query` per 5-minute cycle (one full query took 2.6 s on the
  machine we measured). `status.ini` is rewritten only when its contents change.
* **Installer wizard.** Five pages: welcome → install folder → options → progress → finish. Start
  Menu shortcut, Programs and Features entry, custom folder, run at login (on by default), and an
  uninstall that re-enables Windows Update before removing files. The wizard's own counter reads
  "step x of 3", and Cancel does not stop the install page.
* **Stays in the background.** The title-bar close button hides the window to the notification area
  instead of quitting; the tray menu restores it or exits for real. *Run at login* (on by default,
  toggled in the window and set from the installer) writes one per-user
  `HKCU\Software\Microsoft\Windows\CurrentVersion\Run` value and starts the window hidden in the
  notification area at sign-in. It is not a service and does not touch `HKLM`; the installer and the
  uninstaller add and remove the same value. Because the 1.x window runs elevated, Windows shows its
  UAC prompt at sign-in.

## Requirements

* Windows 10 or Windows 11, x64.
* Administrator rights — the app manifest requests elevation, so Windows shows a UAC prompt on every
  launch. This is required to change service and task state. `--status` also runs unelevated, but
  then it cannot see the protected Update Orchestrator tasks and undercounts them.
* To build: MSVC (Visual Studio 2022 or the Build Tools) with the standard `vcvars64.bat`.

## Install

Download `UpdateGateSetup.exe` and `SHA256SUMS` from the
[releases page](https://github.com/edmonbpb/updategate/releases) and run the installer. The wizard
installs to `C:\Program Files\UpdateGate` by default, registers the guard service, adds a Start Menu
shortcut and, unless you clear the option, starts UpdateGate at sign-in. The *Run at login* checkbox
writes a per-user `HKCU\...\Run` value (no machine-wide change); the window opens hidden in the
tray. Because the app runs elevated, sign-in shows a UAC prompt.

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
| Enable updates (green) | Restores the snapshot (or `snapshot.bak`, or the Windows defaults when neither is usable) and only counts as success when every service, task and policy was verified. |

The guard button installs or removes the background service; the status line below it shows whether
the guard is installed and running. The button on its right toggles *Run at login* (per-user; no
elevation is involved in changing it). The card under the buttons shows the notes of the last operation
and, while the mode is *partial*, the reasons the gate is incomplete; the CLI prints the same notes
and exits non-zero when an operation did not verify.

### Closing the window

The close button hides the window to the notification area — the program keeps running. Double-click
the tray icon (or right-click → *Open UpdateGate*) to bring it back, right-click → *Exit* to really
quit. Launching the `.exe` again while it is hidden restores the existing window instead of starting
a second copy.

### CLI

```text
UpdateGate.exe --status          print the current state (fast when status.ini is fresh)
UpdateGate.exe --status --full   force a full task measurement
UpdateGate.exe --block           block Windows Update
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

`--block` and `--allow` return `0` when the change was applied and verified, `1` when something was
refused (the notes name it), `3` when the guard service was asked to restore and did not answer
within 30 seconds, and `4` when the guard refused the request (it was malformed or older than five
minutes). With the guard installed the command exits on the guard's verdict instead of on its own
attempt, so a `0` means the protected items were changed too.

The installer accepts `--install` and `--uninstall` for silent, windowless operation.

## Build

```bat
build.bat          :: compiles UpdateGate.exe (needs the MSVC environment)
build_setup.bat    :: compiles UpdateGateSetup.exe, embedding the app + icons + README
```

Both scripts call `vs_env.bat` first, which finds the MSVC toolchain through `vswhere` (Visual
Studio 2022 / Build Tools) and falls back to the usual install paths. The compiler runs with
`/W4 /WX`; the `/wd` suppressions kept for the legacy UI code (unused parameters, locals and static
functions, plus int→float conversions) are listed in the two batch files, so any other warning
fails the build. The current tree compiles with zero warnings even without them. `version.h` is the only version source: it drives the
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
| Tasks under `\Microsoft\Windows\UpdateOrchestrator\`, `\Microsoft\Windows\WindowsUpdate\`, `\Microsoft\Windows\WaaSMedic\`, `\Microsoft\Windows\InstallService\` | `schtasks /change /disable`, once per unique task name | Yes — tasks recorded as enabled are re-enabled |
| `HKLM\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate\AU` — `NoAutoUpdate`, `AUOptions` | Set to `1` | Yes — original value, or deleted if it was absent |
| `UpdateGateGuard` service | Started if installed; not installed by default | Left running until the guard button removes it |
| `C:\ProgramData\UpdateGate` | `state.ini`, `status.ini`, `snapshot.ini` / `snapshot.bak` and `guard.log` updated; the folder is locked to SYSTEM and Administrators (Users read-only) | — |

## How it works

* `state.ini` keeps the requested mode (`blocked` / `partial` / `allowed`) plus the reasons for a
  partial block.
* `snapshot.ini` keeps the original service start types, task states and policy values, written on
  the first block; `snapshot.bak` keeps the last known-good copy, and an incomplete snapshot is
  rejected instead of trusted.
* `status.ini` is published by the app, the guard and the CLI so the window can show the service
  start types and task counters without opening the service manager per service or re-enumerating
  tasks on every repaint; it is rewritten only when it changes. The counters carry
  `tasks_measured_at` and `tasks_stale`, `svc=<name>=<start>` carries the start types, and
  `medic_protected` records the documented Medic exception. A writer publishes the freshest
  measurement it knows about rather than its own older in-memory copy.
* `restore.req` and `restore.ack` carry a restore request and its verdict between the elevated app
  and the SYSTEM guard. A request is single use, expires after five minutes, and is ignored unless
  it sits in the locked state folder and the file itself is administrator-only.
* `guard.log` is a small human-readable event log, shown as the last-event line in the window.
* All state lives in `C:\ProgramData\UpdateGate`.

The blocking policy layer does not do much on Windows 10/11: `C:\Windows\PolicyDefinitions\WindowsUpdate.admx`
marks `NoAutoUpdate` as supported on Windows XP only, and `AUOptions` accepts only `2`, `3`, `4`, `5`
and `7`, so the `1` written by the app is not a valid option. The effective block is the disabled
services and scheduled tasks.

The guard runs the same executable with `--svc`, registered as:

```text
"C:\Program Files\UpdateGate\UpdateGate.exe" --svc
```

## Known limitations

* **A lost snapshot restores defaults, not your values.** Without `snapshot.ini` and
  `snapshot.bak`, *Enable updates* falls back to the Windows defaults rather than to the
  configuration the machine had before the first block, and says so. Uninstalling removes the state
  folder and the snapshot with it.
* **Counts are unique task names.** `schtasks /query` returns one row per trigger; the app folds
  those rows into one entry per task name so the counters do not inflate (the machine we measured has
  267 `schtasks` rows for 193 tasks in total).
* **Idle is not zero.** While blocked, the guard re-checks services and policies every 30 seconds and
  runs one full task enumeration every 5 minutes. CPU use is low, but there is periodic disk and
  process activity.
* **Run at login still asks for UAC.** The window is elevated, so the login start shows the UAC
  prompt (or starts silently where `ConsentPromptBehaviorAdmin=0`). A non-elevated UI is planned; for
  now, clear *Run at login* if the prompt at sign-in is not acceptable. The value lives in the current
  user's hive; it is not installed for other accounts.
* **Unelevated `--status` undercounts.** It cannot read the protected Update Orchestrator tasks, so a
  low task count means "incomplete", not "nothing is disabled".
* **A launch-protected service stays disabled.** `WaaSMedicSvc` carries `LaunchProtected=2`, and the
  service manager refuses `ChangeServiceConfig` for it even for `LocalSystem`. The app does not write
  its `Start` value into the registry behind the SCM, because that change cannot be verified until a
  reboot; instead *Enable updates* reports `allowed` with an explicit exception and updates work
  without that repair service. Check it with `sc qc WaaSMedicSvc` and
  `reg query HKLM\SYSTEM\CurrentControlSet\Services\WaaSMedicSvc /v LaunchProtected`.
* **The protected items need the guard.** Windows refuses the Update Orchestrator tasks and the
  Medic service to an administrator token. With the guard installed, `--allow` hands the restore to
  it and waits for the verdict; without it, the command restores what an administrator can, names
  the refused tasks and exits 1 instead of claiming a complete restore.
* **A restore request waits at most 30 seconds.** If the guard service is stopped and will not
  start, or does not answer in time, `--block`/`--allow` exit 3 and the request is left in
  `C:\ProgramData\UpdateGate\restore.req` for the guard to pick up when it can; it expires after
  five minutes. Run `--status` before retrying.
* **A partial block is reported as partial.** When a service or task refuses the change, the app
  keeps the gate but reports `partial` with the reasons and exits non-zero from the CLI instead of
  claiming a block.
* **Blocking also affects Microsoft Store app updates and Windows Defender definition updates**,
  because they use the same services.
* **No code signature.** SmartScreen and UAC show "Unknown publisher"; verify downloads with
  `SHA256SUMS`.
* **Installer text.** The step counter reads "step x of 3" for a five-page wizard, and Cancel does
  not interrupt the install page.

## Project layout

| File | Purpose |
| --- | --- |
| `updategate.cpp` | The app: service and task control, snapshot/restore, guard loop, CLI, GDI+ UI, tray. |
| `setup.cpp` | The installer wizard: install/uninstall, service registration, shortcut, ARP entry. |
| `aclcheck.h` | Install-path and state-folder ACL policy, and the task/service name allowlists. |
| `restore_handshake.h` | The restore request/verdict file format, its validation, and the caller's wait loop. |
| `servicecfg.h` | Recovery actions and launch-protection queries, shared by the app and the installer. |
| `resource.rc` / `setup.rc` | Icons, manifest, `VERSIONINFO` resources and the installer payload (app, icon, README). |
| `version.h` | The single version source for the resources, the installer and the ARP entry. |
| `build.bat` / `build_setup.bat` | One-shot MSVC builds (no project files needed). |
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
