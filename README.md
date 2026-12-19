# UpdateGate

A small native Windows app that turns Windows Update on and off with a single click, and keeps the
decision enforced in the background with a resident service.

No telemetry and no third-party runtime: one C++ `.exe` (257 KiB as built here) plus a single-file
installer (477 KiB) that carries the app, the icon and the uninstaller inside it. The app requests
administrator rights on every launch and keeps a small elevated tray process while it is open; the
resident guard service exists only if you install it.

![UpdateGate window](docs/ui.png)

## What it does

* **One click to block.** Disables the Windows Update service (`wuauserv`), the Update Orchestrator
  (`UsoSvc`) and the Windows Update Medic service (`WaaSMedicSvc`), then disables every tracked
  scheduled task under `\Microsoft\Windows\UpdateOrchestrator\`, `\Microsoft\Windows\WindowsUpdate\`
  and `\Microsoft\Windows\WaaSMedic\`.
* **One click to allow.** Restores the service start types, task states and the two Windows Update
  policy values recorded in `snapshot.ini` on the first block. The restore needs that snapshot: if
  `snapshot.ini` is missing or corrupt there is no fallback and updates stay blocked (see *Known
  limitations*).
* **Guard service.** `UpdateGateGuard` runs as a `LocalSystem` auto-start service. It checks the
  three services every 30 seconds and the full task list every 5 minutes, and re-disables anything
  Windows quietly turns back on, including while nobody is logged in. Closing the window does not
  stop it.
* **Live status.** The window refreshes every 2 seconds. Each refresh opens the service manager six
  times (start type and state for each of the three services) and reads `guard.log`; the task
  counters come from `status.ini`. Idle CPU is low but not zero: while blocked, the guard rewrites
  `status.ini` about every 30 seconds and runs `schtasks` three times per 5-minute cycle (one full
  `schtasks /query` took 2.6 s on the machine we measured).
* **Installer wizard.** Five pages: welcome → install folder → options → progress → finish. Start
  Menu shortcut, Programs and Features entry, custom folder, and an uninstall that re-enables
  Windows Update before removing files. The wizard's own counter reads "step x of 3", and Cancel
  does not stop the install page.
* **Stays in the background.** The title-bar close button hides the window to the notification area
  instead of quitting; the tray menu restores it or exits for real.

## Requirements

* Windows 10 or Windows 11, x64.
* Administrator rights — the app manifest requests elevation, so Windows shows a UAC prompt on every
  launch. This is required to change service and task state. `--status` also runs unelevated, but
  then it cannot see the protected Update Orchestrator tasks and undercounts them.
* To build: MSVC (Visual Studio 2022 or the Build Tools) with the standard `vcvars64.bat`.

## Install

Download `UpdateGateSetup.exe` and `SHA256SUMS` from the
[releases page](https://github.com/edmonbpb/updategate/releases) and run the installer. The wizard
installs to `C:\Program Files\UpdateGate` by default, registers the guard service and adds a Start
Menu shortcut.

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
| Disable updates (red) | Saves a snapshot of the current configuration if no valid one exists, then disables the services, the Medic service and all tracked tasks. |
| Enable updates (green) | Restores the snapshot. Without a valid `snapshot.ini` nothing can be restored and updates stay blocked. |

The guard button installs or removes the background service; the status line below it shows whether
the guard is installed and running. The window does not surface failures of individual service or
task changes — the CLI prints the notes, the GUI does not.

### Closing the window

The close button hides the window to the notification area — the program keeps running. Double-click
the tray icon (or right-click → *Open UpdateGate*) to bring it back, right-click → *Exit* to really
quit. Launching the `.exe` again while it is hidden restores the existing window instead of starting
a second copy.

### CLI

```text
UpdateGate.exe --status          print the current state
UpdateGate.exe --block           block Windows Update
UpdateGate.exe --allow           restore Windows Update
UpdateGate.exe --install-guard   register and start the guard service
UpdateGate.exe --remove-guard    stop and delete the guard service
UpdateGate.exe --svc             run as the service entry point (used by the guard)
```

The state-changing commands need an elevated prompt. `--status` works unelevated, but it only sees
the tasks the current user may read: in our non-elevated test it reported 6 of the 27 task rows, so
treat a low count as incomplete rather than as proof that nothing is disabled.

The installer accepts `--install` and `--uninstall` for silent, windowless operation.

## Build

```bat
build.bat          :: compiles UpdateGate.exe (needs the MSVC environment)
build_setup.bat    :: compiles UpdateGateSetup.exe, embedding the app + icons + README
```

Both scripts call `vs_env.bat` first, which finds the MSVC toolchain through `vswhere` (Visual
Studio 2022 / Build Tools) and falls back to the usual install paths. The compiler runs with
`/W4 /WX`; the handful of pre-existing warnings in the legacy UI code (unused parameters, locals and
static functions, plus int→float conversions) are listed as `/wd` suppressions in the two batch
files, so any other warning fails the build. `version.h` is the only version source: it drives the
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
| `wuauserv`, `UsoSvc`, `WaaSMedicSvc` | Stopped and start type set to Disabled through both the service manager and `HKLM\SYSTEM\CurrentControlSet\Services\<name>\Start` | Yes — original start type |
| Tasks under `\Microsoft\Windows\UpdateOrchestrator\`, `\Microsoft\Windows\WindowsUpdate\`, `\Microsoft\Windows\WaaSMedic\` | `schtasks /change /disable` | Yes — tasks recorded as enabled are re-enabled |
| `HKLM\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate\AU` — `NoAutoUpdate`, `AUOptions` | Set to `1` | Yes — original value, or deleted if it was absent |
| `UpdateGateGuard` service | Started if installed; not installed by default | Left running until the guard button removes it |
| `C:\ProgramData\UpdateGate` | `state.ini`, `status.ini` and `guard.log` updated | — |

## How it works

* `state.ini` keeps the current mode (`blocked` / `allowed`).
* `snapshot.ini` keeps the original service start types, task states and policy values, written on
  the first block.
* `status.ini` is published by the app, the guard and the CLI so the window can show task counters
  without re-enumerating tasks on every repaint.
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

* **No restore without a snapshot.** `snapshot.ini` is the only record of the original state. If it
  is missing or corrupt, *Enable updates* cannot restore anything, and uninstalling the app deletes
  the last copy of the snapshot along with it.
* **Task counts are row counts.** `schtasks /query` returns one row per trigger, so a single task can
  appear several times. On the machine we measured, the app counted 27 rows for 17 unique tasks in
  the three folders (whereas the whole machine has 267 rows for 193 tasks). The UI and the text
  below report the row count.
* **Idle is not zero.** While blocked, the guard writes `status.ini` every ~30 seconds and runs a
  full task enumeration every 5 minutes. CPU use is low, but there is periodic disk and process
  activity.
* **Unelevated `--status` undercounts.** It cannot read the protected Update Orchestrator tasks, so
  it reported 6 of 27 task rows in our test.
* **Silent failures.** The GUI ignores the result of the block/allow calls; the app writes
  `Mode=blocked` even when service or task changes are refused. Use the CLI to see the notes.
* **Blocking also affects Microsoft Store app updates and Windows Defender definition updates**,
  because they use the same services.
* **No code signature.** SmartScreen and UAC show "Unknown publisher"; verify downloads with
  `SHA256SUMS`.
* **Scaling.** On displays scaled above 100% the click targets are offset from the drawn buttons
  (the hit test mixes logical and physical coordinates), so the UI can seem unresponsive.
* **Installer text.** The step counter reads "step x of 3" for a five-page wizard, and Cancel does
  not interrupt the install page.

## Project layout

| File | Purpose |
| --- | --- |
| `updategate.cpp` | The app: service and task control, snapshot/restore, guard loop, CLI, GDI+ UI, tray. |
| `setup.cpp` | The installer wizard: install/uninstall, service registration, shortcut, ARP entry. |
| `resource.rc` / `setup.rc` | Icons, manifest, `VERSIONINFO` resources and the installer payload (app, icon, README). |
| `version.h` | The single version source for the resources, the installer and the ARP entry. |
| `build.bat` / `build_setup.bat` | One-shot MSVC builds (no project files needed). |
| `icon.ps1` / `tray_icon.ps1` | Regenerate the multi-size icons from code. |
| `.github/workflows/build.yml` | CI: build, `/W4 /WX` gate, CLI smoke test, SHA-256 artifact. |
| `.github/workflows/release.yml` | Tag releases with `SHA256SUMS` attached. |
| `CHANGELOG.md` / `SECURITY.md` | Release history and vulnerability reporting. |

## Notes

* UpdateGate changes system services and scheduled tasks. Read the code before running it on a
  production machine; the uninstall path restores the snapshot first, subject to the limitations
  above.
* No network access, no telemetry, no external dependencies.
* Windows may put a newly registered tray icon into the *hidden icons* (^) overflow; drag it out once
  if you want it permanently visible.

## Persian quick start

A Persian guide lives in [README.fa.md](README.fa.md).

## License

MIT — see [LICENSE](LICENSE).
