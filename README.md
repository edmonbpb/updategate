# UpdateGate

A small native Windows app that turns Windows Update on and off with a single click, and keeps the
decision enforced in the background with a resident service.

No background bloat, no telemetry, no third-party runtime: a single C++ `.exe` (≈250 KB) plus a
single-file installer (≈460 KB) that carries the app, the icon and the uninstaller inside it.

![UpdateGate window](docs/ui.png)

## What it does

* **One click to block.** Disables the Windows Update service (`wuauserv`), the Update Orchestrator
  (`UsoSvc`), the Windows Update Medic service (`WaaSMedicSvc`) and every `UpdateOrchestrator`
  scheduled task — 27 of them on a stock Windows 11 install.
* **One click to allow.** Restores the exact configuration that was saved the first time you blocked
  anything (start types, service states and task states), so nothing is guessed on the way back.
* **Guard service.** `UpdateGateGuard` runs as a `LocalSystem` auto-start service. It re-checks the
  machine every few seconds and re-disables anything Windows quietly turns back on, including while
  nobody is logged in. Closing the window does not stop it.
* **Live status.** The window shows the current mode and the state of the three services, the number
  of disabled tasks, and the last event, refreshed from disk — so idle CPU stays at zero.
* **Installer wizard.** Five real steps: welcome → install folder → options → progress → finish.
  Start Menu shortcut, Programs and Features entry, custom folder, and a clean uninstall that
  re-enables Windows Update before removing files.
* **Stays in the background.** The title-bar close button hides the window to the notification area
  instead of quitting; the tray menu restores it or exits for real.

## Requirements

* Windows 10 or Windows 11, x64.
* Administrator rights — the app manifest requests elevation, so Windows shows a UAC prompt on every
  launch. This is required to change service and task state.
* To build: MSVC (Visual Studio 2022 or the Build Tools) with the standard `vcvars64.bat`.

## Install

Download `UpdateGateSetup.exe` from the [releases page](https://github.com/edmonbpb/updategate/releases)
and run it. The wizard installs to `C:\Program Files\UpdateGate` by default, registers the guard
service and adds a Start Menu shortcut.

To remove it, run the installer again (it offers *Uninstall* when the app is already present) or use
*Apps & features* in Windows settings.

## Usage

Two buttons do the work:

| Button | Effect |
| --- | --- |
| Disable updates (red) | Saves a snapshot of the current configuration, then disables the services, the Medic service and all Update Orchestrator tasks. |
| Enable updates (green) | Restores the snapshot, so Windows Update runs exactly as it did before. |

The guard button installs or removes the background service; the status line below it shows whether
the guard is installed and running.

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

The installer accepts `--install` and `--uninstall` for silent, windowless operation.

## Build

```bat
build.bat          :: compiles UpdateGate.exe (needs the MSVC environment)
build_setup.bat    :: compiles UpdateGateSetup.exe, embedding the app + icons + README
```

Both scripts call `vs_env.bat` first, which finds the MSVC toolchain through `vswhere` (Visual Studio
2022 / Build Tools) and falls back to the usual install paths. `icon.ps1` and `tray_icon.ps1`
regenerate `app.ico` / `tray.ico` (PowerShell + System.Drawing, multi-size, no external tools).

GitHub Actions builds the installer on every push and uploads it as an artifact.

## How it works

* `state.ini` keeps the current mode (`blocked` / `allowed`).
* `snapshot.ini` keeps the original service start types and task states, written on the first block.
* `status.ini` is published by the app so the window can show state without re-querying services on
  every repaint; the guard and the CLI write it too.
* `guard.log` is a small human-readable event log, shown as the last-event line in the window.
* All state lives in `C:\ProgramData\UpdateGate`.

The guard runs the same executable with `--svc`, registered as:

```text
"C:\Program Files\UpdateGate\UpdateGate.exe" --svc
```

## Project layout

| File | Purpose |
| --- | --- |
| `updategate.cpp` | The app: service and task control, snapshot/restore, guard loop, CLI, GDI+ UI, tray. |
| `setup.cpp` | The installer wizard: install/uninstall, service registration, shortcut, ARP entry. |
| `resource.rc` / `setup.rc` | Icons, manifest and the installer payload (app, icon, README, itself). |
| `build.bat` / `build_setup.bat` | One-shot MSVC builds (no project files needed). |
| `icon.ps1` / `tray_icon.ps1` | Regenerate the multi-size icons from code. |

## Notes

* UpdateGate changes system services and scheduled tasks. Read the code before running it on a
  production machine; the uninstall path restores the snapshot and re-enables Windows Update first.
* No network access, no telemetry, no external dependencies.
* Windows may put a newly registered tray icon into the *hidden icons* (^) overflow; drag it out once
  if you want it permanently visible.

## Persian quick start

A Persian guide lives in [README.fa.md](README.fa.md).

## License

MIT — see [LICENSE](LICENSE).
