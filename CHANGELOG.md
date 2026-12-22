# Changelog

All notable changes to UpdateGate are documented here. Versions come from
`version.h`; the format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/).

## [1.3.2] - 2026-12-22

The amber strip follows the measurement, not the flag.

The guard keeps an alert episode open until a pass observes the recovery, so after a block the
file still says `alert=1` for up to one guard pass while the gate already measures blocked. The
window drew the strip on that flag alone, and a 5 s refresh painted "the gate is locked" and
"the state is still partial" in the same frame.

### Fixed

- `ui::alert_visible(model)` - the flag and the measured mode together - is the one rule every
  alert surface asks: the strip, the height the layout reserves for it, the clipboard report, the
  repaint signature, the tooltip and hit-test layout and the tray balloon. `ui::alert_line(model)`
  is the one text, so the strip and the report cannot name different items.
- The tray balloon asks the same rule once per episode, so a stale episode costs one measurement
  instead of one per fifteen-second poll.
- `test_ui` renders the real `draw()` for all 24 combinations of mode, flag, items and counter
  freshness and compares each frame byte-for-byte with the same model without an episode: the frame
  may differ only while the predicate is true. The 1.3.1 rule fails exactly the eight combinations
  whose mode is not `partial`.

## [1.3.1] - 2026-12-21

Internal cleanup of the audit's last three findings. No user-visible behaviour change: the gate, the
guard, the tray, the log viewer, the installer and every exit code work exactly as in 1.3.0.

### Changed

- The gated items live in one table, `gated.h`'s `k_gated_items[]`: three services and four task
  folders, each with its kind, path, service name and default start type. The block and restore
  plans, the engine, the guard, the state writer, the Windows Update tracker, the CLI, the window and
  the installer's `updates_gated` all read it, and the per-service arrays in `engine.h`, `state.h`
  and `winupdate.h` take their size from `k_gated_service_count`, so a fourth service can no longer
  fall behind the table.
- The window and the setup wizard share `ui_common.h` (palette, rounded rectangles, labels, status
  dots, focus rings, the dark title bar) instead of carrying a copy each.
- The guard service's lifecycle lives in `service_ctl.h`: install, remove, stop, exists, running,
  wait, start type and process id. The installer and the guard's own install/remove paths go through
  it, and the recovery actions are registered and verified in that one place.
- Handle lifetimes are RAII: `unique_handle.h` adds `ug::unique_handle`, `ug::unique_reg_key` and
  `ug::unique_sc_handle`, used by the process capture, the window mutex, the guard's events, the
  installer's worker thread, the process handles in the installer and the elevation launcher, the
  registry keys and every `SC_HANDLE`.
- Window sizes, control metrics, poll intervals and SCM timeouts are named constants instead of
  literals scattered through the sources.

## [1.3.0] - 2026-12-21

Runs the window unelevated and elevates only the operations that change the machine.

`app.manifest` asked for `requireAdministrator`, so every launch showed a UAC prompt and the
whole GDI+/tray window ran with an administrator token for as long as it was open — although
only four operations need one. The window now runs as the person who started it, and those
four operations are launched from it with the `runas` verb on the same image, so the prompt
appears when one of them is triggered.

### Changed

- `app.manifest` requests `asInvoker`. The installer keeps its own `setup.manifest` with
  `requireAdministrator`, so installing and uninstalling still elevate before they start.
- Block, allow, and the guard service's install and remove go through `elevation.cpp`: the
  window launches `UpdateGate.exe --block|--allow|--install-guard|--remove-guard` with
  `ShellExecuteExW` and the `runas` verb, waits for it while pumping messages, and reads the
  notes and the exit code the child leaves in `last_op.txt` in the data folder. The nonce on
  the child's command line (`--report=<nonce>`) is the parent's, so a result left by an
  earlier operation is never shown as this one's.
- A dismissed UAC prompt is its own outcome: the card says "cancelled", nothing is written,
  and the measured mode is untouched. A refused or failed launch names the Win32 error. A
  child that outlives the wait is reported as still running, not as a verdict.
- The window paints the pending state (waiting for the prompt, then the operation running)
  instead of freezing, and ignores a second click while one is in flight.
- The installer's "run UpdateGate" option starts the app unelevated; it no longer needs a
  second prompt.
- The run-at-login entry is unchanged and per-user, so signing in no longer shows a UAC prompt.

### Added

- `elevation.{h,cpp}`: which operations need a token, the `runas` launch with an injectable
  launcher, the result file, and the pending state machine.
- `tests/test_elevation.cpp` (109 checks): the decision table, the launch through an injected
  launcher (cancel, refused, failed, timeout, exit codes 0/1/3/6), the result-file round trip
  and its stale-nonce rejection, the pending state machine, the re-entrant click, and an
  off-screen render proving the pending card paints. All 19 harnesses: 1,975 checks, 0
  failures.

### Known limitations

- The window cannot append to `guard.log` any more, because it no longer holds a token for the
  administrator-only data folder. Its own two log lines (a failed tray icon, the run-at-login
  toggle) are lost; the card still reports both outcomes.
- The window cannot write `alert.ack` either, so an open alert episode may announce its balloon
  once more after a restart. The alert itself is unchanged: the guard still opens the episode
  and the window still shows the amber banner.

## [1.2.5] - 2026-12-21

Makes the tray balloon of the partial-state alert actually appear. 1.2.4 opened the episode
and recorded the announcement, but the balloon was closed before the shell rendered it, so
the alert reached the window and the log and never reached the screen.

### Fixed

- The tray balloon never rendered. `tray.cpp` sent a second `NIM_MODIFY` with an empty
  `szInfo` immediately after the one carrying `NIF_INFO`, "so a later `NIM_MODIFY` does not
  re-show an old alert". On Windows 11 that second call closes the balloon before it is
  drawn: `Shell_NotifyIcon` returned TRUE for both calls, `alert.ack` was written, and no
  balloon appeared. The clear was not needed for its stated purpose either — only a
  `NIM_MODIFY` that carries `NIF_INFO` shows a balloon, so text left in the icon's record
  cannot re-show itself. The record is now emptied only on the two events that end a
  balloon: the person interacting with the icon, and the icon going away.

### Added

- `tray_balloon.h`: the balloon sequence (announce, dismiss, shutdown) with the shell call
  injected, so the only `Shell_NotifyIcon` call site in the module is the one the sequence
  is given. A new episode replaces the balloon in place with one call and no clear before
  it; a repeat of the episode already on screen sends nothing; a refused call is not
  remembered, so the same episode can be retried.
- `tests/test_tray_balloon.cpp` (34 checks): records the call sequence instead of trusting
  the return value, which was TRUE in 1.2.4 for the call that broke the balloon. It asserts
  that one episode is exactly one call carrying `NIF_INFO` and its text, that nothing
  follows it, that a second episode replaces the balloon in place, and that the record is
  emptied only on the two documented events. Against the 1.2.4 sequence it fails 11 checks.
  All 19 harnesses: 1,999 checks, 0 failures (2,009 in CI, where the scratch-service case is
  not skipped).

## [1.2.4] - 2026-12-21

Makes the partial-state alert of 1.2.3 actually reachable. The episode was announced in the
release notes but never opened on a real machine: the pass counter that gates it was never
written to disk, so it restarted at zero on every enforcement pass.

### Fixed

- The partial-state alert episode never opened. The guard reloads `partial_alert.ini` on
  every enforcement pass and only saves it when the state changed, but the pass counter
  was advanced without marking the state changed, so the counter restarted at zero every
  pass and never reached the threshold: `status.ini` published `mode=partial` with its
  item and reason, while no `intervention kind=partial-alert` line, no banner and no tray
  notification ever appeared. Every counter mutation now marks the state changed, so the
  counter persists across passes and a restart of the guard.
- The same pattern in the reset path: a complete pass cleared the counter in memory without
  marking the state changed, so the cleared value was never written. A run of partial
  passes that ended below the threshold left its count on disk and made the next partial
  pass open an episode one pass early. The reset is written now.
- `status.ini` could keep a superseded measurement: the publisher skipped a write when the
  text matched an in-memory copy of what it had written before, even after another process
  (the app's `--status --full`, the CLI) had written a different text. The file itself is
  now the only authority on whether a republish is needed.

### Added

- `tests/test_alert_episode.cpp` (39 checks): the guard's whole enforcement pass — load
  `partial_alert.ini` from disk, step the state machine, save it, write the intervention
  line — moved into `alert.cpp` (`partial_alert_pass`), and the harness drives that same
  function instead of the state machine in memory. It covers three partial passes opening
  exactly one episode, the fourth pass staying silent, the notification decision, the
  episode closing on a complete pass, a second episode after recovery, the reset path, a
  simulated guard restart, and the `status.ini` republish. Against the 1.2.3 behaviour it
  fails 26 checks. All 18 harnesses: 1,965 checks, 0 failures (1,975 in CI, where the
  scratch-service case is not skipped).

## [1.2.3] - 2026-12-21

Closes the launch-protection gap that let a Windows servicing reset of `WaaSMedicSvc` go unnoticed for
two days. The gate now re-locks a launch-protected service through its registry value, publishes the
mode it measured instead of the mode it intended, and announces a partial state once instead of
staying silent.

### Fixed

- A launch-protected service the SCM refuses to change (`ERROR_ACCESS_DENIED` even for `LocalSystem`)
  is now disabled through its registry `Start` value, and the write is verified twice: the value is
  read back, and the service manager is asked for the same start type after a short delay. The
  fallback is logged as `intervention kind=registry target=service:<name>/registry-verified`. Normal
  services keep the SCM-only path, and a restore keeps it too, so the documented `--allow` exception
  for `WaaSMedicSvc` is unchanged. Windows servicing reset that service from disabled to manual on
  2026-12-20; the guard now re-applies the fallback on its next pass instead of reporting a block it
  could not apply.
- `status.ini` published the intent from `state.ini` as `mode=`, so a machine whose service had been
  reset still read `blocked`. It now publishes the mode measured on the pass that wrote the file,
  derived from the three services' start types and the tracked tasks' states, with `mode_item=` and
  `mode_reason=` naming what keeps a partial state partial. `--status` and the window derive their
  mode through the same function (`measure_mode`), so all three agree about the same machine.

### Added

- A partial state that outlives its settling time is announced: more than two enforcement passes
  (about 90 seconds) opens one alert episode — one `intervention kind=partial-alert` line, a banner
  in the window naming the items, and one tray notification when the window is in the tray. The
  episode closes on the next complete measurement, so a condition that persists for hours is one line
  and one notification, not one per pass.
- `tests/test_launch_protection.cpp` (51 checks): the measured mode, the alert state machine, the
  published `status.ini` round trip, and the registry fallback against a real scratch service created
  and deleted inside the run. That last case needs an elevated token and is skipped without one.
  All 17 harnesses: 1,926 checks, 0 failures.

## [1.2.2] - 2026-12-21

Internal refactor. No user-visible behaviour change: the gate, the guard, the tray, the log viewer,
the installer and every exit code work exactly as in 1.2.1.

### Changed

- The two translation units split into 12 modules with narrow headers: `proc`, `winupdate`, `state`,
  `log`, `plan`, `engine`, `restore`, `guard_service`, `ui`, `tray`, `log_window`, plus `cli` and the
  installer's `installer` / `setup_ui`. Dependencies run one way, from `proc` up to `cli`.
- The build is a CMake project (`CMakeLists.txt`, `CMakePresets.json`) that compiles both images with
  `/W4 /WX` and no warning suppressions. `build.bat` and `build_setup.bat` are thin wrappers over the
  presets, so the source list lives in one place.

### Added

- A pure plan seam: `compute_block_plan`, `compute_restore_plan`, `plan_task_restore` and
  `parse_task_csv` decide what a block or a restore changes without touching I/O or mutable state.
  `apply_block` / `apply_allow` execute those plans as data.
- `tests/test_plan.cpp` (58 checks) covers the three plan functions, the `schtasks` CSV parser and the
  `state.ini` / `status.ini` / `snapshot.ini` / ledger parsers on temporary directories. It links
  only `proc`, `winupdate`, `state` and `plan`, so the decision layer builds and runs without the
  engine, the guard or any window.
- All 16 harnesses now run in one CI step: 1,885 checks, 0 failures.

## [1.2.1] - 2026-12-19

Fixes for the three defects the live 1.2.0 verification found.

### Fixed

- Tray icon: clicking it did nothing. `WM_TRAY_MSG` compared the callback's whole `lParam` against
  `WM_LBUTTONUP`, while the shell sends the notification in the low word - the live click arrived as
  `0x00010202` for icon 1 - and a version-4 icon sends `NIN_SELECT` / `NIN_KEYSELECT` /
  `WM_CONTEXTMENU` instead of mouse messages. The low word is decoded now, the icon is registered
  with `NOTIFYICON_VERSION_4`, and both forms restore the window on a left click and open the menu on
  a right click.
- *Open log* did not open the log: `ShellExecuteW` reported success while Windows showed "Pick an
  app", because the packaged Store Notepad cannot be activated from an elevated process. The button
  now opens a read-only in-app viewer with the last 400 lines (up to 128 KiB), the full path, the
  line count and a *Refresh* button; no external handler is involved.
- `--allow` was not idempotent under a transient refusal: one refused protected task left the
  transition partial, mode stayed `blocked`, and the guard re-disabled the services the restore had
  already changed. Every refused item is now retried three times with a short wait and a progress
  line; a task that still refuses ends as a named exception in an `allowed` mode, and a service or
  legacy policy that still fails rolls the whole transition back to `blocked` with the failing item
  named. The handshake, exit codes and `restore.progress` are unchanged.

## [1.2.0] - 2026-12-19

Restore correctness, honest transitions, a complete installer, a faster UI and full keyboard access.

### Added

- `blocked_tasks.ini`: the exact set of tasks the gate disabled, written when a block or a guard
  pass changes a task, under a file lock and with the same atomic replace as every other state file.
  Restore uses the union of the snapshot and this ledger, plus the tracked-folder rule for a task
  the snapshot never saw, so a task created or renamed while the gate was blocking is no longer left
  disabled forever. An entry is removed only after the task was verifiably enabled or no longer
  exists.
- Mid-install guard: `--block` reads the state Windows writes around servicing
  (`WindowsUpdate\Auto Update\RebootRequired`, Component Based Servicing `RebootPending` and
  `PackagesPending`, a `PendingFileRenameOperations` entry for a Windows servicing path, and a
  running task in the tracked update folders). If an update is pending or installing it refuses with
  exit code `6` and names the evidence, instead of stopping the services underneath the install.
  `--block --force` (Shift+click the red button) is the documented override; the guard pauses its
  enforcement while Windows is actively servicing, and resumes when that work ends.
- `intervention` lines in `guard.log`: every corrective change (a service or task re-disabled by
  the guard, a service, task or legacy policy value re-enabled by a restore) is one compact line,
  `intervention kind=re-disable target=service:wuauserv count=3`. The count covers the current log
  and one rotated file, and `--status` and the window show the newest line.
- `restore.progress`: the guard publishes one entry per step of a running transition in the same
  administrator-only folder as the request, and deletes it with the verdict. `--block` / `--allow`
  print a line per step (step count, elapsed time, how long ago the guard last moved) instead of
  waiting silently.
- `--wait=<seconds>` (10 to 3600) sets the verdict budget of `--block` / `--allow`. The default is
  600 seconds, more than twice the slowest cycle measured on the reference machine (273 seconds for
  a 23-task block, 102 seconds for the matching allow).
- `--status` shows a running transition (`transition: block in progress, 17 steps, last step 2s
  ago: ...`), a request still queued for the guard, or the last verdict, so the exit-3 message
  ("pending, run --status") leads somewhere.
- Run at login: a per-user `HKCU\Software\Microsoft\Windows\CurrentVersion\Run` value, on by default
  in the installer, toggled next to the guard button, and removed by the uninstaller. It starts the
  window hidden in the notification area (`--tray`) at sign-in; no service or `HKLM` change is
  involved. Because the 1.x window is elevated, sign-in still shows the UAC prompt.
- Keyboard access in both programs: Tab/Shift+Tab and the arrow keys move the focus, Home/End jump,
  Enter/Space activate the focused control, Escape hides the app to the tray or closes the wizard.
  The focus target has a visible ring, and every painted control is annotated with its Persian
  accessible name and role (`IAccPropServices`).
- The app and the wizard are resizable and maximizable with a sensible minimum; cards grow with the
  window and the notes card takes the remaining height.
- The app inspects its own state: the last event card shows the full log line with a tooltip and the
  log path, *Copy status* puts exactly what the window shows on the clipboard, and *Open log* opens
  `guard.log` (or says it does not exist).
- `tests/ux_harness.cpp` (107 checks) covers the ARP values on a throwaway `HKCU` key, every
  confirmation transition and the installer's progress/cancel/verdict rules; CI runs it.

### Changed

- The policy layer is gone: blocks and guard passes no longer write `NoAutoUpdate` or
  `AUOptions`. Neither can block Windows 10/11 (`NoAutoUpdate` is supported on Windows XP only and
  `AUOptions=1` is not a valid option), so the notes and the status no longer claim a policy change.
  `--status` prints `policy: not managed`. A snapshot written by a pre-1.2 build still records those
  two values and `--allow` restores or removes them once, described as a `legacy policy`.
- `snapshot.ini` no longer records policy values, and a fresh snapshot carries no `reg_` lines.
- Enable updates re-enables every disabled task in the four tracked update folders, including a task
  that was already disabled before the first block: the gate has no stable task identity across a
  rename, so the tracked folders are the safe unit. The README says this instead of implying the
  snapshot can tell the gate's change from the user's.
- The destructive actions in the app take two clicks (`confirm.h`): the first click states what the
  lock does to the whole machine (Store, Defender definitions, drivers, the failed-update banner in
  Settings) or what removing the guard gives up, names the way back, and arms the button; the second
  click within ten seconds runs it, any other click cancels. The CLI keeps its single-step
  behaviour.
- The installer runs install and uninstall on a worker thread that publishes progress and posts
  results, so the window keeps painting and Cancel is possible: it is honoured at the step
  boundaries before the older install is removed and then withdrawn with a line that says the step
  cannot be cancelled. The uninstall page reports the verified outcome (`--allow` exit code and the
  `wuauserv` start type) instead of a green tick that was never checked.
- The window refreshes every 5 seconds from the service-written `status.ini` (service start types and
  task counters with their measurement time) with one service-manager pass for the guard, instead of
  six SCM opens and a full `guard.log` read every 2 seconds. A stale `status.ini` or a stopped guard
  makes it read the services live; only the tail of the log is read.
- `--status` answers from a fresh `status.ini` plus one SCM pass (2.4-4.2 ms on the reference
  machine) and prints `source: status.ini (...)`. When the file is missing, incomplete or older than
  ten minutes it measures and prints `source: measured now (...)`; `--status --full` always measures.
- The first window frame is sized with `AdjustWindowRectExForDpi` before `CreateWindowEx`, so there
  is no second resize or first-paint jump; the tray registration retries from a timer instead of
  sleeping 250 ms on the UI thread.
- `build.bat` / `build_setup.bat` carry no `/wd` suppressions; both translation units compile clean
  at `/W4 /WX`.
- The notification-area icon, the tray menu and single-instance behaviour are unchanged, but the
  window no longer resizes itself at startup and the style now includes `WS_THICKFRAME`.

### Fixed

- Slow restores are no longer reported as failures: a transition that outlives the caller's budget
  exits `3` (*pending, not failed*), the request stays with the guard, the work continues, and the
  verdict can still land after the command returned. The 30-second budget that turned every
  measured transition (102-273 s) into a false failure is gone.
- The window no longer calls a pending transition "incomplete"; the result card says *awaiting
  verdict* in amber while the guard is still working.
- Add/Remove Programs entry (`arp.h`): `NoModify`/`NoRepair` were written as `REG_DWORD` from a
  wide string, so the registry held `0x31` instead of `1`; there was no `EstimatedSize` or
  `InstallDate`, no `VersionMajor`/`VersionMinor`, and a missing `Uninstall.exe` was still named as
  the remove command. The entry is now written from measured file sizes and read back value by
  value before the install reports success; `DisplayVersion`, `VersionMajor` and `VersionMinor` come
  from `version.h`, and an entry without an uninstaller is written with `NoRemove` instead of a
  command that cannot work.
- The installer's Cancel no longer claims to work after the last safe step, and a cancel that
  arrives too late is dropped instead of leaving "cancelling..." on screen forever.

### Removed

- Dead code: the unused `IDD_MAIN` dialog and its control ids, `ui::struct hit`, `geometry::remove`,
  the write-only last-successful-update registry read and `service_state`, and the unused Persian
  parameter of `status_report`.

## [1.1.1] - 2026-12-19

Everything `--allow` could not do with an administrator token now runs in the SYSTEM guard, and the
app says what Windows still refuses.

### Added

- Restore handshake between the elevated app and the SYSTEM guard (`restore_handshake.h`):
  `--block` / `--allow` write `restore.req` with an id, the operation and a five-minute expiry into
  the locked state folder, ring a user-defined service control, and wait up to 30 s for
  `restore.ack`; the guard re-checks that the folder and the request file are administrator-only and
  that the request is fresh and well formed, performs the restore as SYSTEM, publishes the verdict
  and deletes the request. Exit codes: `0` applied and verified, `1` something was refused and named
  in the notes, `3` no verdict within 30 s (the request stays for the guard), `4` the guard refused
  the request. Without a guard the operation still runs in-process and names what an administrator
  cannot change.
- `servicecfg.h` holds the guard's recovery actions and the launch-protection query, so
  `UpdateGateSetup.exe` and `--install-guard` register and verify the same failure block.
- `status.ini` carries `tasks_measured_at` and `tasks_stale`, and the window and `--status` show the
  age of the task counters instead of presenting them as current.

### Changed

- `--allow` completes: the restore runs in the guard as SYSTEM, so the eight
  `\Microsoft\Windows\UpdateOrchestrator\` and `\Microsoft\Windows\WaaSMedic\` tasks that refuse
  an administrator token are re-enabled, and the mode reads `allowed` when everything restorable is
  restored.
- A guard pass that did not measure the tasks publishes the last measurement with its timestamp
  marked stale instead of overwriting a fresher one with its own older in-memory counters (observed
  in 1.1.0: `status.ini` said 23/23 while 19 tasks were disabled).
- `UpdateGateSetup.exe --install` registers the guard's restart-on-failure recovery actions, which
  1.1.0 left unset until `--install-guard` was run.

### Known limitation

- `WaaSMedicSvc` carries `LaunchProtected=2` and refuses `ChangeServiceConfig` even for SYSTEM, so
  it stays at `START_TYPE 4` after `--allow`. It is reported as `exception: service WaaSMedicSvc is
  launch-protected (level 2)`, counted in `services_exempt` so a fully restored machine still reads
  `allowed`, and never written through the registry behind the SCM. Windows Update works without the
  repair service.

## [1.1.0] - 2026-12-19

### Added

- `SHA256SUMS` in CI and in releases, with verification steps in both READMEs.
- `CHANGELOG.md` and `SECURITY.md`.
- "What this actually changes" and "Known limitations" sections in both READMEs, based on measured
  behaviour rather than intent.

### Changed

- `version.h` is the single version source. Both executables now carry a real `VERSIONINFO`
  resource, and the Add/Remove Programs `DisplayVersion` and the wizard's version line read from it.
- The build runs with `/W4 /WX`. Pre-existing warnings in the legacy UI code are listed as `/wd`
  suppressions in `build.bat` / `build_setup.bat`; any other warning fails the build.
- CI pins every action to a commit SHA, runs with `permissions: contents: read`, smoke-tests
  `UpdateGate.exe --status`, and publishes both executables with `SHA256SUMS` as an artifact.
- A tag-triggered release workflow checks the tag against `version.h`, rebuilds, and attaches both
  executables plus `SHA256SUMS` to the GitHub release.
- README and README.fa corrected against measured behaviour: idle CPU and disk activity are not
  zero, the guard cadence is 30 s for services and 5 min for tasks, the policy layer is ineffective
  on Windows 10/11, and unelevated `--status` undercounts tasks.
- Version 1.1.0: the window and the installer are DPI-aware (logical layout, `WM_DPICHANGED`, hit
  tests in the same coordinate space as the drawing).
- The displayed mode is derived from measured state (`blocked` / `partial` / `allowed`) instead of
  trusting `state.ini`; a partial gate is reported as partial, with reasons, in the window and in
  the CLI exit code.
- Restore no longer depends on one file: `snapshot.bak` is kept and used when `snapshot.ini` is
  missing or corrupt, an incomplete snapshot is rejected, and with no usable snapshot the app
  restores the Windows defaults and says so. `state.ini` / `status.ini` / `snapshot.ini` are written
  atomically, and the mode is written last, after the changes are verified.
- Uninstall restores updates first, verifies that `wuauserv` is no longer disabled, and only then
  removes files and the service.
- Tracked tasks now include `\Microsoft\Windows\InstallService\`; task counts are unique task
  names, not `schtasks` rows, and the guard enumerates them once per pass.
- Service start types are changed through the service manager only and verified with
  `QueryServiceConfigW`; the guard registers restart-on-failure recovery actions.
- Local privilege boundary: the install folder must be Administrators-only before the guard service
  is registered, `C:\ProgramData\UpdateGate` is created with and verified against a protected
  SYSTEM/Administrators DACL, task and service names restored from state are checked against a
  strict allowlist, and the session-0 service process is stopped through the SCM instead of being
  terminated.
- `write_uninstall_entry` reports failures instead of dropping them; the Add/Remove Programs version
  comes from `version.h`.

### Fixed

- The Persian build section no longer claims `build.bat` hard-codes the default `vcvars64.bat`
  path; both languages now document `vs_env.bat` and `vswhere`.

## [1.0.0] - 2026-12-19

- First public release: one-click block/allow, guarded service, tray UI, custom installer.
