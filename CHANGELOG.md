# Changelog

All notable changes to UpdateGate are documented here. Versions come from
`version.h`; the format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/).

## [Unreleased]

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
