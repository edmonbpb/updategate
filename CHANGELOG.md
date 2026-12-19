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
  zero, the task counter counts `schtasks` rows (27 rows / 17 unique tasks), restore requires a
  valid `snapshot.ini`, the guard cadence is 30 s for services and 5 min for tasks, the policy
  layer is ineffective on Windows 10/11, and unelevated `--status` undercounts tasks.

### Fixed

- The Persian build section no longer claims `build.bat` hard-codes the default `vcvars64.bat`
  path; both languages now document `vs_env.bat` and `vswhere`.

## [1.0.0] - 2026-12-19

- First public release: one-click block/allow, guarded service, tray UI, custom installer.
