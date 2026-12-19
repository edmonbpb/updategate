# Security policy

## Supported versions

Only the latest release receives security fixes. The current release is 1.0.0 (see `version.h`).
Older builds are not supported.

## Reporting a vulnerability

Do not open a public issue for a security problem. Use GitHub's private vulnerability reporting:
open the repository's **Security** tab and click **Report a vulnerability**.

Include the version from `(Get-Item .\UpdateGate.exe).VersionInfo.ProductVersion`, the Windows build,
and reproduction steps. This is a single-maintainer project; expect a first reply within a few weeks
rather than days.

## Security model

UpdateGate runs elevated and its guard service runs as `LocalSystem`. It changes service start
types, scheduled tasks and two Windows Update policy values. That is the product's purpose, not a
vulnerability.

## Known security limitations

These are unfixed limitations, not reports:

- **Install path.** The installer and `--install-guard` accept a user-chosen install folder, and the
  guard service then runs the executable from that folder as `LocalSystem`. If a standard user can
  write to that folder, they can replace the binary and run code as `SYSTEM` at the next service
  start. Keep the default `C:\Program Files\UpdateGate` (administrator-only) until this is fixed.
- **State files.** `C:\ProgramData\UpdateGate` is created with the default `ProgramData` ACL. On a
  machine where the folder does not exist yet, a standard user can create it first and own its
  contents, and the service trusts `state.ini` / `snapshot.ini`. Treat the state as tamper-able by
  local users.
- **No code signature.** Release binaries are not Authenticode-signed, so SmartScreen and UAC show
  "Unknown publisher". Verify downloads with the published `SHA256SUMS`.
- **No telemetry or network access.** The app does not contact any network service.

Behavioural limits (snapshot fallback, task counts, guard cadence) are documented in the "Known
limitations" section of [README.md](README.md).
