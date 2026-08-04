# Changelog

All notable changes to this project are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [1.0.0] - 2026-08-04

### Added

- Initial public release.
- Resumable, time-boxed account scanner detecting ownership mismatches,
  `777`/`666` permissions, world-writable entries, and stray
  setuid/setgid bits, confined entirely to the authenticated cPanel
  account's home directory.
- Privilege-separated repair pipeline: unprivileged scanning/UI tier plus
  a single, narrowly scoped, root-owned repair worker invoked through a
  dedicated `sudoers.d` policy — never a shell, never a client-supplied
  path. See `docs/SECURITY.md`.
- "Repair Selected" and "Repair All" actions, with per-item repair from
  the issue list.
- Framework presets for Laravel, WordPress, Node.js, and generic PHP.
- Scan/repair history (date, files repaired, duration, status).
- Per-account activity log and a separate root-owned audit trail for
  every ownership/permission change.
- Modern, responsive, Jupiter-styled UI with no legacy theme
  dependencies.
- `installer.sh` / `uninstall.sh` with colored output, root/cPanel/OS
  detection, `visudo`-validated sudoers installation, cPanel AppConfig
  registration, and a post-install verification pass.
- GitHub Actions CI: PHP lint, ShellCheck, JSON validation, and installer
  syntax validation.
