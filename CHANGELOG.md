# Changelog

All notable changes to this project are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Security

- Fixed a local root escalation: the root worker wrote its result file
  into the account's home and followed a link there, so any account could
  take ownership of a system file such as `/etc/passwd`. The job now goes
  to the worker on standard input and the result comes back on standard
  output; the worker never writes inside the home.
- Fixed a race in the root worker: it checked a path and then changed it
  by path, so swapping a folder for a link in between let an account take
  over a system file. The worker now walks each path one verified folder
  at a time, changes ownership with `lchown()`/`lchgrp()`, changes modes
  with the account's own effective uid, refuses hard-linked files and
  refuses to run without `fs.protected_hardlinks`.
- The worker now refuses callers that are not cPanel accounts, and the
  sudo rule allows exactly one command line with no extra arguments.
- Scan results no longer send absolute filesystem paths to the browser.

### Fixed

- Repairs no longer break cPanel's own layout: the cPanel service groups
  `mail` and `nobody` are accepted and kept, setgid folders are not
  flagged, and LiteSpeed's `lscache` and CloudLinux's `.cagefs` are
  skipped.
- World-writable executables are repaired to `0755` instead of `0644`.
- The worker's exit code was lost on PHP before 8.3, so every repair was
  reported as failed.
- ShellCheck warning SC2337 in `installer.sh`.
- The app kept its PHP session in `~/tmp`, cPanel's default. When `~/tmp`
  was one of the root-owned folders the tool exists to repair, the CSRF
  check failed and no scan could start. Sessions now live in
  `~/.repairfileownership/sessions`.
- After Repair All the list still showed every issue from the old scan;
  it now scans again automatically.
- Single-item repairs matched results to rows by position, which broke
  once the worker started repairing ownership first; they now match by
  type and path.
- The Healthy counter counted an entry twice when it had both an
  ownership and a permission issue.
- "Load more" showed when there was nothing more to load, and Repair All
  stayed enabled with no issues left.

### Added

- Container integration tests (`tests/integration/`) covering the attacks
  above and a full scan and repair, run in CI.
- Screenshots from a live cPanel & WHM install.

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
