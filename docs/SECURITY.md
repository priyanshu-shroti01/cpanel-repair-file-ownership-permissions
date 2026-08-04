# Security Model

This document explains the threat model and privilege-separation design
behind Repair File Ownership & Permissions. Read this before deploying the
plugin on a production server, and before reviewing or modifying the code.

## Goals

1. A cPanel user can only ever scan or repair files inside **their own**
   home directory (`/home/<their-username>` or the server's configured
   home root for that account).
2. No cPanel user can affect any other account, or any system path, under
   any input.
3. Every privileged (root) operation is narrowly scoped, independently
   re-validated, and fully logged.
4. No user-supplied string is ever interpreted by a shell.

## Why root is needed at all

The application is registered with cPanel's AppConfig system as a
`service=cpanel` app, so cpsrvd executes it **as the authenticated cPanel
account**, not as root. That is deliberate: scanning (reading directory
listings and file metadata) never needs elevated privileges, and running
as the account keeps the blast radius of any bug in the scanning code
limited to what that account can already do.

The one operation that unavoidably needs root is `chown`: on Linux, only
root can change a file's owner. A cPanel account cannot give itself back
ownership of a file that backup/restore, a bad `unzip -o` as root, or a
migration script left owned by `root` or another user. `chmod` on a
file the account does not own has the same problem.

## Privilege separation design

Rather than relying on undocumented internal cPanel privilege-escalation
APIs, this plugin uses two well-understood, independently auditable Linux
mechanisms: a single-purpose sudoers rule and a self-contained root
script.

```
 Browser (cPanel user)
        │  HTTPS, cPanel session + CSRF token
        ▼
 src/app/*  (PHP, runs as the authenticated account -- cpsrvd/service=cpanel)
        │  scans/lists/repairs files the account already owns directly
        │
        │  for anything it cannot do itself, writes a job file INSIDE
        │  the account's own home directory, then:
        │
        │      sudo -n <php> <worker> <job-id>
        ▼
 src/worker/repair-worker.php  (root, via sudo, mode 0700 root:root)
        │  re-derives the caller from $SUDO_USER (set by sudo, not
        │  forgeable by the caller), re-resolves that user's home
        │  directory from the system password database, re-validates
        │  every path in the job file against it, and only ever applies
        │  a hardcoded owner (that user's own uid/gid) or a hardcoded
        │  mode (0755 dirs / 0644 files)
        ▼
 audit log at /var/log/repairfileownership/audit.log (root-owned,
 outside any account's home, so it cannot be tampered with by the
 account it is auditing)
```

Key properties:

- **No filesystem path ever crosses the privilege boundary as free-form
  input controlled by an HTTP request.** The unprivileged tier passes the
  privileged worker exactly one argument: a random 32-character hex job
  id. The worker uses that id only to locate a JSON file inside the
  *already-trusted* home directory it derived from `$SUDO_USER` -- never
  from anything the browser sent.
- **The calling identity cannot be spoofed.** `SUDO_USER` is set by the
  `sudo` binary itself based on the real UID of the process that invoked
  it, not by an environment variable the caller can set. The sudoers rule
  additionally requires `NOPASSWD` authentication to succeed for that
  real account in the first place.
- **The worker re-derives everything from first principles.** It does not
  trust the job file for the target uid/gid or mode -- those are always
  computed from `posix_getpwnam($SUDO_USER)` and a fresh `lstat()` of the
  entry being repaired.
- **Symlinks are never followed.** Both the scanner and the worker check
  `is_link()` and skip symlinks entirely, so a symlink planted inside a
  home directory that points outside it can never be used to escape
  confinement.
- **`realpath()` closes traversal and `..` tricks.** Every path is
  resolved to its canonical, symlink-free form before the "is this inside
  the home directory" check runs, and the check itself is a
  separator-bounded prefix match (`/home/alice/` vs. `/home/alice-evil`
  cannot collide).
- **The client tier verifies the worker before ever invoking it.**
  `RepairClient` refuses to shell out unless the on-disk worker script is
  owned by root and not group/world-writable, so a misconfigured or
  tampered install fails closed instead of silently running the wrong
  code.
- **No shell parses untrusted input, ever.** All process execution uses
  `proc_open()` with an argv array (see `ProcessRunner`), which invokes
  `execve()` directly. There is no `shell_exec`, `system`, backticks, or
  string-built command anywhere in the codebase.

## What the worker will and will not do

The worker accepts exactly two operation types per job item:

| type         | effect                                                        |
|--------------|----------------------------------------------------------------|
| `ownership`  | `chown()`/`chgrp()` to the calling account's own uid/gid only   |
| `permission` | `chmod()` to `0755` (directories) or `0644` (files) only        |

It will refuse an item if:
- the path is absolute, contains `..`, or fails to resolve with
  `realpath()`
- the resolved path is not strictly inside the calling account's home
  directory
- the resolved path is a symlink
- the resolved entry is neither a regular file nor a directory (device
  nodes, sockets, FIFOs, etc. are never touched)
- the job file itself is not owned by the calling account
- a batch exceeds 1,000 items

It will never accept a caller-supplied uid, gid, or mode.

## Path confinement (`PathGuard`)

`PathGuard::homeDirectoryFor()` never assumes `/home/<user>`. It looks up
the account's real home directory via `posix_getpwnam()`, so servers with
a customized "home directory root" (WHM → Basic WebHost Manager Setup)
are handled correctly instead of silently bypassed. It also refuses to
treat obviously-wrong results (`/`, `/root`, `/etc`, ...) as a valid home
directory.

`PathGuard::assertWithinHome()` / `assertResolvedWithinHome()` are the
single choke point every scan result and every repair path passes
through. Nothing else in the codebase calls `chown()` or `chmod()`
directly.

## Defense in depth

Several checks in this codebase are deliberately redundant with each
other:

- The unprivileged tier validates a path is inside the home directory
  before ever writing it into a job file; the privileged worker validates
  it again, independently, from scratch.
- The scanner never records a symlink as an issue; the worker also
  refuses to act on a symlink even if one somehow appeared in a job file.
- `RepairClient` checks the worker's on-disk ownership/permissions before
  every invocation, not just once at install time.

None of these are load-bearing on their own -- the design is meant to
survive a single mistake in any one layer.

## CSRF and session handling

Every state-changing API call (`api/scan.php` action `start`/`continue`,
`api/repair.php`) requires an `X-Rfop-Token` header matching a token
stored in the PHP session, generated on first page load. This sits on top
of cPanel's own session authentication as a defense-in-depth measure
against a third-party page attempting to trigger scans or repairs on an
authenticated user's behalf.

## What this plugin deliberately does not do

- It does not run arbitrary shell commands supplied by the user.
- It does not accept a client-supplied filesystem path for any privileged
  operation.
- It does not recursively `chown`/`chmod` an entire tree blindly. Every
  change is scoped to a specific entry that the scanner already
  individually identified as broken.
- It does not expose raw command output, stack traces, or filesystem
  error strings to the browser. User-facing errors are static and
  friendly (see `JsonResponse::internalError()`); full detail is written
  to the per-account log and, for privileged operations, to the root
  audit log.

## Reporting a vulnerability

Please open a private security advisory on the GitHub repository rather
than a public issue: <https://github.com/priyanshu-shroti01/cpanel-repair-file-ownership-permissions/security/advisories/new>
