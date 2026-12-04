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
        │  scans the account's files and builds a job:
        │  {path relative to home, type} pairs, nothing else
        │
        │      sudo -n <php> <worker>          job on stdin, result on stdout
        ▼
 src/worker/repair-worker.php  (root, via sudo, mode 0700 root:root)
        │  takes the caller from $SUDO_USER, requires a cPanel account,
        │  walks each path one verified folder at a time, never follows
        │  a link, and only ever applies the account's own uid, its own
        │  group (or mail/nobody where cPanel put them) and fixed modes
        ▼
 audit log at /var/log/repairfileownership/audit.log (root-owned,
 outside any account's home, so it cannot be tampered with by the
 account it is auditing)
```

### The threat this design is built around

The account being repaired controls every file and folder in its home,
and can rename, delete or replace any of them **while the root worker is
running**. Anything the worker checks by path can be swapped for a link
before the worker acts on it. So the worker never trusts a path it has
checked; it only trusts directories it is standing in and entries it
changes without following links.

Key properties:

- **The worker shares no files with the account.** The job is read from
  standard input and the result written to standard output. The worker
  never creates, opens or writes a file inside the home, so there is no
  file the account could replace with a link to a system file.
- **The calling identity cannot be spoofed.** `SUDO_USER` is set by the
  `sudo` binary itself from the real UID of the process that invoked it.
  The worker also requires `/var/cpanel/users/<name>` to exist, a UID of
  500 or more, and a home directory owned by that account, so system
  accounts that can also reach the sudo rule are refused.
- **Paths are walked, never resolved and then reused.** For each item the
  worker `chdir()`s to the home, then into each folder in turn. Before
  each step it `lstat()`s the entry (it must be a real folder, not a
  link); after the step it checks that the current directory is that same
  folder (device and inode). A folder swapped for a link in between is
  detected and the item is refused. Paths must be relative, with no empty,
  `.` or `..` parts.
- **The final change never follows a link.** Ownership is changed with
  `lchown()`/`lchgrp()`, which act on the entry itself. Modes are changed
  with `chmod()` while the worker's effective uid/gid are the account's
  own, so even if the entry is swapped for a link at the last moment, the
  kernel only lets the change reach a file the account already owns.
- **Hard links cannot smuggle in a system file.** The worker refuses to
  run unless `fs.protected_hardlinks` is `1` (the installer checks this
  too), which stops an account from hard linking a file it does not own.
  It also refuses any regular file with more than one link.
- **The worker re-derives everything.** The target uid/gid and mode are
  always computed from `posix_getpwnam($SUDO_USER)` and a fresh `lstat()`,
  never taken from the job.
- **The sudo rule allows exactly one command line.** It names the PHP
  binary and the worker with no wildcard, so sudo refuses any extra
  argument.
- **The client tier verifies the worker before invoking it.**
  `RepairClient` refuses to run unless the worker script is owned by root
  and not group/world-writable, so a tampered install fails closed.
- **No shell parses untrusted input, ever.** All process execution uses
  `proc_open()` with an argv array (see `ProcessRunner`), which invokes
  `execve()` directly. There is no `shell_exec`, `system`, backticks, or
  string-built command anywhere in the codebase.

## What the worker will and will not do

The worker accepts exactly two operation types per job item:

| type         | effect                                                                 |
|--------------|-------------------------------------------------------------------------|
| `ownership`  | owner set to the account; group set to the account's group, unless it is already the account's group or a cPanel service group (`mail`, `nobody`), which is kept |
| `permission` | world-writable entries and stray setuid/setgid bits fixed: `0755` for folders and executable files, `0644` for other files |

These rules match the scanner exactly, so nothing cPanel set up on
purpose is reported or changed: `public_html` and `.htpasswds` stay group
`nobody`, mail files under `etc/` stay group `mail`, setgid folders are
left alone, and the server-managed `lscache` (LiteSpeed) and `.cagefs`
(CloudLinux) folders are skipped entirely.

It will refuse an item if:
- the path is absolute, or has an empty, `.` or `..` part
- the path starts in `.repairfileownership`, `lscache` or `.cagefs`
- any folder on the way is a link, or is swapped while the worker walks it
- the entry is a link, or neither a regular file nor a folder (device
  nodes, sockets, FIFOs, etc. are never touched)
- the entry is a regular file with more than one hard link
- a permission fix is asked for on an entry the account does not own
  (ownership is always repaired first within a batch)
- a batch exceeds 1,000 items

It will never accept a caller-supplied uid, gid, mode or file location.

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
  before putting it in a job; the privileged worker validates it again,
  independently, from scratch.
- The scanner never records a symlink as an issue; the worker also
  refuses to act on a symlink even if one appears in a job.
- The scanner and the worker apply the same ownership and permission
  rules, and the worker re-checks them against a fresh `lstat()`.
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
