# Repair File Ownership & Permissions

**by Shroti Host**

A production-ready cPanel plugin that lets cPanel users safely detect and
repair incorrect file ownership and unsafe file permissions **inside their
own account** — without opening a support ticket.

[![CI](https://github.com/priyanshu-shroti01/cpanel-repair-file-ownership-permissions/actions/workflows/ci.yml/badge.svg)](https://github.com/priyanshu-shroti01/cpanel-repair-file-ownership-permissions/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)

---

## Why this exists

Ownership and permission problems are one of the most common causes of
"my site is broken" support tickets, and they almost always come from the
same handful of events:

- restoring a backup
- extracting a ZIP archive uploaded via File Manager or FTP
- root touching files during a migration or server move
- a Git deployment running as the wrong user
- moving files between accounts

The fix is usually simple (`chown user:user`, `chmod 644`/`755`) but a
cPanel user has no safe, self-service way to do it themselves — normal
accounts cannot `chown` files they don't already own, and giving out raw
shell access just to fix permissions is not something most hosts want to
do. This plugin closes that gap safely: it runs as the user for scanning,
and uses a single, narrowly audited, root-privileged helper — invoked
through a scoped `sudo` rule, never a shell, never a client-supplied path
— to fix exactly the files that are broken. See
[`docs/SECURITY.md`](docs/SECURITY.md) for the complete design.

## Screenshots

From a live cPanel & WHM 11.138 server (AlmaLinux 9), signed in as a test
account with typical restore damage planted in it:

| Home | Scan results | After Repair All |
|---|---|---|
| ![Home screen](docs/screenshots/home.png) | ![Scan results: 5 ownership and 4 permission issues](docs/screenshots/results.png) | ![After Repair All: no issues left](docs/screenshots/repaired.png) |

## Features

- **Scan My Account** — walks only `/home/<you>`, nothing else, and shows
  live progress. Handles accounts from 100 files to 500,000+ files.
- **Detects**: wrong owner, wrong group, world-writable files and
  directories (`777`, `666`, ...), and stray setuid/setgid bits. Knows
  cPanel's own layout: `public_html` in group `nobody`, mail files in
  group `mail`, setgid folders and LiteSpeed's `lscache` are left alone.
- **Repair Selected** or **Repair All** — never a blind, blanket
  `chmod -R`/`chown -R`. Only the specific entries the scan flagged are
  touched.
- **Framework presets** — auto-detects Laravel, WordPress, Node.js, or a
  generic PHP app from `public_html` and highlights its common writable
  directories.
- **Scan/repair history** — date, files repaired, duration, status.
- **Detailed logging** — every ownership and permission change is logged,
  both to the account's own activity log and to a separate root-owned
  audit trail.
- **User-friendly errors** — no raw shell output or stack traces are ever
  shown in the UI.
- **Modern Jupiter-styled UI** — responsive, no Bootstrap 3, no legacy
  theme dependencies.

## Requirements

- cPanel & WHM (tested against Jupiter-theme releases)
- CloudLinux, AlmaLinux, Rocky Linux, or CentOS
- PHP CLI with the `posix` extension (already present on virtually all
  cPanel servers)
- `sudo` installed (standard on all supported distributions)
- The kernel setting `fs.protected_hardlinks = 1` (the default on every
  supported distribution; the installer checks it)
- Root SSH access to install

## Installation

```bash
git clone https://github.com/priyanshu-shroti01/cpanel-repair-file-ownership-permissions.git
cd cpanel-repair-file-ownership-permissions
sudo bash installer.sh
```

The installer will:

1. Verify it is running as root
2. Detect cPanel & WHM and the OS
3. Locate a PHP CLI binary and `sudo`, and check `fs.protected_hardlinks`
4. Install the application under
   `/usr/local/cpanel/base/3rdparty/repairfileownership`
5. Install the privileged repair worker to `/opt/repairfileownership/worker`
   (root-owned, `0700`, outside any web docroot)
6. Generate and validate (`visudo -c`) a narrowly scoped sudoers policy at
   `/etc/sudoers.d/repairfileownership`
7. Lock down file ownership and permissions on everything it just
   installed
8. Register the plugin with cPanel's AppConfig system
   (`/usr/local/cpanel/bin/register_appconfig`)
9. Verify the installation and print a summary

Once installed, the tool appears in cPanel search and the plugin listing
as **Repair File Ownership & Permissions**. Log in to any cPanel account
on the server and search for it, or navigate directly to
`https://yourserver:2083/3rdparty/repairfileownership/index.php` while
logged in as that account.

### Uninstalling

```bash
sudo bash uninstall.sh
```

This removes the AppConfig registration, the application files, the
privileged worker, and the sudoers policy. Per-account scan history under
each user's own `~/.repairfileownership/` directory is left in place,
since it belongs to the account, not to the installation.

## How it works

1. **Scan** — runs as the authenticated cPanel account. Walks the home
   directory iteratively (never recursively) in small, time-boxed chunks
   so it never hits PHP's execution time limit, no matter how large the
   account is. Flags any file/directory not owned by the account, or in
   a group other than the account's own or a cPanel service group
   (`mail`, `nobody`), and any world-writable entry or stray
   setuid/setgid bit.
2. **Review** — shows counts (Ownership Issues / Permission Issues /
   Healthy Files) and a filterable, paginated list with a **Repair**
   button per item, plus **Repair Selected** and **Repair All**.
3. **Repair** — the selected entries are sent, on standard input, to a
   single-purpose root worker invoked through a scoped `sudo` rule. It
   walks each path one verified folder at a time, never follows a link,
   and only ever applies the account's own uid, its own group (or
   `mail`/`nobody` where cPanel put them) and fixed safe modes — never a
   caller-supplied value.
   Full details: [`docs/SECURITY.md`](docs/SECURITY.md).

See [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md) for the full folder
structure and component breakdown.

## Testing

`tests/integration/` installs the plugin with the real `installer.sh` into
a disposable AlmaLinux 9 container with real `sudo`, using an account laid
out like a real cPanel account, and then:

- attacks the root worker as that account: arguments, path tricks,
  swapping a folder for a link mid-repair and swapping the final entry for
  a link to `/etc/shadow` (150,000 attempts each), and hard links;
- checks `/etc/passwd` and `/etc/shadow` are untouched and that non-cPanel
  system accounts are refused;
- runs a full scan and repair through the app's own classes and checks it
  finds exactly the planted problems, fixes all of them, leaves cPanel's
  own owners, groups and modes alone, and never sends an absolute path to
  the browser.

```bash
docker build -t rfop-test tests/integration
docker run --rm -v "$PWD:/src:ro" rfop-test bash /src/tests/integration/run.sh
```

CI runs it on every push. The plugin has also been installed on a live
cPanel & WHM server and run end to end through cPanel itself: login, scan,
single-item repair, Repair All and rescan, with the root worker reached
through cpsrvd and sudo.

## Security model

This plugin **never modifies anything outside the authenticated cPanel
account's own home directory.** No user-supplied path is ever trusted,
links are never followed (the root worker walks each path folder by
folder and checks every step, so swapping a folder for a link mid-repair
does not work), and no shell ever parses untrusted input (`proc_open()` is
always called with an argv array, never a command string). Read the full
threat model in [`docs/SECURITY.md`](docs/SECURITY.md) before deploying
to production.

If you find a security issue, please report it privately — see the
"Reporting a vulnerability" section at the bottom of
[`docs/SECURITY.md`](docs/SECURITY.md).

## FAQ

**Will this touch files outside my account?**
No. Every operation — scan and repair — is confined to the authenticated
account's own home directory, enforced at multiple independent layers
(see [`docs/SECURITY.md`](docs/SECURITY.md)).

**Will it run `chmod -R 777` or anything like that?**
No. It never applies a permission recursively or blindly. Every change
targets one specific file or directory that the scan already identified
as broken, and only ever sets `0755` (folders and executable files) or
`0644` (other files).

**What if a file is supposed to be executable, like a cron script or a
`cgi-bin` script?**
It stays executable: a world-writable executable such as `777` becomes
`0755`, not `0644`. Files that are not world-writable and have no stray
setuid/setgid bit are never reported, so deliberate modes such as `0600`
or `0750` are left alone.

**Does this need root access to run?**
The web UI runs as your own cPanel account, with no elevated privileges.
Root is only used by a single, separately audited helper script, and only
for the one operation a normal account genuinely cannot do itself
(`chown`). See [`docs/SECURITY.md`](docs/SECURITY.md).

**Can I use this on a 500,000-file account?**
Yes — scanning is resumable and time-boxed per request, and traversal is
iterative rather than recursive, so it scales without hitting PHP
execution limits. See "Scan engine design" in
[`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md).

**What frameworks are supported by the presets?**
Laravel, WordPress, Node.js, and generic PHP. Presets only highlight
commonly-writable directories — they don't change the repair policy.

## Contributing

Issues and pull requests are welcome.

1. Fork the repository and create a feature branch.
2. Keep changes focused — see [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md)
   for where things live.
3. Any change touching `src/worker/repair-worker.php`,
   `src/app/includes/Security/`, or `src/sudoers/` is security-sensitive:
   please explain the reasoning in your PR description and update
   [`docs/SECURITY.md`](docs/SECURITY.md) if the threat model changes.
4. Run the same checks CI runs before opening a PR:
   ```bash
   find . -name '*.php' -print0 | xargs -0 -n1 php -l
   shellcheck installer.sh uninstall.sh
   python3 -m json.tool install.json > /dev/null
   bash -n installer.sh && bash -n uninstall.sh
   ```
5. Open a pull request describing what changed and why.

## License

[MIT](LICENSE) © Priyanshu Shroti / Shroti Host
