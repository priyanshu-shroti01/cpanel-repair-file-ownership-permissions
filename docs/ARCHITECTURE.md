# Architecture

## Folder structure

```
.
├── installer.sh              # root installer: deploys, registers, hardens
├── uninstall.sh               # removes everything installer.sh created
├── install.json                # machine-readable package manifest
├── src/
│   ├── conf/
│   │   └── repairfileownership.conf   # cPanel AppConfig registration file
│   ├── sudoers/
│   │   └── repairfileownership.sudoers # sudoers template (paths filled at install)
│   ├── worker/
│   │   └── repair-worker.php   # privileged (root) repair worker -- see docs/SECURITY.md
│   └── app/                    # deployed to /usr/local/cpanel/base/3rdparty/repairfileownership
│       ├── index.php            # UI shell (server-rendered, then a small JS app takes over)
│       ├── icon.svg              # cPanel home-screen icon
│       ├── config/
│       │   └── runtime.php.dist  # template filled in by installer.sh at install time
│       ├── assets/
│       │   ├── css/app.css       # Jupiter-styled UI
│       │   └── js/app.js         # scan/repair/history frontend logic
│       ├── api/
│       │   ├── scan.php          # start/continue/list a scan, list detected presets
│       │   ├── repair.php        # repair selected issues or the next batch of "Repair All"
│       │   └── history.php       # recent scan/repair history
│       └── includes/
│           ├── bootstrap.php               # every entry point's required first include
│           ├── Security/
│           │   ├── PathGuard.php            # the home-directory confinement boundary
│           │   └── ProcessRunner.php        # shell-free process execution (argv, not strings)
│           ├── Scanner/
│           │   ├── FileScanner.php          # resumable, chunked filesystem walk
│           │   └── Issue.php                # a single detected problem
│           ├── Repair/
│           │   └── RepairClient.php         # user-tier half of the privileged repair pipeline
│           ├── Presets/
│           │   └── FrameworkPresets.php     # Laravel/WordPress/Node/Generic PHP detection
│           ├── History/
│           │   └── HistoryStore.php         # per-account scan/repair history
│           ├── Logging/
│           │   └── Logger.php               # per-account activity log
│           └── Http/
│               └── JsonResponse.php         # consistent, leak-free API responses
├── docs/
│   ├── ARCHITECTURE.md         # this file
│   ├── SECURITY.md              # threat model and privilege-separation design
│   └── screenshots/              # placeholders for README screenshots
└── .github/workflows/ci.yml     # PHP lint, ShellCheck, JSON validation, installer checks
```

## Why cPanel-level (`service=cpanel`), not WHM-level

The plugin needs to appear as an end-user tool under **Files** in the
cPanel interface, and it needs to run in the context of a single
authenticated cPanel account so that every filesystem operation is
naturally scoped to begin with. Registering it as a WHM plugin
(`service=whostmgr`) would put it in the reseller/root-only interface
instead, which is the opposite of what's needed here. See
`src/conf/repairfileownership.conf` and
[cPanel's AppConfig configuration file guide](https://api.docs.cpanel.net/guides/guide-to-whm-plugins/guide-to-whm-plugins-appconfig-configuration-file/)
for the registration format this plugin follows.

## Where the app appears in the UI

AppConfig-registered `service=cpanel` apps are automatically surfaced by
the Jupiter theme's plugin listing/search; there is currently no
documented AppConfig field that force-places a third-party app under a
specific *built-in* group heading such as "Files". This plugin sets
`displayname`, `icon`, and `searchtext` (see the `.conf` file) so it is
easy to find via cPanel's search box and appears with the other
installed plugins; exact placement is ultimately up to the cPanel version
and theme running on the server.

## Why root is handled via sudo + a self-contained worker, not AdminBin

cPanel does provide an internal RPC mechanism (AdminBin) for calling
root-privileged code from a cPanel-level app. That mechanism's exact
module/package conventions are not part of the versioned, publicly
documented API surface, and third-party plugins that depend on
undocumented internal conventions tend to break silently across cPanel
versions. Instead, this plugin uses two plain, well-documented Linux
primitives -- a `sudoers.d` policy and a standalone script -- that are
stable, auditable independent of cPanel's internal implementation, and
easy for a security reviewer unfamiliar with cPanel internals to verify
line by line. The full design and its security properties are documented
in [`SECURITY.md`](SECURITY.md).

## Scan engine design

`FileScanner` walks the account's home directory with an **explicit
directory stack**, never recursion, so directory depth cannot exhaust
PHP's call stack. A single HTTP request only processes a bounded number
of entries (`MAX_ENTRIES_PER_CALL`, currently 4,000) within a bounded
time budget (`TIME_BUDGET_SECONDS`, currently 3 seconds), then persists
exactly where it left off -- including mid-way through an unusually large
single directory. The browser calls `continueScan()` in a loop, showing a
live counter, until the scan reports `completed`. This is what lets the
same code path handle a 100-file account and a 500,000-file account
without hitting `max_execution_time` or ballooning memory: pending work
is a stack of directory paths and, at most, one partially-consumed
directory listing -- never a flat list of every remaining file.

Detected issues are appended to a per-scan, newline-delimited JSON log
(`issues.ndjson`) inside `~/.repairfileownership/scans/<scan-id>/` --
streamed, not buffered, so a scan that finds tens of thousands of issues
does not require holding them all in memory at once. Each issue gets a
stable id (a hash of its type + relative path). Crucially, **the browser
only ever sees these ids and relative paths** -- when repairing, the
server looks the real absolute path back up from its own log, so a
tampered client request can reference an id but can never inject an
arbitrary path.

## Repair pipeline

1. `api/repair.php` resolves the requested issue ids (or the next page of
   "Repair All") back to `Issue` objects via the scan's own log.
2. Each issue's path is re-validated with `PathGuard` (defense in depth
   against a scan-to-repair TOCTOU window).
3. `RepairClient` writes a minimal job file (`{path, type}` pairs only --
   never a target uid/gid/mode) inside the account's own home directory,
   then invokes the privileged worker through `ProcessRunner`.
4. The worker (running as root via sudo) re-validates everything from
   scratch and performs the actual `chown`/`chmod`, writing a result file
   back into the account's home directory (and `chown`-ing it back to the
   account, since it was created as root).
5. `RepairClient` reads the result, `HistoryStore` records a summary, and
   `Logger` writes a detailed line -- all before the temporary job/result
   files are deleted.

## Framework presets

`FrameworkPresets` looks for marker files (`artisan`, `wp-config.php`,
`package.json`, ...) under `public_html` to detect Laravel, WordPress,
Node.js, or a generic PHP app, and surfaces the directories that
application type typically needs to write to. Presets are purely
informational/navigational -- they do not change the repair policy.
Every path, preset-detected or not, is still repaired to the same
`owner:group == the account's own user` / `0755` (directories) / `0644`
(files) baseline described in `SECURITY.md`.

## Performance notes

- Traversal is iterative, not recursive.
- Scanning is time- and count-bounded per request, with exact resume.
- Symlinks are never followed, so no infinite loops from symlink cycles
  and no accidental traversal outside the home directory via a symlinked
  directory.
- Issue storage is append-only/streamed (`ndjson`), never held fully in
  memory.
- Repairs are batched (server enforces a 1,000-item hard cap per
  privileged call; the UI defaults to smaller batches of 100-250 so
  progress stays visible) rather than one `sudo` invocation per file,
  which would be far too slow across hundreds of thousands of files.
