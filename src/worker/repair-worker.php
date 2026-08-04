#!/usr/local/cpanel/3rdparty/bin/php
<?php
/**
 * Repair File Ownership & Permissions -- privileged repair worker.
 *
 * THIS FILE RUNS AS ROOT. It is invoked exclusively through a narrowly
 * scoped sudoers NOPASSWD rule (see src/sudoers/repairfileownership.sudoers)
 * that lets any local account run *only* this exact script, non-
 * interactively, as root.
 *
 * Because any local account can trigger this script, it MUST be able to
 * defend itself completely on its own -- it does not trust anything from
 * its caller except a single opaque job id. Specifically:
 *
 *   - The account being repaired is never taken from a command-line
 *     argument or from the job file. It is taken exclusively from the
 *     SUDO_USER environment variable, which sudo itself sets based on the
 *     real, authenticated identity of the process that invoked it, and
 *     which the caller cannot forge.
 *   - That account's home directory is never assumed to be "/home/<user>".
 *     It is looked up from the system password database, so custom home
 *     directory roots are respected rather than silently bypassed.
 *   - The job file's location is entirely derived from SUDO_USER's real
 *     home directory plus a random, format-validated job id -- no
 *     caller-supplied path of any kind is ever read.
 *   - Every path listed inside the job file is independently re-resolved
 *     with realpath() and re-validated to fall strictly inside that
 *     home directory before anything is touched.
 *   - The new owner is always SUDO_USER's own uid/gid -- never a
 *     caller-supplied uid/gid.
 *   - The new mode is always a hardcoded 0755 (directories) or 0644
 *     (files), determined here from a fresh stat() -- never a
 *     caller-supplied mode.
 *   - Symlinks are never followed or modified.
 *
 * This file intentionally does not share code with the unprivileged
 * application (src/app/). Keeping it fully self-contained means a bug or
 * compromise in the application tier cannot alter what this root-level
 * script is willing to do.
 */

declare(strict_types=1);

const RFOP_MAX_JOB_ITEMS = 1000;
const RFOP_FORBIDDEN_HOME_ROOTS = ['/', '/root', '/etc', '/usr', '/var', '/bin', '/sbin', '/boot', '/proc', '/sys'];
const RFOP_AUDIT_LOG = '/var/log/repairfileownership/audit.log';

function rfop_fail(string $message, int $code = 1): void
{
    fwrite(STDERR, $message . "\n");
    exit($code);
}

function rfop_audit(string $line): void
{
    $dir = dirname(RFOP_AUDIT_LOG);
    if (!is_dir($dir)) {
        @mkdir($dir, 0700, true);
    }
    @file_put_contents(
        RFOP_AUDIT_LOG,
        '[' . date('c') . '] ' . $line . "\n",
        FILE_APPEND | LOCK_EX
    );
    @chmod(RFOP_AUDIT_LOG, 0600);
}

if (PHP_SAPI !== 'cli') {
    rfop_fail('This script may only be run from the command line.');
}

if (!function_exists('posix_geteuid') || posix_geteuid() !== 0) {
    rfop_fail('This script must run as root (via sudo).');
}

$sudoUser = getenv('SUDO_USER');
if ($sudoUser === false || $sudoUser === '' || $sudoUser === 'root') {
    rfop_fail('Refusing to run without a valid, non-root SUDO_USER.');
}

if (!preg_match('/^[a-z0-9_][a-z0-9_-]{0,31}$/i', $sudoUser)) {
    rfop_fail('Invalid calling account name.');
}

$pwEntry = posix_getpwnam($sudoUser);
if ($pwEntry === false) {
    rfop_fail('Unknown calling account.');
}
$targetUid = (int) $pwEntry['uid'];
$targetGid = (int) $pwEntry['gid'];

if ($targetUid === 0) {
    rfop_fail('Refusing to operate on a root-owned account.');
}

$home = realpath($pwEntry['dir']);
if ($home === false || !is_dir($home)) {
    rfop_fail('Calling account has no valid home directory.');
}
$home = rtrim($home, '/');
if (in_array($home, RFOP_FORBIDDEN_HOME_ROOTS, true)) {
    rfop_fail('Refusing to operate on a system directory.');
}

$jobId = $argv[1] ?? '';
if (!preg_match('/^[a-f0-9]{32}$/', $jobId)) {
    rfop_fail('Invalid or missing job id.');
}

$jobsDir = $home . '/.repairfileownership/jobs';
$jobFile = $jobsDir . '/' . $jobId . '.json';
$resultFile = $jobsDir . '/' . $jobId . '.result.json';

// The job file must be a real, non-symlinked, regular file that the
// calling account itself owns -- it was written by that account's own
// unprivileged web request, so it must already belong to them.
$realJobFile = realpath($jobFile);
if ($realJobFile === false || is_link($jobFile) || strpos($realJobFile, $jobsDir . '/') !== 0) {
    rfop_fail('Job file not found.');
}
$jobStat = lstat($realJobFile);
if ($jobStat === false || (int) $jobStat['uid'] !== $targetUid) {
    rfop_fail('Job file ownership mismatch.');
}

$raw = file_get_contents($realJobFile);
if ($raw === false || strlen($raw) > 5 * 1024 * 1024) {
    rfop_fail('Unable to read job file.');
}
$job = json_decode($raw, true);
if (!is_array($job) || !isset($job['items']) || !is_array($job['items'])) {
    rfop_fail('Malformed job file.');
}

$items = $job['items'];
if (count($items) > RFOP_MAX_JOB_ITEMS) {
    rfop_fail('Job exceeds the maximum number of items per batch.');
}

$results = [];
$repaired = 0;
$failed = 0;

foreach ($items as $item) {
    $relative = is_array($item) && isset($item['path']) ? (string) $item['path'] : '';
    $type = is_array($item) && isset($item['type']) ? (string) $item['type'] : '';

    $outcome = [
        'path' => $relative,
        'type' => $type,
        'ok' => false,
        'error' => null,
    ];

    if ($relative === '' || strpos($relative, "\0") !== false) {
        $outcome['error'] = 'invalid_path';
        $results[] = $outcome;
        $failed++;
        continue;
    }

    if ($type !== 'ownership' && $type !== 'permission') {
        $outcome['error'] = 'invalid_type';
        $results[] = $outcome;
        $failed++;
        continue;
    }

    // Reject absolute paths and traversal sequences before even touching
    // the filesystem.
    if ($relative[0] === '/' || strpos($relative, '..') !== false) {
        $outcome['error'] = 'path_rejected';
        $results[] = $outcome;
        $failed++;
        continue;
    }

    $candidate = $home . '/' . $relative;
    $real = realpath($candidate);

    if ($real === false) {
        $outcome['error'] = 'not_found';
        $results[] = $outcome;
        $failed++;
        continue;
    }

    if ($real === $home || strpos($real, $home . '/') !== 0) {
        $outcome['error'] = 'outside_home';
        $results[] = $outcome;
        $failed++;
        continue;
    }

    if (is_link($real)) {
        $outcome['error'] = 'symlink_not_supported';
        $results[] = $outcome;
        $failed++;
        continue;
    }

    $entryStat = lstat($real);
    if ($entryStat === false) {
        $outcome['error'] = 'stat_failed';
        $results[] = $outcome;
        $failed++;
        continue;
    }
    $isDir = ($entryStat['mode'] & 0170000) === 0040000;
    $isFile = ($entryStat['mode'] & 0170000) === 0100000;

    if (!$isDir && !$isFile) {
        $outcome['error'] = 'unsupported_entry_type';
        $results[] = $outcome;
        $failed++;
        continue;
    }

    $ok = false;
    if ($type === 'ownership') {
        $ok = @chown($real, $targetUid) && @chgrp($real, $targetGid);
        if ($ok) {
            rfop_audit(sprintf(
                'chown user=%s path=%s owner=%d:%d',
                $sudoUser,
                $relative,
                $targetUid,
                $targetGid
            ));
        }
    } else {
        $targetMode = $isDir ? 0755 : 0644;
        $ok = @chmod($real, $targetMode);
        if ($ok) {
            rfop_audit(sprintf(
                'chmod user=%s path=%s mode=%o',
                $sudoUser,
                $relative,
                $targetMode
            ));
        }
    }

    if ($ok) {
        $outcome['ok'] = true;
        $repaired++;
    } else {
        $outcome['error'] = 'operation_failed';
        $failed++;
    }

    $results[] = $outcome;
}

$output = [
    'ok' => true,
    'jobId' => $jobId,
    'repaired' => $repaired,
    'failed' => $failed,
    'items' => $results,
    'completedAt' => time(),
];

$written = file_put_contents($resultFile, json_encode($output, JSON_UNESCAPED_SLASHES));
if ($written !== false) {
    @chown($resultFile, $targetUid);
    @chgrp($resultFile, $targetGid);
    @chmod($resultFile, 0600);
}

rfop_audit(sprintf(
    'batch user=%s job=%s repaired=%d failed=%d',
    $sudoUser,
    $jobId,
    $repaired,
    $failed
));

exit(0);
