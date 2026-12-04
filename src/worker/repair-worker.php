#!/usr/local/cpanel/3rdparty/bin/php
<?php
/**
 * Repair File Ownership & Permissions -- privileged repair worker.
 *
 * THIS FILE RUNS AS ROOT. It is invoked exclusively through a narrowly
 * scoped sudoers NOPASSWD rule (see src/sudoers/repairfileownership.sudoers)
 * that lets a local account run *only* this exact script, with no
 * arguments, non-interactively, as root.
 *
 * Because the calling account controls every file and folder inside its
 * own home directory, and can change them while this script runs, the
 * script trusts nothing it reads from that tree and never follows a link:
 *
 *   - The account is taken from SUDO_USER (set by sudo, not forgeable by
 *     the caller), must be a cPanel account (/var/cpanel/users/<name>) and
 *     must not be root or a system account.
 *   - The job arrives on standard input and the result leaves on standard
 *     output. The script never creates, opens or writes any file inside
 *     the account's home, so there is no file a link could redirect.
 *   - Each path is walked one folder at a time with chdir(). Before every
 *     step the entry is lstat()ed (it must be a real folder, not a link),
 *     and after the step the new working directory must be that same
 *     folder (same device and inode). If the caller swaps a folder for a
 *     link in between, the identities differ and the item is refused.
 *   - The final entry is changed relative to that verified folder:
 *     ownership with lchown()/lchgrp(), which never follow a link, and
 *     mode with chmod() while the effective uid/gid are the account's own,
 *     so even a swapped-in link cannot reach a file the account does not
 *     already own.
 *   - Regular files with more than one hard link are refused, and the
 *     script refuses to run at all unless the kernel's
 *     fs.protected_hardlinks protection is on, so the account cannot hard
 *     link a system file into its home and have it handed over.
 *   - The new owner is always the account's own uid; the new group is the
 *     account's own group, except that the cPanel service groups "mail"
 *     and "nobody" are kept where cPanel put them. Modes are fixed values
 *     computed here (0755 for folders and executables, 0644 for other
 *     files). Nothing about owner, group or mode comes from the caller.
 *
 * The ownership and permission rules below must stay in step with
 * src/app/includes/Scanner/FileScanner.php. This file deliberately does
 * not include any application code, so a bug in the unprivileged tier
 * cannot change what runs as root.
 */

declare(strict_types=1);

const RFOP_MAX_JOB_ITEMS = 1000;
const RFOP_MAX_JOB_BYTES = 1048576;
const RFOP_MAX_PATH_BYTES = 4096;
const RFOP_MIN_ACCOUNT_UID = 500;
const RFOP_FORBIDDEN_HOME_ROOTS = ['/', '/root', '/etc', '/usr', '/var', '/bin', '/sbin', '/boot', '/proc', '/sys', '/home', '/opt', '/tmp'];
// Top-level folders in the home that are managed by the server, not the account.
const RFOP_EXCLUDED_TOP = ['.repairfileownership', 'lscache', '.cagefs'];
// cPanel service groups that legitimately own some of an account's files.
const RFOP_SERVICE_GROUPS = ['mail', 'nobody'];
const RFOP_AUDIT_LOG = '/var/log/repairfileownership/audit.log';
const RFOP_S_IFMT = 0170000;
const RFOP_S_IFDIR = 0040000;
const RFOP_S_IFREG = 0100000;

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

/** Paths go into a one-line log: keep them on one line. */
function rfop_log_path(string $relative): string
{
    return (string) preg_replace('/[\x00-\x1f\x7f]/', '?', $relative);
}

/**
 * @param array<string,int> $stat
 * @param int[] $serviceGids
 * @return array{0:int,1:int}|null [uid, gid] to apply, or null when ownership is already right
 */
function rfop_ownership_target(array $stat, int $uid, int $gid, array $serviceGids): ?array
{
    $groupOk = (int) $stat['gid'] === $gid || in_array((int) $stat['gid'], $serviceGids, true);
    if ((int) $stat['uid'] === $uid && $groupOk) {
        return null;
    }
    return [$uid, $groupOk ? (int) $stat['gid'] : $gid];
}

/**
 * @param array<string,int> $stat
 * @return int|null mode to apply, or null when the mode is already safe
 */
function rfop_permission_target(array $stat): ?int
{
    $mode = (int) $stat['mode'] & 07777;
    $isDir = ((int) $stat['mode'] & RFOP_S_IFMT) === RFOP_S_IFDIR;
    $worldWritable = ($mode & 0002) !== 0;
    // setuid/setgid on a file, or setuid on a folder, is never right in a
    // hosting account. A setgid folder (group inheritance) is left alone.
    $badSpecial = $isDir ? ($mode & 04000) !== 0 : ($mode & 06000) !== 0;
    if (!$worldWritable && !$badSpecial) {
        return null;
    }
    if ($isDir) {
        return 0755;
    }
    return ($mode & 0111) !== 0 ? 0755 : 0644;
}

/** @return array<string,int>|null */
function rfop_same_entry(string $name, array $expected): ?array
{
    $now = @lstat($name);
    if ($now === false || $now['dev'] !== $expected['dev'] || $now['ino'] !== $expected['ino']) {
        return null;
    }
    return $now;
}

if (PHP_SAPI !== 'cli') {
    rfop_fail('This script may only be run from the command line.');
}

if (!function_exists('posix_geteuid') || posix_geteuid() !== 0 || posix_getuid() !== 0) {
    rfop_fail('This script must run as root (via sudo).');
}

if (($argc ?? 1) > 1) {
    rfop_fail('This script takes no arguments; the job is read from standard input.');
}

umask(0022);

if (trim((string) @file_get_contents('/proc/sys/fs/protected_hardlinks')) !== '1') {
    rfop_fail('Refusing to run: the kernel setting fs.protected_hardlinks must be 1.');
}

$sudoUser = getenv('SUDO_USER');
if ($sudoUser === false || $sudoUser === '' || $sudoUser === 'root') {
    rfop_fail('Refusing to run without a valid, non-root SUDO_USER.');
}

if (!preg_match('/^[a-z0-9_][a-z0-9_-]{0,31}$/i', $sudoUser)) {
    rfop_fail('Invalid calling account name.');
}

if (!is_file('/var/cpanel/users/' . $sudoUser)) {
    rfop_fail('The calling account is not a cPanel account.');
}

$pwEntry = posix_getpwnam($sudoUser);
if ($pwEntry === false) {
    rfop_fail('Unknown calling account.');
}
$targetUid = (int) $pwEntry['uid'];
$targetGid = (int) $pwEntry['gid'];

if ($targetUid < RFOP_MIN_ACCOUNT_UID || $targetGid === 0) {
    rfop_fail('Refusing to operate on a system account.');
}

$home = realpath($pwEntry['dir']);
if ($home === false || !is_dir($home)) {
    rfop_fail('Calling account has no valid home directory.');
}
$home = rtrim($home, '/');
if ($home === '' || in_array($home, RFOP_FORBIDDEN_HOME_ROOTS, true) || substr_count($home, '/') < 2) {
    rfop_fail('Refusing to operate on a system directory.');
}
$homeStat = lstat($home);
if ($homeStat === false || (int) $homeStat['uid'] !== $targetUid) {
    rfop_fail('The home directory is not owned by the calling account.');
}

$serviceGids = [];
foreach (RFOP_SERVICE_GROUPS as $groupName) {
    $group = posix_getgrnam($groupName);
    if ($group !== false) {
        $serviceGids[] = (int) $group['gid'];
    }
}

$raw = stream_get_contents(STDIN, RFOP_MAX_JOB_BYTES + 1);
if ($raw === false || $raw === '' || strlen($raw) > RFOP_MAX_JOB_BYTES) {
    rfop_fail('Unable to read the job from standard input.');
}
$job = json_decode($raw, true);
if (!is_array($job) || !isset($job['items']) || !is_array($job['items'])) {
    rfop_fail('Malformed job.');
}

$items = array_values($job['items']);
if (count($items) > RFOP_MAX_JOB_ITEMS) {
    rfop_fail('Job exceeds the maximum number of items per batch.');
}

// Ownership first, so a permission fix on the same entry then runs on a
// file the account owns.
usort($items, static function ($a, $b): int {
    $ta = is_array($a) && ($a['type'] ?? '') === 'ownership' ? 0 : 1;
    $tb = is_array($b) && ($b['type'] ?? '') === 'ownership' ? 0 : 1;
    return $ta <=> $tb;
});

$results = [];
$repaired = 0;
$failed = 0;

foreach ($items as $item) {
    $relative = is_array($item) && is_string($item['path'] ?? null) ? $item['path'] : '';
    $type = is_array($item) && is_string($item['type'] ?? null) ? $item['type'] : '';
    $outcome = ['path' => $relative, 'type' => $type, 'ok' => false, 'error' => null];

    $error = null;
    $parts = explode('/', $relative);
    if ($relative === '' || strlen($relative) > RFOP_MAX_PATH_BYTES || strpos($relative, "\0") !== false) {
        $error = 'invalid_path';
    } elseif ($type !== 'ownership' && $type !== 'permission') {
        $error = 'invalid_type';
    } elseif (in_array('', $parts, true) || in_array('.', $parts, true) || in_array('..', $parts, true)) {
        $error = 'path_rejected';
    } elseif (in_array($parts[0], RFOP_EXCLUDED_TOP, true)) {
        $error = 'excluded_path';
    }

    $name = (string) array_pop($parts);

    // Walk to the parent folder one verified step at a time.
    if ($error === null) {
        if (!@chdir($home) || rfop_same_entry('.', $homeStat) === null) {
            $error = 'path_changed';
        }
        foreach ($parts as $part) {
            if ($error !== null) {
                break;
            }
            $before = @lstat($part);
            if ($before === false) {
                $error = 'not_found';
            } elseif (((int) $before['mode'] & RFOP_S_IFMT) !== RFOP_S_IFDIR) {
                $error = 'path_rejected'; // a link or a file where a folder should be
            } elseif (!@chdir($part)) {
                $error = 'not_found';
            } elseif (rfop_same_entry('.', $before) === null) {
                $error = 'path_changed'; // swapped for a link between lstat and chdir
            }
        }
    }

    $stat = false;
    if ($error === null) {
        $stat = @lstat($name);
        if ($stat === false) {
            $error = 'not_found';
        } else {
            $kind = (int) $stat['mode'] & RFOP_S_IFMT;
            if ($kind !== RFOP_S_IFDIR && $kind !== RFOP_S_IFREG) {
                $error = $kind === 0120000 ? 'symlink_not_supported' : 'unsupported_entry_type';
            } elseif ($kind === RFOP_S_IFREG && (int) $stat['nlink'] > 1) {
                $error = 'hardlinked_file';
            }
        }
    }

    if ($error === null && is_array($stat)) {
        if ($type === 'ownership') {
            $target = rfop_ownership_target($stat, $targetUid, $targetGid, $serviceGids);
            if ($target !== null) {
                // lchown/lchgrp act on the entry itself and never follow a link.
                if (!@lchown($name, $target[0]) || !@lchgrp($name, $target[1])) {
                    $error = 'operation_failed';
                } elseif (rfop_same_entry($name, $stat) === null) {
                    $error = 'path_changed';
                } else {
                    rfop_audit(sprintf('chown user=%s path=%s owner=%d:%d', $sudoUser, rfop_log_path($relative), $target[0], $target[1]));
                }
            }
        } else {
            $mode = rfop_permission_target($stat);
            if ($mode !== null) {
                if ((int) $stat['uid'] !== $targetUid) {
                    $error = 'not_owned'; // repair ownership first
                } else {
                    // Change the mode as the account itself, so a swapped-in
                    // link can only ever reach the account's own files.
                    if (!posix_setegid($targetGid) || !posix_seteuid($targetUid)) {
                        rfop_fail('Unable to drop privileges.');
                    }
                    $changed = @chmod($name, $mode);
                    if (!posix_seteuid(0) || !posix_setegid(0)) {
                        rfop_fail('Unable to restore privileges.');
                    }
                    clearstatcache();
                    if (!$changed) {
                        $error = 'operation_failed';
                    } elseif (rfop_same_entry($name, $stat) === null) {
                        $error = 'path_changed';
                    } else {
                        rfop_audit(sprintf('chmod user=%s path=%s mode=%o', $sudoUser, rfop_log_path($relative), $mode));
                    }
                }
            }
        }
    }

    clearstatcache();
    if ($error === null) {
        $outcome['ok'] = true;
        $repaired++;
    } else {
        $outcome['error'] = $error;
        $failed++;
    }
    $results[] = $outcome;
}

@chdir('/');

rfop_audit(sprintf('batch user=%s repaired=%d failed=%d', $sudoUser, $repaired, $failed));

fwrite(STDOUT, (string) json_encode([
    'ok' => true,
    'repaired' => $repaired,
    'failed' => $failed,
    'items' => $results,
    'completedAt' => time(),
], JSON_UNESCAPED_SLASHES | JSON_INVALID_UTF8_SUBSTITUTE));

exit(0);
