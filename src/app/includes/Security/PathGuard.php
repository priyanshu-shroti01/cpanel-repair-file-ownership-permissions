<?php

declare(strict_types=1);

namespace RepairFileOwnership\Security;

defined('RFOP_APP') || exit;

use RuntimeException;

/**
 * Confines every filesystem operation this plugin performs to a single
 * cPanel account's home directory.
 *
 * This is the single most important class in the codebase. Every path
 * that reaches the scanner or the repair pipeline passes through here
 * first. Nothing outside of this class should ever call chown(), chmod(),
 * or recurse a directory tree directly.
 *
 * Design rules enforced here:
 *  - The allowed root is never a hardcoded string like "/home/" -- it is
 *    always looked up from the system password database for the specific
 *    account in question, so custom "home root" configurations (WHM ->
 *    Basic Setup -> alternate home directories) are respected instead of
 *    silently bypassed.
 *  - Every path is resolved with realpath() before any decision is made,
 *    so symlinks, "..", and "//" tricks all collapse to their true target
 *    before the containment check runs.
 *  - A resolved path must be the home directory itself or a strict
 *    descendant of it (prefix match on a path separator boundary, not a
 *    naive substring match, so "/home/user-evil" can never pass a check
 *    meant for "/home/user").
 */
final class PathGuard
{
    /** @var array<string,string> per-request cache of username => home dir */
    private static array $homeCache = [];

    /**
     * Resolve the real, canonical home directory for a system username.
     *
     * @throws RuntimeException if the account does not exist or has no
     *                          usable home directory.
     */
    public static function homeDirectoryFor(string $username): string
    {
        if (isset(self::$homeCache[$username])) {
            return self::$homeCache[$username];
        }

        if ($username === '' || !preg_match('/^[a-z0-9_][a-z0-9_-]{0,31}$/i', $username)) {
            throw new RuntimeException('Invalid account name.');
        }

        if (!function_exists('posix_getpwnam')) {
            throw new RuntimeException('The posix PHP extension is required.');
        }

        $info = posix_getpwnam($username);
        if ($info === false || empty($info['dir'])) {
            throw new RuntimeException('Unknown system account.');
        }

        $real = realpath($info['dir']);
        if ($real === false || !is_dir($real)) {
            throw new RuntimeException('Home directory does not exist.');
        }

        // Never allow the "home directory" to resolve to something absurd
        // like "/" or "/root" -- a sane cPanel account always has a home
        // directory of at least reasonable depth outside system roots.
        $forbiddenRoots = ['/', '/root', '/etc', '/usr', '/var', '/bin', '/sbin', '/boot', '/proc', '/sys'];
        if (in_array($real, $forbiddenRoots, true)) {
            throw new RuntimeException('Refusing to operate on a system directory.');
        }

        self::$homeCache[$username] = $real;
        return $real;
    }

    /**
     * Validate that a path is safe to operate on for the given account:
     * it must exist, resolve (after following symlinks) to somewhere
     * inside that account's home directory, and not be the home directory
     * itself (we never bulk-modify the home directory's own root entry).
     *
     * Returns the canonical, resolved path on success.
     *
     * @throws RuntimeException on any violation.
     */
    public static function assertWithinHome(string $path, string $home): string
    {
        if ($path === '') {
            throw new RuntimeException('Empty path.');
        }

        $real = realpath($path);
        if ($real === false) {
            throw new RuntimeException('Path does not exist.');
        }

        return self::assertResolvedWithinHome($real, $home);
    }

    /**
     * Same as assertWithinHome() but for a path that has already been
     * resolved via realpath() (e.g. while walking a directory tree, where
     * re-resolving every entry would be wasteful). The caller is
     * responsible for having produced $real via realpath() or an
     * equally trustworthy source.
     *
     * @throws RuntimeException on any violation.
     */
    public static function assertResolvedWithinHome(string $real, string $home): string
    {
        $home = rtrim($home, '/');

        if ($real === $home) {
            throw new RuntimeException('Refusing to operate on the home directory root.');
        }

        if (strpos($real, $home . DIRECTORY_SEPARATOR) !== 0) {
            throw new RuntimeException('Path escapes the account home directory.');
        }

        // Defense in depth against traversal sequences that could somehow
        // survive realpath() resolution (they cannot in practice, but the
        // check is cheap and the consequence of getting this wrong is
        // severe).
        if (strpos($real, '..' . DIRECTORY_SEPARATOR) !== false) {
            throw new RuntimeException('Path traversal sequence detected.');
        }

        return $real;
    }

    /**
     * Reject a small set of well-known dangerous absolute paths outright,
     * before any realpath() resolution even happens. This is a fast-fail
     * guard for obviously malicious client input; the authoritative check
     * is still assertWithinHome()/assertResolvedWithinHome() above.
     */
    public static function rejectObviouslyUnsafe(string $path): void
    {
        $normalized = str_replace('\\', '/', $path);

        if ($normalized === '' || $normalized === '/' ) {
            throw new RuntimeException('Empty or root path is not allowed.');
        }

        if (strpos($normalized, "\0") !== false) {
            throw new RuntimeException('Null byte in path.');
        }

        $blocked = ['/etc', '/usr', '/var', '/root', '/bin', '/sbin', '/proc', '/sys', '/boot', '/dev'];
        foreach ($blocked as $prefix) {
            if ($normalized === $prefix || strpos($normalized, $prefix . '/') === 0) {
                throw new RuntimeException('Path targets a system directory.');
            }
        }

        if (strpos($normalized, '../') !== false || substr($normalized, -3) === '/..') {
            throw new RuntimeException('Path traversal sequence detected.');
        }
    }
}
