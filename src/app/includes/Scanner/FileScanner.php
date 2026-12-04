<?php

declare(strict_types=1);

namespace RepairFileOwnership\Scanner;

defined('RFOP_APP') || exit;

use RuntimeException;

/**
 * Walks a cPanel account's home directory looking for ownership and
 * permission problems.
 *
 * Scanning is resumable and time-boxed: a single HTTP request only ever
 * processes entries for a bounded budget (continueScan()), then persists
 * exactly where it left off. This is what lets the same code handle a
 * 100-file account and a 500,000-file account without hitting PHP's
 * execution time limit -- the browser simply calls continueScan() in a
 * loop, showing a live counter, until the scan reports "completed".
 *
 * Traversal is iterative (an explicit directory stack), never recursive,
 * so directory depth cannot exhaust PHP's call stack either.
 *
 * Symlinks are never followed and never recursed into: their target may
 * point outside the account's home directory, and their own permission
 * bits are not meaningful on Linux, so treating them as "broken
 * permissions" would just be noise. This mirrors how backup/restore and
 * migration tooling generally treats symlinks.
 */
final class FileScanner
{
    private const MAX_ENTRIES_PER_CALL = 4000;
    private const TIME_BUDGET_SECONDS = 3.0;
    private const EXCLUDED_DIR_NAME = '.repairfileownership';
    /**
     * Top-level folders managed by the server rather than the account
     * (LiteSpeed's cache is owned by "nobody" on purpose; .cagefs belongs
     * to CloudLinux). Never scanned, and the repair worker refuses them.
     */
    private const EXCLUDED_TOP_DIRS = [self::EXCLUDED_DIR_NAME, 'lscache', '.cagefs'];
    /** cPanel service groups that legitimately own some account files. */
    private const SERVICE_GROUPS = ['mail', 'nobody'];

    private string $home;
    private string $user;
    private int $expectedUid;
    private int $expectedGid;
    /** @var int[] */
    private array $serviceGids = [];
    private string $sessionDir;

    public function __construct(string $home, string $user)
    {
        $this->home = rtrim($home, '/');
        $this->user = $user;

        $info = posix_getpwnam($user);
        if ($info === false) {
            throw new RuntimeException('Unknown account.');
        }
        $this->expectedUid = (int) $info['uid'];
        $this->expectedGid = (int) $info['gid'];
        foreach (self::SERVICE_GROUPS as $groupName) {
            $group = posix_getgrnam($groupName);
            if ($group !== false) {
                $this->serviceGids[] = (int) $group['gid'];
            }
        }

        $this->sessionDir = $this->home . '/' . self::EXCLUDED_DIR_NAME . '/scans';
        if (!is_dir($this->sessionDir) && !mkdir($this->sessionDir, 0700, true) && !is_dir($this->sessionDir)) {
            throw new RuntimeException('Unable to create scan data directory.');
        }
    }

    public function startScan(): string
    {
        $scanId = bin2hex(random_bytes(16));
        $dir = $this->scanDir($scanId);
        if (!mkdir($dir, 0700, true)) {
            throw new RuntimeException('Unable to create scan session.');
        }

        $state = [
            'scanId' => $scanId,
            'status' => 'running',
            'pendingDirs' => [$this->home],
            'resumeDir' => null,
            'resumeEntries' => null,
            'scanned' => 0,
            'ownershipIssues' => 0,
            'permissionIssues' => 0,
            'healthy' => 0,
            'inaccessible' => 0,
            'startedAt' => time(),
            'updatedAt' => time(),
            'finishedAt' => null,
        ];
        $this->saveState($scanId, $state);
        touch($dir . '/issues.ndjson');

        return $scanId;
    }

    /**
     * Process one bounded chunk of the scan and return a progress
     * snapshot. Safe to call repeatedly until status === "completed".
     *
     * @return array<string,mixed>
     */
    public function continueScan(string $scanId): array
    {
        $state = $this->loadState($scanId);

        if ($state['status'] !== 'running') {
            return $this->snapshot($state);
        }

        $issuesFile = $this->scanDir($scanId) . '/issues.ndjson';
        $handle = fopen($issuesFile, 'ab');
        if ($handle === false) {
            throw new RuntimeException('Unable to write scan results.');
        }

        $deadline = microtime(true) + self::TIME_BUDGET_SECONDS;
        $processedThisCall = 0;

        while ($processedThisCall < self::MAX_ENTRIES_PER_CALL && microtime(true) < $deadline) {
            if ($state['resumeDir'] !== null) {
                $dir = $state['resumeDir'];
                $names = $state['resumeEntries'];
            } else {
                if (empty($state['pendingDirs'])) {
                    $state['status'] = 'completed';
                    $state['finishedAt'] = time();
                    break;
                }
                $dir = array_pop($state['pendingDirs']);
                $listing = @scandir($dir);
                if ($listing === false) {
                    $state['inaccessible']++;
                    continue;
                }
                $names = array_values(array_diff($listing, ['.', '..']));
            }

            while (!empty($names) && $processedThisCall < self::MAX_ENTRIES_PER_CALL && microtime(true) < $deadline) {
                $name = array_shift($names);
                $processedThisCall++;
                $this->inspectEntry($dir, $name, $state, $handle);
            }

            if (!empty($names)) {
                $state['resumeDir'] = $dir;
                $state['resumeEntries'] = $names;
            } else {
                $state['resumeDir'] = null;
                $state['resumeEntries'] = null;
            }
        }

        fclose($handle);

        $state['updatedAt'] = time();
        $this->saveState($scanId, $state);

        return $this->snapshot($state);
    }

    /**
     * @param resource $issuesHandle
     * @param array<string,mixed> $state
     */
    private function inspectEntry(string $dir, string $name, array &$state, $issuesHandle): void
    {
        $path = $dir . '/' . $name;

        // Never follow or recurse into symlinks; their permission bits
        // are meaningless and their target may live outside the home
        // directory entirely.
        if (is_link($path)) {
            return;
        }

        $stat = @lstat($path);
        if ($stat === false) {
            $state['inaccessible']++;
            return;
        }

        $relative = substr($path, strlen($this->home) + 1);
        $mode = $stat['mode'] & 0777;
        $specialBits = $stat['mode'] & 07000;
        $isDir = ($stat['mode'] & 0170000) === 0040000;

        if ($isDir) {
            if ($dir === $this->home && in_array($name, self::EXCLUDED_TOP_DIRS, true)) {
                return;
            }
            $state['pendingDirs'][] = $path;
        }

        $state['scanned']++;

        $hasIssue = false;

        // These rules must match rfop_ownership_target() and
        // rfop_permission_target() in src/worker/repair-worker.php.
        $gid = (int) $stat['gid'];
        $groupOk = $gid === $this->expectedGid || in_array($gid, $this->serviceGids, true);
        if ((int) $stat['uid'] !== $this->expectedUid || !$groupOk) {
            $currentOwner = $this->userNameFor((int) $stat['uid']);
            $currentGroup = $this->groupNameFor($gid);
            $issue = Issue::ownership(
                $path,
                $relative,
                $isDir ? 'dir' : 'file',
                $currentOwner,
                $this->user,
                $currentGroup,
                $groupOk ? (string) $currentGroup : $this->user
            );
            fwrite($issuesHandle, json_encode($issue->toLogArray(), JSON_UNESCAPED_SLASHES) . "\n");
            $state['ownershipIssues']++;
            $hasIssue = true;
        }

        $isWorldWritable = ($mode & 0002) !== 0;
        // setuid/setgid on a file, or setuid on a folder, is never right in
        // a hosting account; a setgid folder (group inheritance) is fine.
        $hasBadSpecialBits = $isDir ? ($specialBits & 04000) !== 0 : ($specialBits & 06000) !== 0;
        if ($isWorldWritable || $hasBadSpecialBits) {
            $expected = $isDir || ($mode & 0111) !== 0 ? '755' : '644';
            $currentDisplay = $specialBits !== 0
                ? sprintf('%04o', $mode | $specialBits)
                : sprintf('%03o', $mode);
            $issue = Issue::permission(
                $path,
                $relative,
                $isDir ? 'dir' : 'file',
                $currentDisplay,
                $expected
            );
            fwrite($issuesHandle, json_encode($issue->toLogArray(), JSON_UNESCAPED_SLASHES) . "\n");
            $state['permissionIssues']++;
            $hasIssue = true;
        }

        if (!$hasIssue) {
            $state['healthy']++;
        }
    }

    private function userNameFor(int $uid): ?string
    {
        $info = posix_getpwuid($uid);
        return $info !== false ? $info['name'] : (string) $uid;
    }

    private function groupNameFor(int $gid): ?string
    {
        $info = posix_getgrgid($gid);
        return $info !== false ? $info['name'] : (string) $gid;
    }

    /** @return array<string,mixed> */
    private function snapshot(array $state): array
    {
        return [
            'scanId' => $state['scanId'],
            'status' => $state['status'],
            'scanned' => $state['scanned'],
            'ownershipIssues' => $state['ownershipIssues'],
            'permissionIssues' => $state['permissionIssues'],
            'healthy' => $state['healthy'],
            'inaccessible' => $state['inaccessible'],
            'startedAt' => $state['startedAt'],
            'updatedAt' => $state['updatedAt'],
            'finishedAt' => $state['finishedAt'],
            'durationSeconds' => ($state['finishedAt'] ?? time()) - $state['startedAt'],
        ];
    }

    /**
     * Read a page of issues previously recorded for a scan, optionally
     * filtered by type, in the client-safe shape (Issue::toArray():
     * relative path and id only, never the absolute filesystem path that
     * the on-disk log itself stores). Reads are streamed line-by-line so
     * this stays cheap even when a scan logged tens of thousands of issues.
     *
     * @return array<int,array<string,mixed>>
     */
    public function readIssues(string $scanId, int $offset, int $limit, ?string $type = null): array
    {
        $file = $this->scanDir($scanId) . '/issues.ndjson';
        if (!is_file($file)) {
            return [];
        }

        $results = [];
        $skipped = 0;
        $handle = fopen($file, 'rb');
        if ($handle === false) {
            return [];
        }

        while (($line = fgets($handle)) !== false) {
            $line = trim($line);
            if ($line === '') {
                continue;
            }
            $data = json_decode($line, true);
            if (!is_array($data)) {
                continue;
            }
            if ($type !== null && ($data['type'] ?? null) !== $type) {
                continue;
            }
            if ($skipped < $offset) {
                $skipped++;
                continue;
            }
            $results[] = Issue::fromArray($data)->toArray();
            if (count($results) >= $limit) {
                break;
            }
        }

        fclose($handle);
        return $results;
    }

    /**
     * Look up specific issues by id, for a targeted repair pass. Returns
     * Issue objects reconstructed from the on-disk log, i.e. every path
     * involved was already realpath-validated at scan time.
     *
     * @param string[] $ids
     * @return Issue[]
     */
    public function findIssuesByIds(string $scanId, array $ids): array
    {
        $wanted = array_flip($ids);
        $file = $this->scanDir($scanId) . '/issues.ndjson';
        if (!is_file($file)) {
            return [];
        }

        $found = [];
        $handle = fopen($file, 'rb');
        if ($handle === false) {
            return [];
        }

        while (($line = fgets($handle)) !== false && !empty($wanted)) {
            $line = trim($line);
            if ($line === '') {
                continue;
            }
            $data = json_decode($line, true);
            if (!is_array($data) || !isset($data['id']) || !isset($wanted[$data['id']])) {
                continue;
            }
            $found[] = Issue::fromArray($data);
            unset($wanted[$data['id']]);
        }

        fclose($handle);
        return $found;
    }

    /**
     * All issues from a completed scan, used by "Repair All". Streams
     * rather than loading the whole file into memory at once.
     *
     * @return Issue[]
     */
    public function allIssues(string $scanId): array
    {
        $file = $this->scanDir($scanId) . '/issues.ndjson';
        if (!is_file($file)) {
            return [];
        }

        $issues = [];
        $handle = fopen($file, 'rb');
        if ($handle === false) {
            return [];
        }
        while (($line = fgets($handle)) !== false) {
            $line = trim($line);
            if ($line === '') {
                continue;
            }
            $data = json_decode($line, true);
            if (is_array($data)) {
                $issues[] = Issue::fromArray($data);
            }
        }
        fclose($handle);
        return $issues;
    }

    private function scanDir(string $scanId): string
    {
        if (!preg_match('/^[a-f0-9]{32}$/', $scanId)) {
            throw new RuntimeException('Invalid scan id.');
        }
        return $this->sessionDir . '/' . $scanId;
    }

    /** @return array<string,mixed> */
    private function loadState(string $scanId): array
    {
        $file = $this->scanDir($scanId) . '/state.json';
        if (!is_file($file)) {
            throw new RuntimeException('Unknown scan session.');
        }
        $json = file_get_contents($file);
        $state = json_decode((string) $json, true);
        if (!is_array($state)) {
            throw new RuntimeException('Corrupt scan session.');
        }
        return $state;
    }

    /** @param array<string,mixed> $state */
    private function saveState(string $scanId, array $state): void
    {
        $file = $this->scanDir($scanId) . '/state.json';
        $tmp = $file . '.tmp';
        file_put_contents($tmp, json_encode($state, JSON_UNESCAPED_SLASHES));
        rename($tmp, $file);
    }
}
