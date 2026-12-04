<?php

declare(strict_types=1);

namespace RepairFileOwnership\Repair;

defined('RFOP_APP') || exit;

use RepairFileOwnership\Security\PathGuard;
use RepairFileOwnership\Security\ProcessRunner;
use RepairFileOwnership\Scanner\Issue;
use RuntimeException;

/**
 * User-tier half of the privilege-separated repair pipeline.
 *
 * This class runs as the authenticated cPanel user (never as root). It
 * sends the worker a job listing which of the account's own paths need
 * fixing (on standard input), through the single, narrowly scoped sudo
 * rule installed by installer.sh, and reads the result from standard
 * output.
 *
 * See src/worker/repair-worker.php for the privileged side, and
 * docs/SECURITY.md for the full threat model.
 */
final class RepairClient
{
    private const MAX_ITEMS_PER_BATCH = 250;

    private string $home;
    private string $sudoBin;
    private string $phpBin;
    private string $workerPath;

    public function __construct(string $home)
    {
        $this->home = rtrim($home, '/');

        $config = self::loadRuntimeConfig();
        $this->sudoBin = $config['sudoBin'];
        $this->phpBin = $config['phpBin'];
        $this->workerPath = $config['workerPath'];

        $this->assertWorkerIsTrustworthy();
    }

    /** @return array{sudoBin:string,phpBin:string,workerPath:string} */
    private static function loadRuntimeConfig(): array
    {
        $configFile = RFOP_ROOT . '/config/runtime.php';
        if (!is_file($configFile)) {
            throw new RuntimeException('The plugin is not fully installed (missing runtime configuration).');
        }
        /** @var array<string,string> $config */
        $config = require $configFile;

        foreach (['sudoBin', 'phpBin', 'workerPath'] as $key) {
            if (empty($config[$key]) || !is_string($config[$key])) {
                throw new RuntimeException('The plugin runtime configuration is incomplete.');
            }
        }

        return $config;
    }

    /**
     * Refuse to shell out to the worker at all unless it looks exactly
     * like what the installer would have produced: owned by root, and
     * not writable by anyone else. This stops a misconfigured or
     * tampered installation from silently doing the wrong thing.
     */
    private function assertWorkerIsTrustworthy(): void
    {
        if (!is_file($this->workerPath)) {
            throw new RuntimeException('The repair worker is not installed.');
        }

        $stat = stat($this->workerPath);
        if ($stat === false) {
            throw new RuntimeException('Unable to verify the repair worker.');
        }

        if ((int) $stat['uid'] !== 0) {
            throw new RuntimeException('The repair worker is not owned by root; refusing to use it.');
        }

        if (($stat['mode'] & 0022) !== 0) {
            throw new RuntimeException('The repair worker has unsafe permissions; refusing to use it.');
        }
    }

    /**
     * Repair a batch of issues (already resolved to real, home-confined
     * paths by the caller). Returns a structured, user-safe summary --
     * raw process output from the privileged worker is never exposed to
     * the caller or the browser.
     *
     * @param Issue[] $issues
     * @return array{repaired:int,failed:int,items:array<int,array<string,mixed>>}
     */
    public function repair(array $issues): array
    {
        if (empty($issues)) {
            return ['repaired' => 0, 'failed' => 0, 'items' => []];
        }

        if (count($issues) > self::MAX_ITEMS_PER_BATCH) {
            throw new RuntimeException(sprintf(
                'A single repair batch is limited to %d items; please repair in smaller batches.',
                self::MAX_ITEMS_PER_BATCH
            ));
        }

        $items = [];
        foreach ($issues as $issue) {
            $real = PathGuard::assertWithinHome($issue->absolutePath, $this->home);
            $relative = ltrim(substr($real, strlen($this->home)), '/');
            $items[] = ['path' => $relative, 'type' => $issue->type];
        }

        // The job goes to the worker on standard input and the result comes
        // back on standard output: no file is ever shared with the root side.
        $process = ProcessRunner::run(
            [$this->sudoBin, '-n', $this->phpBin, $this->workerPath],
            (string) json_encode(['items' => $items], JSON_UNESCAPED_SLASHES),
            90
        );

        $result = $process['exitCode'] === 0 ? json_decode($process['stdout'], true) : null;
        if (!is_array($result) || empty($result['ok'])) {
            throw new RuntimeException('The privileged repair step did not complete successfully.');
        }

        return [
            'repaired' => (int) ($result['repaired'] ?? 0),
            'failed' => (int) ($result['failed'] ?? 0),
            'items' => is_array($result['items'] ?? null) ? $result['items'] : [],
        ];
    }
}
