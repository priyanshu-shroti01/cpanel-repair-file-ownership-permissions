<?php

declare(strict_types=1);

namespace RepairFileOwnership\Logging;

defined('RFOP_APP') || exit;

/**
 * Append-only, per-account activity log.
 *
 * Every scan and every repair action (including individual ownership and
 * permission changes) is recorded here so an account owner -- or their
 * hosting provider, if asked -- can review exactly what changed and when.
 * The log lives inside the account's own home directory, so it is backed
 * up and restored along with everything else.
 *
 * This is a user-facing log for transparency. The privileged worker also
 * writes its own tamper-resistant audit trail outside the account's home
 * directory (/var/log/repairfileownership/audit.log); this class has no
 * access to that file and is not a substitute for it.
 */
final class Logger
{
    private const MAX_BYTES = 5 * 1024 * 1024; // rotate at 5MB

    private string $logFile;

    public function __construct(string $home)
    {
        $dir = rtrim($home, '/') . '/.repairfileownership/logs';
        if (!is_dir($dir)) {
            @mkdir($dir, 0700, true);
        }
        $this->logFile = $dir . '/activity.log';
    }

    public function info(string $message, array $context = []): void
    {
        $this->write('INFO', $message, $context);
    }

    public function warning(string $message, array $context = []): void
    {
        $this->write('WARN', $message, $context);
    }

    public function error(string $message, array $context = []): void
    {
        $this->write('ERROR', $message, $context);
    }

    private function write(string $level, string $message, array $context): void
    {
        $this->rotateIfNeeded();

        $line = sprintf(
            '[%s] %-5s %s%s',
            date('Y-m-d H:i:s'),
            $level,
            $message,
            $context !== [] ? ' ' . json_encode($context, JSON_UNESCAPED_SLASHES) : ''
        );

        @file_put_contents($this->logFile, $line . "\n", FILE_APPEND | LOCK_EX);
        @chmod($this->logFile, 0600);
    }

    private function rotateIfNeeded(): void
    {
        if (is_file($this->logFile) && filesize($this->logFile) > self::MAX_BYTES) {
            @rename($this->logFile, $this->logFile . '.1');
        }
    }
}
