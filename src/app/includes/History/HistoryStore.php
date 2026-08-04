<?php

declare(strict_types=1);

namespace RepairFileOwnership\History;

defined('RFOP_APP') || exit;

/**
 * Persists a rolling history of scans and repair batches for an account,
 * so the UI can show "Date / Files repaired / Duration / Status" without
 * re-scanning.
 */
final class HistoryStore
{
    private const MAX_ENTRIES = 200;

    private string $file;

    public function __construct(string $home)
    {
        $dir = rtrim($home, '/') . '/.repairfileownership';
        if (!is_dir($dir)) {
            @mkdir($dir, 0700, true);
        }
        $this->file = $dir . '/history.json';
    }

    /** @param array<string,mixed> $entry */
    public function record(array $entry): void
    {
        $entries = $this->all();

        $entry['id'] = bin2hex(random_bytes(8));
        $entry['recordedAt'] = time();

        array_unshift($entries, $entry);
        if (count($entries) > self::MAX_ENTRIES) {
            $entries = array_slice($entries, 0, self::MAX_ENTRIES);
        }

        $tmp = $this->file . '.tmp';
        file_put_contents($tmp, json_encode($entries, JSON_UNESCAPED_SLASHES | JSON_PRETTY_PRINT));
        rename($tmp, $this->file);
        @chmod($this->file, 0600);
    }

    /** @return array<int,array<string,mixed>> */
    public function all(): array
    {
        if (!is_file($this->file)) {
            return [];
        }
        $data = json_decode((string) file_get_contents($this->file), true);
        return is_array($data) ? $data : [];
    }

    /** @return array<int,array<string,mixed>> */
    public function recent(int $limit = 25): array
    {
        return array_slice($this->all(), 0, $limit);
    }
}
