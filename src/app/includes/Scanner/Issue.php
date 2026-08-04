<?php

declare(strict_types=1);

namespace RepairFileOwnership\Scanner;

defined('RFOP_APP') || exit;

/**
 * A single detected ownership or permission problem.
 *
 * Instances are only ever constructed by FileScanner from a path that has
 * already passed PathGuard validation. The client never supplies a path
 * directly -- it references issues by their opaque id, and the server
 * looks the real path back up from the scan's own issue log.
 */
final class Issue
{
    public const TYPE_OWNERSHIP = 'ownership';
    public const TYPE_PERMISSION = 'permission';

    public string $id;
    public string $type;
    public string $relativePath;
    public string $absolutePath;
    public string $entryType; // "file" | "dir"
    public ?string $currentOwner = null;
    public ?string $expectedOwner = null;
    public ?string $currentGroup = null;
    public ?string $expectedGroup = null;
    public ?string $currentMode = null;
    public ?string $expectedMode = null;

    public static function ownership(
        string $absolutePath,
        string $relativePath,
        string $entryType,
        ?string $currentOwner,
        string $expectedOwner,
        ?string $currentGroup,
        string $expectedGroup
    ): self {
        $issue = new self();
        $issue->type = self::TYPE_OWNERSHIP;
        $issue->absolutePath = $absolutePath;
        $issue->relativePath = $relativePath;
        $issue->entryType = $entryType;
        $issue->currentOwner = $currentOwner;
        $issue->expectedOwner = $expectedOwner;
        $issue->currentGroup = $currentGroup;
        $issue->expectedGroup = $expectedGroup;
        $issue->id = self::makeId($relativePath, self::TYPE_OWNERSHIP);
        return $issue;
    }

    public static function permission(
        string $absolutePath,
        string $relativePath,
        string $entryType,
        string $currentMode,
        string $expectedMode
    ): self {
        $issue = new self();
        $issue->type = self::TYPE_PERMISSION;
        $issue->absolutePath = $absolutePath;
        $issue->relativePath = $relativePath;
        $issue->entryType = $entryType;
        $issue->currentMode = $currentMode;
        $issue->expectedMode = $expectedMode;
        $issue->id = self::makeId($relativePath, self::TYPE_PERMISSION);
        return $issue;
    }

    private static function makeId(string $relativePath, string $type): string
    {
        return substr(hash('sha256', $type . "\0" . $relativePath), 0, 24);
    }

    /** @return array<string,mixed> */
    public function toArray(): array
    {
        return [
            'id' => $this->id,
            'type' => $this->type,
            'path' => $this->relativePath,
            'entryType' => $this->entryType,
            'currentOwner' => $this->currentOwner,
            'expectedOwner' => $this->expectedOwner,
            'currentGroup' => $this->currentGroup,
            'expectedGroup' => $this->expectedGroup,
            'currentMode' => $this->currentMode,
            'expectedMode' => $this->expectedMode,
        ];
    }

    /** @param array<string,mixed> $data */
    public static function fromArray(array $data): self
    {
        $issue = new self();
        $issue->id = (string) $data['id'];
        $issue->type = (string) $data['type'];
        $issue->relativePath = (string) $data['path'];
        $issue->absolutePath = (string) ($data['absolutePath'] ?? '');
        $issue->entryType = (string) $data['entryType'];
        $issue->currentOwner = $data['currentOwner'] ?? null;
        $issue->expectedOwner = $data['expectedOwner'] ?? null;
        $issue->currentGroup = $data['currentGroup'] ?? null;
        $issue->expectedGroup = $data['expectedGroup'] ?? null;
        $issue->currentMode = $data['currentMode'] ?? null;
        $issue->expectedMode = $data['expectedMode'] ?? null;
        return $issue;
    }

    /**
     * Serialized form used for the on-disk ndjson log, which (unlike
     * toArray()) includes the absolute path so a repair pass can act on
     * it later without re-walking the tree.
     *
     * @return array<string,mixed>
     */
    public function toLogArray(): array
    {
        $data = $this->toArray();
        $data['absolutePath'] = $this->absolutePath;
        return $data;
    }
}
