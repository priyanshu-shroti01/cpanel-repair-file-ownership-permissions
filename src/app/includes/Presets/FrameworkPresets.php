<?php

declare(strict_types=1);

namespace RepairFileOwnership\Presets;

defined('RFOP_APP') || exit;

/**
 * Detects common PHP/Node application frameworks and lists the
 * directories they typically need to write to at runtime.
 *
 * Presets do not change the target ownership/permission policy -- every
 * path is still repaired to owner:group == the account's own user and
 * 0755 (directories) / 0644 (files), same as everywhere else in this
 * plugin. On cPanel, PHP normally executes as the account's own user
 * (suPHP / mod_lsapi / CageFS), so correctly-owned 0755/0644 is already
 * writable by the application; presets exist purely to help a user
 * quickly jump to the handful of directories that are most likely to be
 * the actual cause of a "permission denied" error, without waiting for a
 * full account scan.
 */
final class FrameworkPresets
{
    /** @return array<string,array{label:string,markers:string[],writableDirs:string[]}> */
    private static function definitions(): array
    {
        return [
            'laravel' => [
                'label' => 'Laravel',
                'markers' => ['artisan', 'bootstrap/app.php'],
                'writableDirs' => [
                    'storage',
                    'storage/app',
                    'storage/framework',
                    'storage/framework/cache',
                    'storage/framework/sessions',
                    'storage/framework/views',
                    'storage/logs',
                    'bootstrap/cache',
                ],
            ],
            'wordpress' => [
                'label' => 'WordPress',
                'markers' => ['wp-config.php', 'wp-load.php'],
                'writableDirs' => [
                    'wp-content',
                    'wp-content/uploads',
                    'wp-content/upgrade',
                    'wp-content/cache',
                    'wp-content/plugins',
                    'wp-content/themes',
                ],
            ],
            'node' => [
                'label' => 'Node.js',
                'markers' => ['package.json'],
                'writableDirs' => [
                    'node_modules',
                    'logs',
                    'tmp',
                    '.npm',
                ],
            ],
            'generic-php' => [
                'label' => 'Generic PHP',
                'markers' => ['index.php', 'composer.json'],
                'writableDirs' => [
                    'cache',
                    'tmp',
                    'logs',
                    'uploads',
                ],
            ],
        ];
    }

    /**
     * Detect which presets apply under a given absolute directory
     * (typically public_html or a subdirectory of it). More than one may
     * match (e.g. a Laravel app is also "generic PHP").
     *
     * @return string[] preset keys, most specific first
     */
    public static function detect(string $absoluteDir): array
    {
        $matches = [];
        foreach (self::definitions() as $key => $def) {
            foreach ($def['markers'] as $marker) {
                if (is_file($absoluteDir . '/' . $marker)) {
                    $matches[] = $key;
                    break;
                }
            }
        }

        // Prefer the more specific framework match over "generic-php" when
        // both are present (e.g. a Laravel app also has composer.json).
        if (count($matches) > 1 && in_array('generic-php', $matches, true)) {
            $matches = array_values(array_diff($matches, ['generic-php']));
        }

        return $matches;
    }

    /** @return array<string,array{label:string,writableDirs:string[]}> */
    public static function all(): array
    {
        $out = [];
        foreach (self::definitions() as $key => $def) {
            $out[$key] = ['label' => $def['label'], 'writableDirs' => $def['writableDirs']];
        }
        return $out;
    }

    public static function label(string $key): ?string
    {
        $defs = self::definitions();
        return $defs[$key]['label'] ?? null;
    }

    /** @return string[] */
    public static function writableDirs(string $key): array
    {
        $defs = self::definitions();
        return $defs[$key]['writableDirs'] ?? [];
    }
}
