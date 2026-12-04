<?php

declare(strict_types=1);

namespace RepairFileOwnership\Security;

defined('RFOP_APP') || exit;

use RuntimeException;

/**
 * Runs external commands without ever touching a shell.
 *
 * proc_open() is called with an argv array (not a command string), which
 * on PHP 7.4+ bypasses /bin/sh entirely -- arguments are passed straight
 * to execve() by the PHP engine. There is no shell metacharacter
 * ("; | & $ ` > <") to escape because there is no shell parsing the
 * command line in the first place. This is intentionally used instead of
 * shell_exec()/exec()/system()/escapeshellarg(), which all involve a
 * shell and are a much easier place to introduce an injection bug.
 */
final class ProcessRunner
{
    /**
     * @param string[] $argv Full argv, argv[0] is the executable.
     * @return array{exitCode:int,stdout:string,stderr:string}
     */
    public static function run(array $argv, ?string $stdin = null, int $timeoutSeconds = 30): array
    {
        if (empty($argv)) {
            throw new RuntimeException('No command specified.');
        }

        foreach ($argv as $arg) {
            if (!is_string($arg)) {
                throw new RuntimeException('Invalid argument type in command.');
            }
        }

        $descriptors = [
            0 => ['pipe', 'r'],
            1 => ['pipe', 'w'],
            2 => ['pipe', 'w'],
        ];

        $process = proc_open($argv, $descriptors, $pipes, null, null, ['bypass_shell' => true]);
        if (!is_resource($process)) {
            throw new RuntimeException('Unable to start the repair worker process.');
        }

        stream_set_blocking($pipes[1], false);
        stream_set_blocking($pipes[2], false);

        if ($stdin !== null) {
            fwrite($pipes[0], $stdin);
        }
        fclose($pipes[0]);

        $stdout = '';
        $stderr = '';
        $start = microtime(true);
        $exitCode = -1;

        while (true) {
            $status = proc_get_status($process);

            $stdout .= (string) stream_get_contents($pipes[1]);
            $stderr .= (string) stream_get_contents($pipes[2]);

            if (!$status['running']) {
                // Before PHP 8.3 the exit code is only reported here, once;
                // proc_close() afterwards returns -1.
                $exitCode = (int) $status['exitcode'];
                break;
            }

            if ((microtime(true) - $start) > $timeoutSeconds) {
                proc_terminate($process, 9);
                fclose($pipes[1]);
                fclose($pipes[2]);
                proc_close($process);
                throw new RuntimeException('The repair worker timed out.');
            }

            usleep(20000);
        }

        $stdout .= (string) stream_get_contents($pipes[1]);
        $stderr .= (string) stream_get_contents($pipes[2]);

        fclose($pipes[1]);
        fclose($pipes[2]);
        $closeCode = proc_close($process);
        if ($exitCode === -1) {
            $exitCode = $closeCode;
        }

        return [
            'exitCode' => $exitCode,
            'stdout' => $stdout,
            'stderr' => $stderr,
        ];
    }
}
