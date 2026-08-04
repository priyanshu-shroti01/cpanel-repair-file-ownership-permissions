<?php

declare(strict_types=1);

namespace RepairFileOwnership\Http;

defined('RFOP_APP') || exit;

/**
 * Small helper for consistent, safe JSON API responses.
 *
 * Every error path in this plugin funnels through here so that internal
 * exception messages, stack traces, and raw command output never reach
 * the browser -- only short, user-friendly text does. Full technical
 * detail still goes to the per-account activity log via Logger.
 */
final class JsonResponse
{
    public static function ok(array $data = []): void
    {
        self::send(200, ['ok' => true] + $data);
    }

    public static function fail(string $friendlyMessage, int $httpStatus = 400): void
    {
        self::send($httpStatus, [
            'ok' => false,
            'error' => $friendlyMessage,
        ]);
    }

    /**
     * Standard response for any unexpected internal failure. Never pass
     * a raw exception message here -- log it first, then call this with
     * static, generic text.
     */
    public static function internalError(): void
    {
        self::send(500, [
            'ok' => false,
            'error' => 'Something went wrong while processing your request. Please try again, and contact your hosting provider if the problem continues.',
        ]);
    }

    private static function send(int $status, array $payload): void
    {
        if (!headers_sent()) {
            http_response_code($status);
            header('Content-Type: application/json; charset=utf-8');
            header('X-Content-Type-Options: nosniff');
        }
        echo json_encode($payload, JSON_UNESCAPED_SLASHES);
        exit;
    }
}
