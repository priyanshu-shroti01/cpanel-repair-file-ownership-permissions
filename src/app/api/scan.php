<?php

declare(strict_types=1);

require dirname(__DIR__) . '/includes/bootstrap.php';

use RepairFileOwnership\Http\JsonResponse;
use RepairFileOwnership\Presets\FrameworkPresets;
use RepairFileOwnership\Scanner\FileScanner;

if ($_SERVER['REQUEST_METHOD'] !== 'POST') {
    JsonResponse::fail('This endpoint only accepts POST requests.', 405);
}

rfop_require_csrf();

$body = rfop_json_body();
$action = (string) ($body['action'] ?? '');

/** @var string $home */
$home = $GLOBALS['rfop_home'];
/** @var string $user */
$user = $GLOBALS['rfop_user'];
/** @var \RepairFileOwnership\Logging\Logger $logger */
$logger = $GLOBALS['rfop_logger'];

try {
    $scanner = new FileScanner($home, $user);

    switch ($action) {
        case 'start':
            $scanId = $scanner->startScan();
            $logger->info('Scan started', ['scanId' => $scanId]);
            JsonResponse::ok(['scanId' => $scanId]);
            break;

        case 'continue':
            $scanId = (string) ($body['scanId'] ?? '');
            if (!preg_match('/^[a-f0-9]{32}$/', $scanId)) {
                JsonResponse::fail('Invalid scan session.');
            }
            $progress = $scanner->continueScan($scanId);
            if ($progress['status'] === 'completed') {
                $logger->info('Scan completed', [
                    'scanId' => $scanId,
                    'scanned' => $progress['scanned'],
                    'ownershipIssues' => $progress['ownershipIssues'],
                    'permissionIssues' => $progress['permissionIssues'],
                ]);
            }
            JsonResponse::ok(['progress' => $progress]);
            break;

        case 'issues':
            $scanId = (string) ($body['scanId'] ?? '');
            if (!preg_match('/^[a-f0-9]{32}$/', $scanId)) {
                JsonResponse::fail('Invalid scan session.');
            }
            $offset = max(0, (int) ($body['offset'] ?? 0));
            $limit = min(200, max(1, (int) ($body['limit'] ?? 50)));
            $type = isset($body['type']) && $body['type'] !== '' ? (string) $body['type'] : null;
            $issues = $scanner->readIssues($scanId, $offset, $limit, $type);
            JsonResponse::ok(['issues' => $issues]);
            break;

        case 'presets':
            $target = $home . '/public_html';
            $detected = is_dir($target) ? FrameworkPresets::detect($target) : [];
            JsonResponse::ok([
                'detected' => $detected,
                'available' => FrameworkPresets::all(),
            ]);
            break;

        default:
            JsonResponse::fail('Unknown action.');
    }
} catch (Throwable $e) {
    $logger->error('Scan request failed', ['action' => $action, 'exception' => $e->getMessage()]);
    JsonResponse::internalError();
}
