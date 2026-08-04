<?php

declare(strict_types=1);

require dirname(__DIR__) . '/includes/bootstrap.php';

use RepairFileOwnership\History\HistoryStore;
use RepairFileOwnership\Http\JsonResponse;
use RepairFileOwnership\Repair\RepairClient;
use RepairFileOwnership\Scanner\FileScanner;

if ($_SERVER['REQUEST_METHOD'] !== 'POST') {
    JsonResponse::fail('This endpoint only accepts POST requests.', 405);
}

rfop_require_csrf();

$body = rfop_json_body();
$scanId = (string) ($body['scanId'] ?? '');
$mode = (string) ($body['mode'] ?? 'selected'); // "selected" | "batch" (client-driven pagination for "Repair All")
$ids = is_array($body['ids'] ?? null) ? array_map('strval', $body['ids']) : [];

if (!preg_match('/^[a-f0-9]{32}$/', $scanId)) {
    JsonResponse::fail('Invalid scan session.');
}

/** @var string $home */
$home = $GLOBALS['rfop_home'];
/** @var string $user */
$user = $GLOBALS['rfop_user'];
/** @var \RepairFileOwnership\Logging\Logger $logger */
$logger = $GLOBALS['rfop_logger'];

try {
    $scanner = new FileScanner($home, $user);

    if ($mode === 'selected') {
        if (empty($ids)) {
            JsonResponse::fail('No items were selected to repair.');
        }
        $issues = $scanner->findIssuesByIds($scanId, $ids);
    } elseif ($mode === 'batch') {
        // "Repair All" drives this endpoint repeatedly from the browser,
        // each call asking for the next page of not-yet-repaired issues.
        $offset = max(0, (int) ($body['offset'] ?? 0));
        $limit = min(250, max(1, (int) ($body['limit'] ?? 100)));
        $rows = $scanner->readIssues($scanId, $offset, $limit);
        $issues = $scanner->findIssuesByIds($scanId, array_column($rows, 'id'));
    } else {
        JsonResponse::fail('Unknown repair mode.');
        exit;
    }

    if (empty($issues)) {
        JsonResponse::ok(['repaired' => 0, 'failed' => 0, 'items' => [], 'done' => true]);
        exit;
    }

    $started = microtime(true);
    $client = new RepairClient($home);
    $result = $client->repair($issues);
    $duration = round(microtime(true) - $started, 2);

    $logger->info('Repair batch completed', [
        'scanId' => $scanId,
        'mode' => $mode,
        'repaired' => $result['repaired'],
        'failed' => $result['failed'],
        'durationSeconds' => $duration,
    ]);

    $history = new HistoryStore($home);
    $history->record([
        'date' => date('c'),
        'scanId' => $scanId,
        'filesRepaired' => $result['repaired'],
        'filesFailed' => $result['failed'],
        'durationSeconds' => $duration,
        'status' => $result['failed'] > 0 ? ($result['repaired'] > 0 ? 'partial' : 'failed') : 'success',
    ]);

    JsonResponse::ok($result + ['durationSeconds' => $duration]);
} catch (Throwable $e) {
    $logger->error('Repair request failed', ['scanId' => $scanId, 'exception' => $e->getMessage()]);

    $history = new HistoryStore($home);
    $history->record([
        'date' => date('c'),
        'scanId' => $scanId,
        'filesRepaired' => 0,
        'filesFailed' => count($ids),
        'durationSeconds' => 0,
        'status' => 'failed',
    ]);

    JsonResponse::fail('Unable to repair ownership or permissions right now. Please try again, and contact your hosting provider if the problem continues.', 500);
}
