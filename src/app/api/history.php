<?php

declare(strict_types=1);

require dirname(__DIR__) . '/includes/bootstrap.php';

use RepairFileOwnership\History\HistoryStore;
use RepairFileOwnership\Http\JsonResponse;

if ($_SERVER['REQUEST_METHOD'] !== 'GET' && $_SERVER['REQUEST_METHOD'] !== 'POST') {
    JsonResponse::fail('Unsupported request method.', 405);
}

/** @var string $home */
$home = $GLOBALS['rfop_home'];
/** @var \RepairFileOwnership\Logging\Logger $logger */
$logger = $GLOBALS['rfop_logger'];

try {
    $limit = min(100, max(1, (int) ($_GET['limit'] ?? 25)));
    $history = new HistoryStore($home);
    JsonResponse::ok(['history' => $history->recent($limit)]);
} catch (Throwable $e) {
    $logger->error('History request failed', ['exception' => $e->getMessage()]);
    JsonResponse::internalError();
}
