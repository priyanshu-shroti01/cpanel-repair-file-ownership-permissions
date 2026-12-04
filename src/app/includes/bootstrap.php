<?php
/**
 * Bootstrap for Repair File Ownership & Permissions.
 *
 * This file MUST be the first thing every entry point (index.php,
 * api/*.php) includes. It defines the RFOP_APP guard constant that every
 * other include checks for, establishes strict error handling, and
 * resolves the identity of the authenticated cPanel user this process is
 * running as.
 *
 * This app is registered with cPanel's AppConfig system as service=cpanel,
 * which means cpsrvd executes it as the authenticated cPanel account, not
 * as root. Every path this process touches is therefore already naturally
 * confined by standard Unix permissions -- the code below still enforces
 * an explicit allow-list on top of that as defense in depth.
 */

declare(strict_types=1);

define('RFOP_APP', true);
define('RFOP_ROOT', dirname(__DIR__));
define('RFOP_VERSION', '1.0.0');

error_reporting(E_ALL);
ini_set('display_errors', '0');
ini_set('log_errors', '1');

date_default_timezone_set('UTC');

spl_autoload_register(static function (string $class): void {
    $prefix = 'RepairFileOwnership\\';
    if (strncmp($class, $prefix, strlen($prefix)) !== 0) {
        return;
    }
    $relative = substr($class, strlen($prefix));
    $path = RFOP_ROOT . '/includes/' . str_replace('\\', '/', $relative) . '.php';
    if (is_file($path)) {
        require $path;
    }
});

use RepairFileOwnership\Security\PathGuard;
use RepairFileOwnership\Logging\Logger;

/**
 * Determine the cPanel user this process is authenticated as.
 *
 * cPanel apps registered with service=cpanel run as the logged-in user's
 * own system account, so the OS-reported effective user IS the
 * authenticated identity. We never trust a client-supplied username for
 * anything security-relevant.
 */
function rfop_current_user(): string
{
    static $user = null;
    if ($user !== null) {
        return $user;
    }

    if (function_exists('posix_getpwuid') && function_exists('posix_geteuid')) {
        $info = posix_getpwuid(posix_geteuid());
        if ($info !== false && !empty($info['name'])) {
            $user = $info['name'];
            return $user;
        }
    }

    // Fallback for environments without the posix extension.
    $envUser = getenv('REMOTE_USER') ?: getenv('USER');
    if ($envUser === false || $envUser === '') {
        http_response_code(500);
        header('Content-Type: application/json');
        echo json_encode(['ok' => false, 'error' => 'Unable to determine the authenticated cPanel account.']);
        exit;
    }
    $user = $envUser;
    return $user;
}

try {
    $GLOBALS['rfop_user'] = rfop_current_user();
    $GLOBALS['rfop_home'] = PathGuard::homeDirectoryFor($GLOBALS['rfop_user']);
    $GLOBALS['rfop_logger'] = new Logger($GLOBALS['rfop_home']);
} catch (Throwable $e) {
    http_response_code(500);
    header('Content-Type: application/json');
    echo json_encode(['ok' => false, 'error' => 'Unable to initialize a secure session for your account.']);
    exit;
}

if (session_status() !== PHP_SESSION_ACTIVE) {
    session_set_cookie_params([
        'lifetime' => 0,
        'path' => '/',
        'secure' => true,
        'httponly' => true,
        'samesite' => 'Strict',
    ]);
    session_name('RFOP_SESSID');
    // Keep sessions in the plugin's own folder. cPanel's default is ~/tmp,
    // which is often one of the root-owned folders this tool exists to
    // repair; without a session the CSRF check fails and nothing can run.
    $rfopSessionDir = $GLOBALS['rfop_home'] . '/.repairfileownership/sessions';
    if (!is_dir($rfopSessionDir)) {
        @mkdir($rfopSessionDir, 0700, true);
    }
    if (is_dir($rfopSessionDir) && is_writable($rfopSessionDir)) {
        session_save_path($rfopSessionDir);
        ini_set('session.gc_probability', '1');
        ini_set('session.gc_divisor', '100');
    }
    session_start();
}

/**
 * A per-session token that every state-changing API request (scan start,
 * repair) must echo back. This is a defense-in-depth measure on top of
 * cPanel's own session authentication -- it stops a third-party page from
 * blindly POSTing to these endpoints on an authenticated user's behalf.
 */
function rfop_csrf_token(): string
{
    if (empty($_SESSION['rfop_csrf'])) {
        $_SESSION['rfop_csrf'] = bin2hex(random_bytes(32));
    }
    return $_SESSION['rfop_csrf'];
}

function rfop_require_csrf(): void
{
    $provided = $_SERVER['HTTP_X_RFOP_TOKEN'] ?? '';
    $expected = $_SESSION['rfop_csrf'] ?? '';
    if ($expected === '' || !hash_equals($expected, (string) $provided)) {
        http_response_code(403);
        header('Content-Type: application/json');
        echo json_encode(['ok' => false, 'error' => 'Your session has expired. Please reload the page and try again.']);
        exit;
    }
}

/**
 * Decode the JSON request body, or fail with a user-friendly error.
 *
 * @return array<string,mixed>
 */
function rfop_json_body(): array
{
    $raw = file_get_contents('php://input');
    if ($raw === false || $raw === '') {
        return [];
    }
    $data = json_decode($raw, true);
    if (!is_array($data)) {
        http_response_code(400);
        header('Content-Type: application/json');
        echo json_encode(['ok' => false, 'error' => 'Malformed request.']);
        exit;
    }
    return $data;
}
