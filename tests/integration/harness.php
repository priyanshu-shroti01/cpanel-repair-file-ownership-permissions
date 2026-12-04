<?php
// Scan and repair through the app's own classes, as the logged-in account.
// Prints PASS/FAIL lines; the runner fails the build on any FAIL.
declare(strict_types=1);
define('RFOP_APP', true);
define('RFOP_ROOT', '/usr/local/cpanel/base/3rdparty/repairfileownership');
spl_autoload_register(static function (string $c): void {
    $p = RFOP_ROOT . '/includes/' . str_replace('\\', '/', substr($c, strlen('RepairFileOwnership\\'))) . '.php';
    if (is_file($p)) { require $p; }
});
use RepairFileOwnership\Scanner\FileScanner;
use RepairFileOwnership\Repair\RepairClient;
use RepairFileOwnership\Security\PathGuard;
$user = posix_getpwuid(posix_geteuid())['name'];
$home = PathGuard::homeDirectoryFor($user);
function scan(string $home, string $user): array {
    $s = new FileScanner($home, $user); $id = $s->startScan();
    do { $snap = $s->continueScan($id); } while ($snap['status'] !== 'completed');
    return [$s, $id, $s->readIssues($id, 0, 1000)];
}
function check(bool $ok, string $what): void { echo ($ok ? 'PASS ' : 'FAIL ') . $what . "\n"; }
[$s, $id, $rows] = scan($home, $user);
$found = [];
foreach ($rows as $r) {
    $found[] = $r['type'] . ' ' . $r['path'] . ' -> ' . ($r['type'] === 'ownership' ? "{$r['expectedOwner']}:{$r['expectedGroup']}" : $r['expectedMode']);
    check(!isset($r['absolutePath']), "no absolute path sent to the browser for {$r['path']}");
}
sort($found);
$expected = [
    'ownership public_html/wp-content/uploads -> alice:nobody',
    'ownership public_html/wp-content/uploads/photo.jpg -> alice:nobody',
    'ownership tmp -> alice:alice',
    'permission public_html/cgi-bin/run.cgi -> 755',
    'permission public_html/index.php -> 644',
    'permission public_html/wp-content/uploads -> 755',
];
check($found === $expected, 'scan finds exactly the planted problems' . ($found === $expected ? '' : ":\n  " . implode("\n  ", $found)));
$result = (new RepairClient($home))->repair($s->findIssuesByIds($id, array_column($rows, 'id')));
check($result['repaired'] === 6 && $result['failed'] === 0, "repair: repaired={$result['repaired']} failed={$result['failed']}");
[, , $rows] = scan($home, $user);
check(count($rows) === 0, 'second scan is clean (' . count($rows) . ' issues)');
