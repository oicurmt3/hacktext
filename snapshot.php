<?php
declare(strict_types=1);

require __DIR__ . '/inc/bootstrap.php';
require __DIR__ . '/inc/scanner.php';
require __DIR__ . '/inc/deepseek.php';
require __DIR__ . '/inc/history.php';

require_admin(true);

if (($_SERVER['REQUEST_METHOD'] ?? '') !== 'POST') {
    json_out(['ok' => false, 'error' => 'Send a POST request.'], 405);
}

$raw = post_string('snapshot', 4000000);
if (trim($raw) === '') {
    json_out(['ok' => false, 'error' => 'Paste a browser snapshot first.']);
}
$snap = json_decode($raw, true);
if (!is_array($snap)) {
    ht_error_log('snapshot', 'Invalid snapshot JSON was submitted.');
    json_out(['ok' => false, 'error' => 'That snapshot is not valid JSON.']);
}

set_time_limit(240);

try {
    $result = run_snapshot_scan($snap, ['ai' => !empty($_POST['ai'])]);
} catch (Throwable $e) {
    ht_error_log('snapshot', get_class($e) . ': ' . $e->getMessage(), [
        'url' => (string) ($snap['url'] ?? ''),
        'file' => basename($e->getFile()),
        'line' => $e->getLine(),
    ]);
    json_out(['ok' => false, 'error' => 'The snapshot analysis failed unexpectedly. It has been logged.'], 500);
}
if (empty($result['ok'])) {
    ht_error_log('snapshot', (string) ($result['error'] ?? 'Snapshot failed'), ['url' => (string) ($snap['url'] ?? '')]);
} else {
    $result['history_id'] = history_save($result);
}
json_out($result);
