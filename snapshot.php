<?php
declare(strict_types=1);

require __DIR__ . '/inc/bootstrap.php';
require __DIR__ . '/inc/scanner.php';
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
    json_out(['ok' => false, 'error' => 'That snapshot is not valid JSON.']);
}

$result = run_snapshot_scan($snap);
if (!empty($result['ok'])) {
    $result['history_id'] = history_save($result);
}
json_out($result);
