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

if (empty($_POST['confirm'])) {
    json_out(['ok' => false, 'error' => 'Confirm that you own the site or have permission to test it.']);
}

$url = post_string('url', 2048);
if (trim($url) === '') {
    json_out(['ok' => false, 'error' => 'Enter a URL to scan.']);
}

// Give the AI call (and the many small probes) room to finish.
set_time_limit(240);

$opts = [
    'ai' => !empty($_POST['ai']),
    'active' => !empty($_POST['active']),
    'browser_ua' => !empty($_POST['browser_ua']),
    'cookies' => post_string('cookies', 8192),
];

try {
    $result = run_scan($url, $opts);
} catch (Throwable $e) {
    ht_error_log('scan', get_class($e) . ': ' . $e->getMessage(), [
        'url' => $url,
        'file' => basename($e->getFile()),
        'line' => $e->getLine(),
    ]);
    json_out(['ok' => false, 'error' => 'The scan failed unexpectedly. It has been logged.'], 500);
}
if (empty($result['ok'])) {
    ht_error_log('scan', (string) ($result['error'] ?? 'Scan failed'), ['url' => $url]);
} else {
    $result['history_id'] = history_save($result);
}
json_out($result);
