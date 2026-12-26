<?php
declare(strict_types=1);

require __DIR__ . '/inc/bootstrap.php';

require_admin(true);

if (($_SERVER['REQUEST_METHOD'] ?? '') !== 'POST') {
    json_out(['ok' => false, 'error' => 'Send a POST request.'], 405);
}

$message = post_string('message', 500);
if (trim($message) === '') {
    json_out(['ok' => false, 'error' => 'Missing message.']);
}

ht_error_log('js', $message, [
    'script' => post_string('source', 200),
    'line' => post_string('line', 20),
]);

json_out(['ok' => true]);
