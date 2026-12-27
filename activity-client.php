<?php
declare(strict_types=1);

/**
 * Receives small client-side activity events (currently report PDF downloads).
 * CSRF-protected; only ui.* and download.* events are accepted.
 */

require __DIR__ . '/inc/bootstrap.php';

header('Content-Type: application/json; charset=utf-8');

if (($_SERVER['REQUEST_METHOD'] ?? '') !== 'POST') {
    http_response_code(405);
    echo json_encode(['ok' => false, 'error' => 'POST only.']);
    exit;
}

$raw = (string) file_get_contents('php://input', false, null, 0, 8192);
$data = json_decode($raw, true);
if (!is_array($data) || !csrf_verify((string) ($data['csrf'] ?? ''))) {
    http_response_code(403);
    echo json_encode(['ok' => false, 'error' => 'Bad session token.']);
    exit;
}

$event = (string) ($data['event'] ?? '');
if (!preg_match('~^(ui|download)\.[a-z0-9_]{1,50}$~', $event)) {
    http_response_code(400);
    echo json_encode(['ok' => false, 'error' => 'Unknown event.']);
    exit;
}

$detail = is_array($data['detail'] ?? null) ? $data['detail'] : [];
$page = basename((string) parse_url((string) ($_SERVER['HTTP_REFERER'] ?? ''), PHP_URL_PATH));
ht_activity_log($event, ['visitor' => visitor_id(), 'page' => $page, 'detail' => $detail]);
echo json_encode(['ok' => true]);
