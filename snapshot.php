<?php
declare(strict_types=1);

require __DIR__ . '/inc/bootstrap.php';
require __DIR__ . '/inc/scanner.php';
require __DIR__ . '/inc/deepseek.php';
require __DIR__ . '/inc/history.php';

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

ht_activity_log('scan.request', ['kind' => 'snapshot', 'visitor' => visitor_id(), 'url' => (string) ($snap['url'] ?? ''), 'ai' => !empty($_POST['ai']), 'status' => (int) ($snap['status'] ?? 0), 'body_bytes' => is_string($snap['body'] ?? null) ? strlen($snap['body']) : 0]);

// Access: one free scan per visitor, then paid credits. Admin is unlimited.
if (!visitor_consume_go()) {
    $deniedAccess = visitor_summary();
    ht_activity_log('scan.blocked', ['visitor' => visitor_id(), 'reason' => 'no_scan_credits', 'access' => $deniedAccess, 'kind' => 'snapshot']);
    json_out([
        'ok' => false,
        'error' => 'You have used your free scan. Buy ' . stripe_credits() . ' more scans for ' . stripe_price_label() . ' at pay.php.',
        'pay_url' => 'pay.php',
        'access' => $deniedAccess,
    ], 402);
}
ht_activity_log('access.consume_scan', ['visitor' => visitor_id(), 'allowed' => true, 'access' => visitor_summary(), 'kind' => 'snapshot']);

try {
    $result = run_snapshot_scan($snap, ['ai' => !empty($_POST['ai'])]);
} catch (Throwable $e) {
    visitor_refund_go();
    ht_activity_log('scan.exception', ['visitor' => visitor_id(), 'url' => (string) ($snap['url'] ?? ''), 'error' => get_class($e) . ': ' . $e->getMessage(), 'file' => basename($e->getFile()), 'line' => $e->getLine(), 'kind' => 'snapshot']);
    ht_activity_log('access.refund_scan', ['visitor' => visitor_id(), 'reason' => 'exception', 'kind' => 'snapshot']);
    ht_error_log('snapshot', get_class($e) . ': ' . $e->getMessage(), [
        'url' => (string) ($snap['url'] ?? ''),
        'file' => basename($e->getFile()),
        'line' => $e->getLine(),
    ]);
    json_out(['ok' => false, 'error' => 'The snapshot analysis failed unexpectedly. It has been logged.', 'access' => visitor_summary()], 500);
}
if (empty($result['ok'])) {
    visitor_refund_go();
    ht_activity_log('access.refund_scan', ['visitor' => visitor_id(), 'reason' => 'scan_failed', 'kind' => 'snapshot']);
    ht_activity_log('scan.failed', ['visitor' => visitor_id(), 'url' => (string) ($snap['url'] ?? ''), 'error' => (string) ($result['error'] ?? 'Snapshot failed'), 'kind' => 'snapshot']);
    ht_error_log('snapshot', (string) ($result['error'] ?? 'Snapshot failed'), ['url' => (string) ($snap['url'] ?? '')]);
} else {
    $result['history_id'] = history_save($result);
    ht_activity_log('scan.result', ['visitor' => visitor_id(), 'kind' => 'snapshot', 'ok' => true, 'url' => (string) ($snap['url'] ?? ''), 'final_url' => (string) ($result['target']['final_url'] ?? ''), 'score' => (int) ($result['score'] ?? 0), 'grade' => (string) ($result['grade'] ?? ''), 'counts' => $result['counts'] ?? [], 'quality_score' => (int) ($result['quality']['score'] ?? 0), 'history_id' => $result['history_id'], 'duration' => $result['meta']['duration'] ?? null, 'ai_enabled' => !empty($result['ai']['enabled']), 'ai_ok' => !empty($result['ai']['ok']), 'blocked' => !empty($result['blocked'])]);
}
$result['access'] = visitor_summary();
ht_activity_log('scan.response', ['visitor' => visitor_id(), 'ok' => !empty($result['ok']), 'score' => (int) ($result['score'] ?? 0), 'history_id' => (string) ($result['history_id'] ?? ''), 'error' => (string) ($result['error'] ?? ''), 'kind' => 'snapshot']);
json_out($result);
