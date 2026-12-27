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

// Access: one free scan per visitor, then paid credits. Admin is unlimited.
if (!visitor_consume_go()) {
    json_out([
        'ok' => false,
        'error' => 'You have used your free scan. Buy ' . stripe_credits() . ' more scans for ' . stripe_price_label() . ' at pay.php.',
        'pay_url' => 'pay.php',
        'access' => visitor_summary(),
    ], 402);
}
$paidScan = (($GLOBALS['ht_scan_credit_kind'] ?? '') === 'paid');
$purchaseId = (string) ($GLOBALS['ht_scan_credit_purchase'] ?? '');

if ($paidScan) {
    ht_activity_log('credit.paid_scan_started', ['visitor' => visitor_id(), 'kind' => 'snapshot', 'url' => (string) ($snap['url'] ?? ''), 'ai' => !empty($_POST['ai']), 'status' => (int) ($snap['status'] ?? 0), 'purchase_id' => $purchaseId]);
}

try {
    $result = run_snapshot_scan($snap, ['ai' => !empty($_POST['ai'])]);
} catch (Throwable $e) {
    visitor_refund_go();
    if ($paidScan) {
        ht_activity_log('credit.paid_scan_failed', ['visitor' => visitor_id(), 'kind' => 'snapshot', 'url' => (string) ($snap['url'] ?? ''), 'error' => get_class($e) . ': ' . $e->getMessage(), 'refunded' => true, 'purchase_id' => $purchaseId]);
    }
    ht_error_log('snapshot', get_class($e) . ': ' . $e->getMessage(), [
        'url' => (string) ($snap['url'] ?? ''),
        'file' => basename($e->getFile()),
        'line' => $e->getLine(),
    ]);
    json_out(['ok' => false, 'error' => 'The snapshot analysis failed unexpectedly. It has been logged.', 'access' => visitor_summary()], 500);
}
if (empty($result['ok'])) {
    visitor_refund_go();
    if ($paidScan) {
        ht_activity_log('credit.paid_scan_failed', ['visitor' => visitor_id(), 'kind' => 'snapshot', 'url' => (string) ($snap['url'] ?? ''), 'error' => (string) ($result['error'] ?? 'Snapshot failed'), 'refunded' => true, 'purchase_id' => $purchaseId]);
    }
    ht_error_log('snapshot', (string) ($result['error'] ?? 'Snapshot failed'), ['url' => (string) ($snap['url'] ?? '')]);
} else {
    $result['history_id'] = history_save($result);
    if ($paidScan) {
        $issues = [];
        foreach ((array) ($result['groups'] ?? []) as $group) {
            foreach ((array) ($group['findings'] ?? []) as $finding) {
                $severity = (string) ($finding['severity'] ?? '');
                if ($severity !== 'ok') {
                    $issues[] = strtoupper($severity) . ': ' . (string) ($finding['title'] ?? '');
                }
            }
        }
        ht_activity_log('credit.paid_scan_result', ['visitor' => visitor_id(), 'kind' => 'snapshot', 'ok' => true, 'url' => (string) ($snap['url'] ?? ''), 'final_url' => (string) ($result['target']['final_url'] ?? ''), 'score' => (int) ($result['score'] ?? 0), 'grade' => (string) ($result['grade'] ?? ''), 'counts' => $result['counts'] ?? [], 'quality_score' => (int) ($result['quality']['score'] ?? 0), 'history_id' => $result['history_id'], 'issues' => $issues, 'duration' => $result['meta']['duration'] ?? null, 'ai_enabled' => !empty($result['ai']['enabled']), 'ai_ok' => !empty($result['ai']['ok']), 'blocked' => !empty($result['blocked']), 'purchase_id' => $purchaseId]);
    }
}
$result['access'] = visitor_summary();
json_out($result);
