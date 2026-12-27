<?php
declare(strict_types=1);

require __DIR__ . '/inc/bootstrap.php';
require __DIR__ . '/inc/scanner.php';
require __DIR__ . '/inc/deepseek.php';
require __DIR__ . '/inc/history.php';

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

$opts = [
    'ai' => !empty($_POST['ai']),
    'active' => !empty($_POST['active']),
    'browser_ua' => !empty($_POST['browser_ua']),
    'cookies' => post_string('cookies', 8192),
];

if ($paidScan) {
    ht_activity_log('credit.paid_scan_started', ['visitor' => visitor_id(), 'kind' => 'live', 'url' => $url, 'ai' => $opts['ai'], 'active' => $opts['active'], 'browser_ua' => $opts['browser_ua'], 'cookies_supplied' => trim((string) $opts['cookies']) !== '', 'purchase_id' => $purchaseId]);
}

try {
    $result = run_scan($url, $opts);
} catch (Throwable $e) {
    visitor_refund_go();
    if ($paidScan) {
        ht_activity_log('credit.paid_scan_failed', ['visitor' => visitor_id(), 'kind' => 'live', 'url' => $url, 'error' => get_class($e) . ': ' . $e->getMessage(), 'refunded' => true, 'purchase_id' => $purchaseId]);
    }
    ht_error_log('scan', get_class($e) . ': ' . $e->getMessage(), [
        'url' => $url,
        'file' => basename($e->getFile()),
        'line' => $e->getLine(),
    ]);
    json_out(['ok' => false, 'error' => 'The scan failed unexpectedly. It has been logged.', 'access' => visitor_summary()], 500);
}
if (empty($result['ok'])) {
    visitor_refund_go();
    if ($paidScan) {
        ht_activity_log('credit.paid_scan_failed', ['visitor' => visitor_id(), 'kind' => 'live', 'url' => $url, 'error' => (string) ($result['error'] ?? 'Scan failed'), 'refunded' => true, 'purchase_id' => $purchaseId]);
    }
    ht_error_log('scan', (string) ($result['error'] ?? 'Scan failed'), ['url' => $url]);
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
        ht_activity_log('credit.paid_scan_result', ['visitor' => visitor_id(), 'kind' => 'live', 'ok' => true, 'url' => $url, 'final_url' => (string) ($result['target']['final_url'] ?? ''), 'score' => (int) ($result['score'] ?? 0), 'grade' => (string) ($result['grade'] ?? ''), 'counts' => $result['counts'] ?? [], 'quality_score' => (int) ($result['quality']['score'] ?? 0), 'history_id' => (string) $result['history_id'], 'issues' => $issues, 'duration' => $result['meta']['duration'] ?? null, 'ai_enabled' => !empty($result['ai']['enabled']), 'ai_ok' => !empty($result['ai']['ok']), 'blocked' => !empty($result['blocked']), 'purchase_id' => $purchaseId]);
    }
}
$result['access'] = visitor_summary();
json_out($result);
