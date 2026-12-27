<?php
declare(strict_types=1);

/**
 * Activity log — an append-only JSON-lines trace of what the app does.
 *
 * Records requests, clicks, payment calls and outputs, credit changes, scan
 * stages, every scan check, HTTP fetches, downloads and admin actions.
 * Secrets are scrubbed. File: protected data/activity.log, newest 10,000 entries.
 */

const HT_ACTIVITY_LOG_MAX_LINES = 10000;

function ht_activity_file(): string
{
    return dirname(__DIR__) . '/data/activity.log';
}

/** One short id per request, so all events from one page/action can be grouped. */
function ht_trace_id(): string
{
    if (empty($GLOBALS['ht_trace_id']) || !is_string($GLOBALS['ht_trace_id'])) {
        $GLOBALS['ht_trace_id'] = bin2hex(random_bytes(5));
    }
    return $GLOBALS['ht_trace_id'];
}

/** Start a new trace (e.g. when a scan begins inside the same request). */
function ht_trace_new(): string
{
    $GLOBALS['ht_trace_id'] = bin2hex(random_bytes(5));
    return $GLOBALS['ht_trace_id'];
}

/** Recursively drop sensitive keys and keep values a sensible size. */
function ht_activity_clean(array $data): array
{
    $out = [];
    foreach ($data as $key => $value) {
        $key = (string) $key;
        if (preg_match('~pass|secret|token|cookie|auth|api[_-]?key|client[_-]?secret~i', $key)) {
            continue;
        }
        if (is_array($value)) {
            $out[$key] = ht_activity_clean($value);
        } elseif (is_string($value)) {
            $out[$key] = mb_substr($value, 0, 1200);
        } elseif (is_bool($value) || is_int($value) || is_float($value) || $value === null) {
            $out[$key] = $value;
        }
    }
    return $out;
}

/** Append one event. Safe to call from anywhere. */
function ht_activity_log(string $event, array $context = []): void
{
    $file = ht_activity_file();
    $dir = dirname($file);
    if (!is_dir($dir)) {
        @mkdir($dir, 0755, true);
    }
    if (!array_key_exists('trace', $context)) {
        $context['trace'] = ht_trace_id();
    }
    if (!array_key_exists('visitor', $context) && PHP_SAPI !== 'cli' && function_exists('visitor_id')) {
        $context['visitor'] = visitor_id();
    }
    $entry = ['ts' => time(), 'event' => mb_substr($event, 0, 80)] + ht_activity_clean($context);
    $line = json_encode($entry, JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES | JSON_INVALID_UTF8_SUBSTITUTE);
    if (!is_string($line)) {
        return;
    }
    @file_put_contents($file, $line . "\n", FILE_APPEND | LOCK_EX);
    $size = @filesize($file);
    if ($size !== false && $size > 2500000) {
        ht_activity_trim();
    }
}

/** Keep the log to the newest entries. */
function ht_activity_trim(): void
{
    $file = ht_activity_file();
    if (!is_file($file)) {
        return;
    }
    $lines = @file($file, FILE_IGNORE_NEW_LINES | FILE_SKIP_EMPTY_LINES);
    if (!is_array($lines) || $lines === []) {
        return;
    }
    $changed = false;
    if (count($lines) > HT_ACTIVITY_LOG_MAX_LINES) {
        $lines = array_slice($lines, -HT_ACTIVITY_LOG_MAX_LINES);
        $changed = true;
    }
    $text = implode("\n", $lines) . "\n";
    // Also keep the file from ballooning if individual entries are large.
    while (strlen($text) > 1800000 && count($lines) > 100) {
        $lines = array_slice($lines, -(int) max(100, floor(count($lines) / 2)));
        $text = implode("\n", $lines) . "\n";
        $changed = true;
    }
    if ($changed) {
        @file_put_contents($file, $text, LOCK_EX);
    }
}

/** Recent entries, oldest first. */
function ht_activity_recent(int $limit = 500): array
{
    $file = ht_activity_file();
    if (!is_file($file)) {
        return [];
    }
    $lines = @file($file, FILE_IGNORE_NEW_LINES | FILE_SKIP_EMPTY_LINES);
    if (!is_array($lines)) {
        return [];
    }
    if ($limit > 0) {
        $lines = array_slice($lines, -$limit);
    }
    $out = [];
    foreach ($lines as $line) {
        $entry = json_decode($line, true);
        if (is_array($entry)) {
            $out[] = $entry;
        }
    }
    return $out;
}

function ht_activity_clear(): void
{
    $file = ht_activity_file();
    if (is_file($file)) {
        @file_put_contents($file, '', LOCK_EX);
    }
}

/**
 * Call a scan check function and log the call, duration and what it returned.
 * All check functions take the scan context and return a list of findings.
 */
function ht_logged_check(string $name, array $ctx): array
{
    $start = microtime(true);
    $url = (string) ($ctx['final_url'] ?? $ctx['url'] ?? '');
    try {
        $result = $name($ctx);
    } catch (Throwable $e) {
        ht_activity_log('scan.check', [
            'fn' => $name, 'url' => $url, 'ok' => false,
            'ms' => (int) round((microtime(true) - $start) * 1000),
            'error' => get_class($e) . ': ' . $e->getMessage(),
        ]);
        throw $e;
    }
    $result = is_array($result) ? $result : [];
    $counts = ['high' => 0, 'medium' => 0, 'low' => 0, 'info' => 0, 'ok' => 0];
    $items = [];
    foreach ($result as $f) {
        if (!is_array($f)) {
            continue;
        }
        $sev = (string) ($f['severity'] ?? '');
        if (isset($counts[$sev])) {
            $counts[$sev]++;
        }
        $items[] = $sev . ': ' . (string) ($f['title'] ?? '');
    }
    ht_activity_log('scan.check', [
        'fn' => $name, 'url' => $url, 'ok' => true,
        'ms' => (int) round((microtime(true) - $start) * 1000),
        'findings' => count($result), 'counts' => $counts, 'items' => $items,
    ]);
    return $result;
}
