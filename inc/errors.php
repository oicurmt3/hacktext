<?php
declare(strict_types=1);

/**
 * Error tracking and notices.
 *
 * Errors are appended as JSON lines to data/errors.log (blocked by .htaccess,
 * and *.log is git-ignored). Secrets are never recorded: sensitive context keys
 * are dropped and messages are length-limited.
 */

const HT_ERROR_LOG_MAX_LINES = 500;

function ht_error_file(): string
{
    return dirname(__DIR__) . '/data/errors.log';
}

/** Record one error. Safe to call at any time. */
function ht_error_log(string $source, string $message, array $context = []): void
{
    $file = ht_error_file();
    $dir = dirname($file);
    if (!is_dir($dir)) {
        @mkdir($dir, 0755, true);
    }

    $safe = [];
    foreach ($context as $key => $value) {
        $key = (string) $key;
        if (preg_match('~pass|secret|token|cookie|auth~i', $key)) {
            continue;
        }
        if (is_scalar($value)) {
            $safe[$key] = mb_substr((string) $value, 0, 300);
        }
    }

    $entry = [
        'ts' => time(),
        'source' => mb_substr($source, 0, 40),
        'message' => mb_substr(trim($message), 0, 500),
        'context' => $safe,
    ];
    $line = json_encode($entry, JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES | JSON_INVALID_UTF8_SUBSTITUTE);
    if ($line === false) {
        return;
    }
    @file_put_contents($file, $line . "\n", FILE_APPEND | LOCK_EX);
    ht_error_trim();
}

/** Keep the log to the newest entries. */
function ht_error_trim(): void
{
    $file = ht_error_file();
    if (!is_file($file)) {
        return;
    }
    $lines = @file($file, FILE_IGNORE_NEW_LINES | FILE_SKIP_EMPTY_LINES);
    if (!is_array($lines) || count($lines) <= HT_ERROR_LOG_MAX_LINES) {
        return;
    }
    $lines = array_slice($lines, -HT_ERROR_LOG_MAX_LINES);
    @file_put_contents($file, implode("\n", $lines) . "\n", LOCK_EX);
}

/** Recent entries, oldest first. */
function ht_error_recent(int $limit = 100): array
{
    $file = ht_error_file();
    if (!is_file($file)) {
        return [];
    }
    $lines = @file($file, FILE_IGNORE_NEW_LINES | FILE_SKIP_EMPTY_LINES);
    if (!is_array($lines)) {
        return [];
    }
    $out = [];
    foreach (array_slice($lines, -max(1, $limit)) as $line) {
        $row = json_decode($line, true);
        if (is_array($row)) {
            $out[] = $row;
        }
    }
    return $out;
}

/** How many errors were recorded in the last $seconds. */
function ht_error_count_since(int $seconds): int
{
    $cutoff = time() - $seconds;
    $count = 0;
    foreach (ht_error_recent(HT_ERROR_LOG_MAX_LINES) as $row) {
        if ((int) ($row['ts'] ?? 0) >= $cutoff) {
            $count++;
        }
    }
    return $count;
}

function ht_error_clear(): void
{
    @file_put_contents(ht_error_file(), '');
}

/**
 * Capture PHP warnings, uncaught exceptions and fatal errors.
 * Existing error handling still runs (the warning handler returns false).
 */
function ht_install_error_tracking(): void
{
    set_error_handler(static function (int $severity, string $message, string $file = '', int $line = 0): bool {
        if (!(error_reporting() & $severity)) {
            return false; // @-suppressed
        }
        ht_error_log('php', $message, ['file' => basename($file), 'line' => $line]);
        return false;
    });

    set_exception_handler(static function (Throwable $e): void {
        ht_error_log('php', get_class($e) . ': ' . $e->getMessage(), [
            'file' => basename($e->getFile()),
            'line' => $e->getLine(),
        ]);
        if (PHP_SAPI !== 'cli' && !headers_sent()) {
            http_response_code(500);
            header('Content-Type: text/plain; charset=utf-8');
            echo 'An unexpected error occurred. It has been logged.';
        }
    });

    register_shutdown_function(static function (): void {
        $err = error_get_last();
        if (is_array($err) && in_array($err['type'], [E_ERROR, E_PARSE, E_CORE_ERROR, E_COMPILE_ERROR], true)) {
            ht_error_log('php', (string) $err['message'], [
                'file' => basename((string) $err['file']),
                'line' => (int) $err['line'],
            ]);
        }
    });
}
