<?php
declare(strict_types=1);

/**
 * Login brute-force protection. State lives in a protected data/ file; the
 * audit log records only the IP address and time of failed attempts (never a
 * password).
 */

function rate_limit_file(): string
{
    return dirname(__DIR__) . '/data/login_failures.json';
}

function client_ip(): string
{
    return (string) ($_SERVER['REMOTE_ADDR'] ?? 'unknown');
}

function login_failures_load(): array
{
    $file = rate_limit_file();
    if (!is_file($file)) {
        return [];
    }
    $data = json_decode((string) @file_get_contents($file), true);
    return is_array($data) ? $data : [];
}

function login_failures_save(array $data): void
{
    $file = rate_limit_file();
    $dir = dirname($file);
    if (!is_dir($dir)) {
        @mkdir($dir, 0755, true);
    }
    $json = json_encode($data, JSON_UNESCAPED_UNICODE);
    if (!is_string($json)) {
        $json = '[]';
    }
    @file_put_contents($file, $json, LOCK_EX);
}

/** Whether this IP has failed too many times within the lockout window. */
function login_locked_out(string $ip): bool
{
    $max = max(1, (int) cfg('login_max_attempts', 5));
    $window = max(1, (int) cfg('login_lockout_minutes', 15)) * 60;
    $now = time();
    $data = login_failures_load();
    $count = 0;
    $kept = [];
    foreach ($data as $entry) {
        if ($now - (int) ($entry['ts'] ?? 0) > $window) {
            continue;
        }
        $kept[] = $entry;
        if (($entry['ip'] ?? '') === $ip) {
            $count++;
        }
    }
    if (count($kept) !== count($data)) {
        login_failures_save($kept);
    }
    return $count >= $max;
}

/** Record a failed attempt and append it to the audit log. */
function login_record_failure(string $ip): void
{
    $data = login_failures_load();
    $data[] = ['ip' => $ip, 'ts' => time()];
    login_failures_save(array_slice($data, -100));
    @file_put_contents(
        dirname(__DIR__) . '/data/login.log',
        gmdate('c') . ' failed login from ' . $ip . "\n",
        FILE_APPEND | LOCK_EX
    );
}

/** Clear this IP's failures after a successful login. */
function login_reset(string $ip): void
{
    $data = login_failures_load();
    $data = array_values(array_filter($data, static fn (array $e): bool => ($e['ip'] ?? '') !== $ip));
    login_failures_save($data);
}
