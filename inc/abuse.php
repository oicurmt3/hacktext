<?php
declare(strict_types=1);

/**
 * Free-scan abuse prevention.
 *
 * The existing visitor cookie (ht_visitor) is reset by clearing cookies. This
 * ledger remembers a free scan against hashed network (exact client IP) and a
 * long-lived device token (ht_device cookie mirrored in localStorage), so a
 * fresh cookie cannot claim another free scan. Raw IPs and raw tokens are not
 * stored in the ledger.
 */

function ht_free_claims_file(): string
{
    return dirname(__DIR__) . '/data/free_claims.json';
}

function ht_free_claims_load(): array
{
    $file = ht_free_claims_file();
    if (!is_file($file)) {
        return [];
    }
    $data = json_decode((string) @file_get_contents($file), true);
    return is_array($data) ? $data : [];
}

function ht_free_claims_save(array $claims): void
{
    $file = ht_free_claims_file();
    $dir = dirname($file);
    if (!is_dir($dir)) {
        @mkdir($dir, 0755, true);
    }
    @file_put_contents($file, (string) json_encode($claims, JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES), LOCK_EX);
}

/** Long-lived device token. Non-HttpOnly so the page JS can mirror it in localStorage. */
function ht_device_id(): string
{
    static $id = null;
    if ($id !== null) {
        return $id;
    }
    $cookie = (string) ($_COOKIE['ht_device'] ?? '');
    if (preg_match('~^[a-f0-9]{32}$~', $cookie) === 1) {
        $id = $cookie;
        return $id;
    }
    $id = bin2hex(random_bytes(16));
    if (!headers_sent()) {
        setcookie('ht_device', $id, [
            'expires' => time() + 86400 * 365,
            'path' => '/',
            'secure' => !empty($_SERVER['HTTPS']) && $_SERVER['HTTPS'] !== 'off',
            'httponly' => false,
            'samesite' => 'Lax',
        ]);
    }
    $_COOKIE['ht_device'] = $id;
    return $id;
}

function ht_free_client_ip(): string
{
    $ip = strtolower(trim((string) ($_SERVER['REMOTE_ADDR'] ?? '')));
    if (str_starts_with($ip, '::ffff:')) {
        $ip = substr($ip, 7);
    }
    return filter_var($ip, FILTER_VALIDATE_IP) ? $ip : '';
}

/** Hashed lookup keys for this request. */
function ht_free_claim_keys(): array
{
    $keys = [];
    $ip = ht_free_client_ip();
    if ($ip !== '') {
        $keys[] = 'ip:' . hash('sha256', 'hacktext-free-ip|' . $ip);
    }
    $device = ht_device_id();
    if (preg_match('~^[a-f0-9]{32}$~', $device) === 1) {
        $keys[] = 'device:' . hash('sha256', 'hacktext-free-device|' . $device);
    }
    return $keys;
}

function ht_free_claim_enabled(): bool
{
    return (bool) cfg('free_scan_lock', true);
}

/** Has this IP or device already claimed a free scan? */
function ht_free_claim_used(): bool
{
    if (!ht_free_claim_enabled()) {
        return false;
    }
    $claims = ht_free_claims_load();
    foreach (ht_free_claim_keys() as $key) {
        if (isset($claims[$key])) {
            return true;
        }
    }
    return false;
}

/**
 * Atomically attempt to claim the one free scan for this IP/device.
 * Returns true only if neither key was already claimed.
 */
function ht_free_claim_try(): bool
{
    if (!ht_free_claim_enabled()) {
        return true;
    }
    $keys = ht_free_claim_keys();
    if ($keys === []) {
        return true;
    }
    $file = ht_free_claims_file();
    $dir = dirname($file);
    if (!is_dir($dir)) {
        @mkdir($dir, 0755, true);
    }
    $fp = @fopen($file, 'c+');
    if ($fp === false) {
        return true; // do not lock out customers if the ledger cannot be written
    }
    flock($fp, LOCK_EX);
    $claims = json_decode((string) stream_get_contents($fp), true);
    if (!is_array($claims)) {
        $claims = [];
    }
    foreach ($keys as $key) {
        if (isset($claims[$key])) {
            flock($fp, LOCK_UN);
            fclose($fp);
            return false;
        }
    }
    $now = time();
    foreach ($keys as $key) {
        $claims[$key] = ['ts' => $now];
    }
    ftruncate($fp, 0);
    rewind($fp);
    fwrite($fp, (string) json_encode($claims, JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES));
    fflush($fp);
    flock($fp, LOCK_UN);
    fclose($fp);
    return true;
}
