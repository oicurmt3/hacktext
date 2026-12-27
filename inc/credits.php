<?php
declare(strict_types=1);

/**
 * Visitors and scan credits.
 *
 * Each visitor gets one free scan. After that, a Stripe payment buys a pack of
 * more scans. The visitor is identified by a long-lived cookie; the records live in
 * a protected data/ file. A logged-in admin is unlimited.
 */

const HT_VISITOR_COOKIE = 'ht_visitor';
const HT_FREE_GOES = 1;

function ht_visitors_file(): string
{
    return dirname(__DIR__) . '/data/visitors.json';
}

function ht_visitors_load(): array
{
    $file = ht_visitors_file();
    if (!is_file($file)) {
        return [];
    }
    $data = json_decode((string) @file_get_contents($file), true);
    return is_array($data) ? $data : [];
}

function ht_visitors_save(array $data): void
{
    $file = ht_visitors_file();
    $dir = dirname($file);
    if (!is_dir($dir)) {
        @mkdir($dir, 0755, true);
    }
    $json = json_encode($data, JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES);
    if (!is_string($json)) {
        $json = '{}';
    }
    @file_put_contents($file, $json, LOCK_EX);
}

/** The current visitor's id — created (and cookie set) on first use. */
function visitor_id(): string
{
    static $id = null;
    if ($id !== null) {
        return $id;
    }
    ht_device_id();
    $cookie = (string) ($_COOKIE[HT_VISITOR_COOKIE] ?? '');
    if (preg_match('~^[a-f0-9]{32}$~', $cookie) === 1) {
        $id = $cookie;
        return $id;
    }
    $id = bin2hex(random_bytes(16));
    if (!headers_sent()) {
        setcookie(HT_VISITOR_COOKIE, $id, [
            'expires' => time() + 86400 * 365,
            'path' => '/',
            'secure' => !empty($_SERVER['HTTPS']) && $_SERVER['HTTPS'] !== 'off',
            'httponly' => true,
            'samesite' => 'Lax',
        ]);
    }
    $_COOKIE[HT_VISITOR_COOKIE] = $id;
    return $id;
}

function visitor_default_record(): array
{
    return ['created' => time(), 'free_used' => false, 'credits' => 0, 'paid_sessions' => [], 'pending_sessions' => [], 'credit_lots' => []];
}

function visitor_record(): array
{
    $all = ht_visitors_load();
    $rec = $all[visitor_id()] ?? visitor_default_record();
    return array_merge(visitor_default_record(), is_array($rec) ? $rec : []);
}

/** Read-modify-write a visitor's record under a file lock. */
function visitor_update(callable $fn): mixed
{
    $file = ht_visitors_file();
    $dir = dirname($file);
    if (!is_dir($dir)) {
        @mkdir($dir, 0755, true);
    }
    $fp = @fopen($file, 'c+');
    if ($fp === false) {
        return null;
    }
    flock($fp, LOCK_EX);
    $raw = stream_get_contents($fp);
    $all = json_decode((string) $raw, true);
    if (!is_array($all)) {
        $all = [];
    }
    $vid = visitor_id();
    $rec = array_merge(visitor_default_record(), is_array($all[$vid] ?? null) ? $all[$vid] : []);
    $rec['last_seen'] = time();
    $result = $fn($rec);
    $all[$vid] = $rec;
    ftruncate($fp, 0);
    rewind($fp);
    fwrite($fp, (string) json_encode($all, JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES));
    fflush($fp);
    flock($fp, LOCK_UN);
    fclose($fp);
    return $result;
}

/** Add credits to a specific visitor id (used when an admin approves a manual payment). */
function visitor_add_credits_for(string $visitorId, int $credits, string $purchaseId = '', string $provider = 'manual'): bool
{
    if ($credits <= 0 || !preg_match('~^[a-f0-9]{32}$~', $visitorId)) {
        return false;
    }
    $file = ht_visitors_file();
    $dir = dirname($file);
    if (!is_dir($dir)) {
        @mkdir($dir, 0755, true);
    }
    $fp = @fopen($file, 'c+');
    if ($fp === false) {
        return false;
    }
    flock($fp, LOCK_EX);
    $all = json_decode((string) stream_get_contents($fp), true);
    if (!is_array($all)) {
        $all = [];
    }
    $rec = array_merge(visitor_default_record(), is_array($all[$visitorId] ?? null) ? $all[$visitorId] : []);
    $rec['credits'] = (int) ($rec['credits'] ?? 0) + $credits;
    if ($purchaseId !== '') {
        $lots = is_array($rec['credit_lots'] ?? null) ? $rec['credit_lots'] : [];
        $lots[] = ['id' => $purchaseId, 'provider' => $provider, 'remaining' => $credits];
        $rec['credit_lots'] = array_slice($lots, -100);
    }
    $rec['last_seen'] = time();
    $all[$visitorId] = $rec;
    ftruncate($fp, 0);
    rewind($fp);
    fwrite($fp, (string) json_encode($all, JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES));
    fflush($fp);
    flock($fp, LOCK_UN);
    fclose($fp);
    return true;
}

/** Unlimited if a logged-in admin (and the admin password is configured). */
function visitor_is_admin(): bool
{
    return admin_enabled() && admin_authed();
}

/** Summary for the UI / API. */
function visitor_summary(): array
{
    if (visitor_is_admin()) {
        return ['unlimited' => true, 'free' => false, 'credits' => 0, 'remaining' => -1];
    }
    $rec = visitor_record();
    $free = empty($rec['free_used']) && !ht_free_claim_used();
    $credits = max(0, (int) ($rec['credits'] ?? 0));
    return ['unlimited' => false, 'free' => $free, 'credits' => $credits, 'remaining' => ($free ? HT_FREE_GOES : 0) + $credits];
}

/** Can this visitor run a scan right now? */
function visitor_may_scan(): bool
{
    if (visitor_is_admin()) {
        return true;
    }
    $s = visitor_summary();
    return $s['remaining'] > 0;
}

/**
 * Consume one go. Returns true if a go was available (and is now spent).
 * Admin scans cost nothing.
 */
function visitor_consume_go(): bool
{
    $GLOBALS['ht_scan_credit_kind'] = 'none';
    $GLOBALS['ht_scan_credit_purchase'] = '';
    if (visitor_is_admin()) {
        $GLOBALS['ht_scan_credit_kind'] = 'admin';
        return true;
    }
    $kind = 'none';
    $before = 0;
    $after = 0;
    $source = '';
    $ok = visitor_update(static function (array &$rec) use (&$kind, &$before, &$after, &$source): bool {
        $before = (int) ($rec['credits'] ?? 0);
        if (empty($rec['free_used'])) {
            if (ht_free_claim_try()) {
                $rec['free_used'] = true;
                $kind = 'free';
                $after = $before;
                return true;
            }
            // This IP/device already claimed its free scan with another cookie.
            $rec['free_used'] = true;
        }
        if ($before > 0) {
            $lots = is_array($rec['credit_lots'] ?? null) ? $rec['credit_lots'] : [];
            $tracked = 0;
            foreach ($lots as $lot) {
                $tracked += max(0, (int) ($lot['remaining'] ?? 0));
            }
            if ($before <= $tracked) {
                foreach ($lots as $li => $lot) {
                    $remaining = (int) ($lot['remaining'] ?? 0);
                    if ($remaining > 0) {
                        $lots[$li]['remaining'] = $remaining - 1;
                        $source = (string) ($lot['id'] ?? '');
                        break;
                    }
                }
                $rec['credit_lots'] = $lots;
            }
            $rec['credits'] = $before - 1;
            $kind = 'paid';
            $after = $before - 1;
            return true;
        }
        return false;
    });
    if ($ok !== true) {
        return false;
    }
    $GLOBALS['ht_scan_credit_kind'] = $kind;
    $GLOBALS['ht_scan_credit_purchase'] = $source;
    if ($kind === 'paid') {
        ht_activity_log('credit.paid_scan_spent', ['visitor' => visitor_id(), 'credits_before' => $before, 'credits_after' => $after, 'purchase_id' => $source]);
    }
    return true;
}

/** Give back a go (e.g. the scan failed before it could run). */
function visitor_refund_go(): void
{
    if (visitor_is_admin()) {
        return;
    }
    $before = 0;
    $after = 0;
    $source = (string) ($GLOBALS['ht_scan_credit_purchase'] ?? '');
    visitor_update(static function (array &$rec) use (&$before, &$after, $source): void {
        $before = (int) ($rec['credits'] ?? 0);
        $rec['credits'] = $before + 1;
        $after = $before + 1;
        if ($source !== '') {
            $lots = is_array($rec['credit_lots'] ?? null) ? $rec['credit_lots'] : [];
            foreach ($lots as $li => $lot) {
                if ((string) ($lot['id'] ?? '') === $source) {
                    $lots[$li]['remaining'] = (int) ($lot['remaining'] ?? 0) + 1;
                    $rec['credit_lots'] = $lots;
                    break;
                }
            }
        }
        if (!empty($rec['free_used'])) {
            // The consumed go was the free one — restore it as a credit instead.
            // (A credit is equivalent, so simply leave free_used as-is.)
        }
    });
    if (($GLOBALS['ht_scan_credit_kind'] ?? '') === 'paid') {
        ht_activity_log('credit.paid_scan_refunded', ['visitor' => visitor_id(), 'credits_before' => $before, 'credits_after' => $after, 'purchase_id' => $source]);
    }
}

/** Add credits for a paid Stripe Checkout session (once only). */
function visitor_credit_session(string $sessionId, ?int $credits = null): bool
{
    return visitor_credit_session_for(visitor_id(), $sessionId, $credits);
}

/** Add credits for a paid Stripe Checkout session to a specific visitor (once only). */
function visitor_credit_session_for(string $visitorId, string $sessionId, ?int $credits = null): bool
{
    $sessionId = trim($sessionId);
    if ($sessionId === '' || !preg_match('~^[a-f0-9]{32}$~', $visitorId)) {
        return false;
    }
    $file = ht_visitors_file();
    $dir = dirname($file);
    if (!is_dir($dir)) {
        @mkdir($dir, 0755, true);
    }
    $fp = @fopen($file, 'c+');
    if ($fp === false) {
        return false;
    }
    flock($fp, LOCK_EX);
    $all = json_decode((string) stream_get_contents($fp), true);
    if (!is_array($all)) {
        $all = [];
    }
    $rec = array_merge(visitor_default_record(), is_array($all[$visitorId] ?? null) ? $all[$visitorId] : []);
    $done = is_array($rec['paid_sessions'] ?? null) ? $rec['paid_sessions'] : [];
    if (in_array($sessionId, $done, true)) {
        flock($fp, LOCK_UN);
        fclose($fp);
        return false;
    }
    $grant = ($credits !== null && $credits > 0) ? $credits : stripe_credits();
    $rec['credits'] = (int) ($rec['credits'] ?? 0) + $grant;
    $lots = is_array($rec['credit_lots'] ?? null) ? $rec['credit_lots'] : [];
    $lots[] = ['id' => $sessionId, 'provider' => 'stripe', 'remaining' => $grant];
    $rec['credit_lots'] = array_slice($lots, -100);
    $done[] = $sessionId;
    $rec['paid_sessions'] = array_slice($done, -50);
    $pending = is_array($rec['pending_sessions'] ?? null) ? $rec['pending_sessions'] : [];
    $rec['pending_sessions'] = array_values(array_filter($pending, static fn ($s) => $s !== $sessionId));
    $rec['last_seen'] = time();
    $all[$visitorId] = $rec;
    ftruncate($fp, 0);
    rewind($fp);
    fwrite($fp, (string) json_encode($all, JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES));
    fflush($fp);
    flock($fp, LOCK_UN);
    fclose($fp);
    return true;
}

function visitor_add_pending_session(string $sessionId): void
{
    if ($sessionId === '') {
        return;
    }
    visitor_update(static function (array &$rec) use ($sessionId): void {
        $pending = is_array($rec['pending_sessions'] ?? null) ? $rec['pending_sessions'] : [];
        if (!in_array($sessionId, $pending, true)) {
            $pending[] = $sessionId;
        }
        $rec['pending_sessions'] = array_slice($pending, -10);
    });
}
