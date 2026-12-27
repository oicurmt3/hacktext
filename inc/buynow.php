<?php
declare(strict_types=1);

/**
 * Manual Buy Now option.
 *
 * The owner puts any hosted checkout/payment link in Admin → Payments (for
 * example a PayPal Buy Now link or a Stripe Payment Link). Clicking Buy Now on
 * the Buy page records a pending claim and sends the visitor to that link; the
 * owner then approves the claim in admin and the visitor gets the scans.
 */

function buynow_settings(): array
{
    $all = app_settings_load();
    $p = $all['buy_now'] ?? [];
    if (!is_array($p)) {
        $p = [];
    }
    return [
        'enabled' => !empty($p['enabled']),
        'url' => trim((string) ($p['url'] ?? '')),
    ];
}

function buynow_ready(): bool
{
    $p = buynow_settings();
    return $p['enabled'] && $p['url'] !== '';
}

function manual_payments_file(): string
{
    return dirname(__DIR__) . '/data/payments.json';
}

function manual_payments_load(): array
{
    $file = manual_payments_file();
    if (!is_file($file)) {
        return [];
    }
    $data = json_decode((string) @file_get_contents($file), true);
    return is_array($data) ? $data : [];
}

function manual_payments_save(array $data): void
{
    $file = manual_payments_file();
    $dir = dirname($file);
    if (!is_dir($dir)) {
        @mkdir($dir, 0755, true);
    }
    @file_put_contents($file, (string) json_encode($data, JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES), LOCK_EX);
}

/** A short, stable internal reference for the admin list. */
function buynow_reference(string $visitor): string
{
    return 'HT-' . strtoupper(substr(hash('sha256', $visitor . '|hacktext-buynow'), 0, 8));
}

function buynow_claim_for_visitor(string $visitor): ?array
{
    foreach (manual_payments_load() as $claim) {
        if (is_array($claim) && ($claim['visitor'] ?? '') === $visitor && ($claim['status'] ?? '') === 'pending') {
            return $claim;
        }
    }
    return null;
}

function buynow_claim_create(string $visitor): array
{
    $existing = buynow_claim_for_visitor($visitor);
    if ($existing !== null) {
        return $existing;
    }
    $all = manual_payments_load();
    $id = 'bn_' . bin2hex(random_bytes(6));
    $claim = [
        'id' => $id,
        'visitor' => $visitor,
        'ref' => buynow_reference($visitor),
        'ts' => time(),
        'amount_cents' => stripe_price_cents(),
        'currency' => stripe_currency(),
        'credits' => stripe_credits(),
        'status' => 'pending',
    ];
    $all[$id] = $claim;
    manual_payments_save($all);
    return $claim;
}

function buynow_claim_approve(string $id): bool
{
    $all = manual_payments_load();
    if (!isset($all[$id]) || ($all[$id]['status'] ?? '') !== 'pending') {
        return false;
    }
    $claim = $all[$id];
    if (!visitor_add_credits_for((string) ($claim['visitor'] ?? ''), (int) ($claim['credits'] ?? 0), 'buynow:' . $id, 'buynow')) {
        return false;
    }
    $all[$id]['status'] = 'approved';
    $all[$id]['approved_ts'] = time();
    manual_payments_save($all);
    ht_activity_log('buynow.claim_approved', ['claim_id' => $id, 'visitor' => (string) ($claim['visitor'] ?? ''), 'ref' => (string) ($claim['ref'] ?? ''), 'credits' => (int) ($claim['credits'] ?? 0), 'amount_cents' => (int) ($claim['amount_cents'] ?? 0), 'currency' => (string) ($claim['currency'] ?? '')]);
    return true;
}

function buynow_claim_dismiss(string $id): bool
{
    $all = manual_payments_load();
    if (!isset($all[$id])) {
        return false;
    }
    unset($all[$id]);
    manual_payments_save($all);
    ht_activity_log('buynow.claim_dismissed', ['claim_id' => $id]);
    return true;
}
