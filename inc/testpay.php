<?php
declare(strict_types=1);

/**
 * Dummy (test) payment flow. Used when Stripe is not configured, or when
 * config stripe.test_mode is true. No money is charged.
 */

function testpay_file(): string
{
    return dirname(__DIR__) . '/data/test_payments.json';
}

function testpay_load(): array
{
    $f = testpay_file();
    if (!is_file($f)) {
        return [];
    }
    $d = json_decode((string) @file_get_contents($f), true);
    return is_array($d) ? $d : [];
}

function testpay_save(array $d): void
{
    $f = testpay_file();
    $dir = dirname($f);
    if (!is_dir($dir)) {
        @mkdir($dir, 0755, true);
    }
    @file_put_contents($f, (string) json_encode($d, JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES), LOCK_EX);
}

function testpay_create(string $visitor): array
{
    $id = 'test_' . bin2hex(random_bytes(8));
    $all = testpay_load();
    $all[$id] = [
        'visitor' => $visitor,
        'amount' => stripe_price_cents(),
        'currency' => stripe_currency(),
        'credits' => stripe_credits(),
        'status' => 'open',
        'ts' => time(),
    ];
    if (count($all) > 500) {
        $all = array_slice($all, -500, null, true);
    }
    testpay_save($all);
    return ['id' => $id, 'url' => 'pay-test.php?session_id=' . urlencode($id)];
}

function testpay_get(string $id): ?array
{
    $all = testpay_load();
    $r = $all[$id] ?? null;
    return is_array($r) ? $r : null;
}

function testpay_set_status(string $id, string $status): bool
{
    $all = testpay_load();
    if (!isset($all[$id]) || !is_array($all[$id])) {
        return false;
    }
    $all[$id]['status'] = $status;
    testpay_save($all);
    return true;
}

/** A Stripe-session-shaped view of a dummy payment, for pay.php's verification. */
function testpay_session_view(array $rec): array
{
    return [
        'id' => 'test',
        'payment_status' => ($rec['status'] ?? '') === 'paid' ? 'paid' : 'unpaid',
        'metadata' => ['visitor' => (string) ($rec['visitor'] ?? ''), 'price_cents' => (string) ($rec['amount'] ?? ''), 'currency' => (string) ($rec['currency'] ?? ''), 'credits' => (string) ($rec['credits'] ?? '')],
        'client_reference_id' => (string) ($rec['visitor'] ?? ''),
        'amount_total' => (int) ($rec['amount'] ?? 0),
        'currency' => (string) ($rec['currency'] ?? ''),
    ];
}

/** Look up either a real Stripe Checkout session or a dummy test session. */
function payment_lookup_session(string $sid): array
{
    if (stripe_test_mode() && str_starts_with($sid, 'test_')) {
        $rec = testpay_get($sid);
        if ($rec === null) {
            return ['error' => ['message' => 'Unknown test payment.']];
        }
        return testpay_session_view($rec);
    }
    return stripe_get_checkout($sid);
}
