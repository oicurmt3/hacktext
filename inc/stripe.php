<?php
declare(strict_types=1);

/**
 * Minimal Stripe Checkout integration (plain curl, no SDK).
 * The secret key comes from config (env -> config.local.php).
 */

function stripe_secret_key(): string
{
    return stripe_settings()['secret_key'];
}

function stripe_configured(): bool
{
    return stripe_secret_key() !== '';
}

function stripe_webhook_secret(): string
{
    return trim((string) (stripe_settings()['webhook_secret'] ?? ''));
}

function stripe_webhook_url(): string
{
    return ht_base_url() . '/stripe-webhook.php';
}

/**
 * Verify a Stripe webhook signature header (t=timestamp,v1=signature).
 * Docs: https://docs.stripe.com/webhooks#verify-manually
 */
function stripe_verify_webhook(string $payload, string $signatureHeader, string $secret, ?int $now = null, int $tolerance = 300): bool
{
    if ($secret === '' || $signatureHeader === '') {
        return false;
    }
    $timestamp = '';
    $signatures = [];
    foreach (explode(',', $signatureHeader) as $part) {
        $bits = explode('=', trim($part), 2);
        if (count($bits) !== 2) {
            continue;
        }
        if ($bits[0] === 't') {
            $timestamp = $bits[1];
        } elseif ($bits[0] === 'v1') {
            $signatures[] = $bits[1];
        }
    }
    if (!preg_match('~^\d+$~', $timestamp) || $signatures === []) {
        return false;
    }
    $now = $now ?? time();
    if (abs($now - (int) $timestamp) > $tolerance) {
        return false;
    }
    $expected = hash_hmac('sha256', $timestamp . '.' . $payload, $secret);
    foreach ($signatures as $signature) {
        if (hash_equals($expected, $signature)) {
            return true;
        }
    }
    return false;
}

/**
 * Use the dummy (test) checkout when Stripe is not configured, or when the
 * admin-saved stripe.test_mode is switched on.
 */
function stripe_test_mode(): bool
{
    if (!stripe_configured()) {
        return true;
    }
    return (bool) stripe_settings()['test_mode'];
}

/** Absolute base URL of this app (for Stripe's success/cancel URLs). */
function ht_base_url(): string
{
    $https = !empty($_SERVER['HTTPS']) && $_SERVER['HTTPS'] !== 'off';
    $scheme = $https ? 'https' : 'http';
    $host = (string) ($_SERVER['HTTP_HOST'] ?? 'localhost');
    $dir = rtrim(str_replace('\\', '/', dirname((string) ($_SERVER['SCRIPT_NAME'] ?? '/pay.php'))), '/');
    return $scheme . '://' . $host . $dir;
}

/** A small Stripe API wrapper. Returns the decoded JSON (or ['error'=>...]). */
function stripe_api(string $method, string $path, array $params = []): array
{
    $secret = stripe_secret_key();
    if ($secret === '') {
        ht_activity_log('stripe_api.skipped', ['method' => strtoupper($method), 'path' => $path, 'reason' => 'not_configured']);
        return ['error' => ['message' => 'Stripe is not configured.']];
    }
    $url = 'https://api.stripe.com/v1/' . ltrim($path, '/');
    $ch = curl_init();
    if ($ch === false) {
        return ['error' => ['message' => 'curl unavailable']];
    }
    curl_setopt_array($ch, [
        CURLOPT_URL => $url,
        CURLOPT_RETURNTRANSFER => true,
        CURLOPT_CONNECTTIMEOUT => 10,
        CURLOPT_TIMEOUT => 30,
        CURLOPT_HTTPHEADER => ['Authorization: Bearer ' . $secret],
    ]);
    $ca = (string) cfg('ca_bundle', '');
    if ($ca !== '' && is_file($ca)) {
        curl_setopt($ch, CURLOPT_CAINFO, $ca);
    }
    if (strtoupper($method) === 'GET') {
        if ($params !== []) {
            curl_setopt($ch, CURLOPT_URL, $url . '?' . http_build_query($params));
        }
    } else {
        curl_setopt($ch, CURLOPT_CUSTOMREQUEST, strtoupper($method));
        curl_setopt($ch, CURLOPT_POSTFIELDS, http_build_query($params));
    }
    $raw = curl_exec($ch);
    $errno = curl_errno($ch);
    $err = curl_error($ch);
    $http = (int) curl_getinfo($ch, CURLINFO_HTTP_CODE);
    curl_close($ch);
    if (!is_string($raw) || $raw === '') {
        $message = $errno ? ('Stripe request failed: ' . $err) : 'Stripe returned an empty response.';
        ht_activity_log('stripe_api.result', ['method' => strtoupper($method), 'path' => $path, 'http_status' => $http, 'ok' => false, 'error' => $message]);
        return ['error' => ['message' => $message]];
    }
    $json = json_decode($raw, true);
    if (!is_array($json)) {
        ht_activity_log('stripe_api.result', ['method' => strtoupper($method), 'path' => $path, 'http_status' => $http, 'ok' => false, 'error' => 'Unexpected response from Stripe.']);
        return ['error' => ['message' => 'Unexpected response from Stripe.']];
    }
    $errorMessage = is_array($json['error'] ?? null) ? (string) ($json['error']['message'] ?? '') : '';
    ht_activity_log('stripe_api.result', ['method' => strtoupper($method), 'path' => $path, 'http_status' => $http, 'ok' => $errorMessage === '' && empty($json['error']), 'error' => $errorMessage]);
    return $json;
}

/** Create a Checkout Session for the configured scan pack and return the Stripe response. */
function stripe_create_checkout(string $visitor): array
{
    $base = ht_base_url();
    $priceCents = stripe_price_cents();
    $currency = stripe_currency();
    $credits = stripe_credits();
    ht_activity_log('stripe_create_checkout.call', ['visitor' => $visitor, 'amount_cents' => $priceCents, 'currency' => $currency, 'credits' => $credits]);
    $result = stripe_api('POST', 'checkout/sessions', [
        'mode' => 'payment',
        'success_url' => $base . '/pay.php?session_id={CHECKOUT_SESSION_ID}',
        'cancel_url' => $base . '/index.php',
        'client_reference_id' => $visitor,
        'metadata' => ['visitor' => $visitor, 'price_cents' => (string) $priceCents, 'currency' => $currency, 'credits' => (string) $credits],
        'line_items' => [
            [
                'quantity' => 1,
                'price_data' => [
                    'currency' => $currency,
                    'unit_amount' => $priceCents,
                    'product_data' => ['name' => 'HackText — ' . $credits . ' scans'],
                ],
            ],
        ],
    ]);
    ht_activity_log('stripe_create_checkout.result', ['visitor' => $visitor, 'ok' => empty($result['error']), 'session_id' => (string) ($result['id'] ?? ''), 'url' => (string) ($result['url'] ?? ''), 'status' => (string) ($result['status'] ?? ''), 'payment_status' => (string) ($result['payment_status'] ?? ''), 'amount_total' => (int) ($result['amount_total'] ?? 0), 'currency' => (string) ($result['currency'] ?? ''), 'error' => (string) ($result['error']['message'] ?? '')]);
    return $result;
}

function stripe_get_checkout(string $sessionId): array
{
    ht_activity_log('stripe_get_checkout.call', ['session_id' => $sessionId]);
    $result = stripe_api('GET', 'checkout/sessions/' . rawurlencode($sessionId));
    ht_activity_log('stripe_get_checkout.result', ['session_id' => $sessionId, 'ok' => empty($result['error']), 'status' => (string) ($result['status'] ?? ''), 'payment_status' => (string) ($result['payment_status'] ?? ''), 'amount_total' => (int) ($result['amount_total'] ?? 0), 'currency' => (string) ($result['currency'] ?? ''), 'error' => (string) ($result['error']['message'] ?? '')]);
    return $result;
}

/**
 * What was bought with this Checkout Session? New sessions pin price, currency
 * and credits in metadata; older sessions fall back to current settings.
 */
function stripe_checkout_expectation(array $session): array
{
    $settings = stripe_settings();
    $meta = is_array($session['metadata'] ?? null) ? $session['metadata'] : [];

    $price = (int) $settings['price_cents'];
    if (isset($meta['price_cents']) && preg_match('~^\d+$~', (string) $meta['price_cents']) && (int) $meta['price_cents'] > 0) {
        $price = (int) $meta['price_cents'];
    }

    $credits = (int) $settings['credits'];
    if (isset($meta['credits']) && preg_match('~^\d+$~', (string) $meta['credits']) && (int) $meta['credits'] > 0) {
        $credits = (int) $meta['credits'];
    }

    $currency = strtolower((string) $settings['currency']);
    if (isset($meta['currency']) && preg_match('~^[a-z]{3}$~i', (string) $meta['currency'])) {
        $currency = strtolower((string) $meta['currency']);
    }

    return ['price_cents' => $price, 'currency' => $currency, 'credits' => $credits];
}
