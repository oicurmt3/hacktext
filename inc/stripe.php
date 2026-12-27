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
    curl_close($ch);
    if (!is_string($raw) || $raw === '') {
        return ['error' => ['message' => $errno ? ('Stripe request failed: ' . $err) : 'Stripe returned an empty response.']];
    }
    $json = json_decode($raw, true);
    return is_array($json) ? $json : ['error' => ['message' => 'Unexpected response from Stripe.']];
}

/** Create a Checkout Session for the configured scan pack and return the Stripe response. */
function stripe_create_checkout(string $visitor): array
{
    $base = ht_base_url();
    return stripe_api('POST', 'checkout/sessions', [
        'mode' => 'payment',
        'success_url' => $base . '/pay.php?session_id={CHECKOUT_SESSION_ID}',
        'cancel_url' => $base . '/index.php',
        'client_reference_id' => $visitor,
        'metadata' => ['visitor' => $visitor],
        'line_items' => [
            [
                'quantity' => 1,
                'price_data' => [
                    'currency' => stripe_currency(),
                    'unit_amount' => stripe_price_cents(),
                    'product_data' => ['name' => 'HackText — ' . stripe_credits() . ' scans'],
                ],
            ],
        ],
    ]);
}

function stripe_get_checkout(string $sessionId): array
{
    return stripe_api('GET', 'checkout/sessions/' . rawurlencode($sessionId));
}
