<?php
declare(strict_types=1);

/**
 * Admin-editable settings, stored in a protected data/settings.json.
 * These override the defaults in inc/config.php.
 */

function app_settings_file(): string
{
    return dirname(__DIR__) . '/data/settings.json';
}

function app_settings_load(): array
{
    $file = app_settings_file();
    if (!is_file($file)) {
        return [];
    }
    $data = json_decode((string) @file_get_contents($file), true);
    return is_array($data) ? $data : [];
}

function app_settings_save(array $settings): bool
{
    $file = app_settings_file();
    $dir = dirname($file);
    if (!is_dir($dir)) {
        @mkdir($dir, 0755, true);
    }
    $json = json_encode($settings, JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE);
    if (!is_string($json)) {
        return false;
    }
    $ok = @file_put_contents($file, $json, LOCK_EX);
    if ($ok !== false) {
        @chmod($file, 0600);
    }
    return $ok !== false;
}

/** Effective Stripe settings: config.php defaults, config.local.php, then admin-saved data. */
function stripe_settings(): array
{
    $base = cfg('stripe', []);
    if (!is_array($base)) {
        $base = [];
    }
    $all = app_settings_load();
    $saved = $all['stripe'] ?? [];
    if (!is_array($saved)) {
        $saved = [];
    }
    $s = array_merge($base, $saved);

    $currency = strtolower((string) ($s['currency'] ?? 'aud'));
    if (!preg_match('~^[a-z]{3}$~', $currency)) {
        $currency = 'aud';
    }

    return [
        'secret_key' => trim((string) ($s['secret_key'] ?? '')),
        'publishable_key' => trim((string) ($s['publishable_key'] ?? '')),
        'webhook_secret' => trim((string) ($s['webhook_secret'] ?? '')),
        'test_mode' => !empty($s['test_mode']),
        'price_cents' => max(1, (int) ($s['price_cents'] ?? 1000)),
        'currency' => $currency,
        'credits' => max(1, (int) ($s['credits'] ?? 10)),
    ];
}

function stripe_credits(): int
{
    return stripe_settings()['credits'];
}

function stripe_price_cents(): int
{
    return stripe_settings()['price_cents'];
}

function stripe_currency(): string
{
    return stripe_settings()['currency'];
}

/** e.g. "$10 AUD" or "$12.50 AUD". */
function stripe_price_label(): string
{
    $s = stripe_settings();
    $amount = number_format($s['price_cents'] / 100, 2, '.', '');
    $amount = preg_replace('~\.00$~', '', $amount) ?? $amount;
    return '$' . $amount . ' ' . strtoupper($s['currency']);
}
