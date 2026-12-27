<?php
declare(strict_types=1);

/**
 * App configuration.
 *
 * Results stay in a private server-side history. The DeepSeek key is read server-side from ~/.dsh/.env
 * and is never printed or sent to the browser.
 */

$envValues = [];
$home = getenv('USERPROFILE') ?: getenv('HOME');
$envFile = $home ? $home . '/.dsh/.env' : '';
if ($envFile !== '' && is_readable($envFile)) {
    foreach (file($envFile, FILE_IGNORE_NEW_LINES) ?: [] as $line) {
        if (preg_match('~^\s*(?:export\s+)?([A-Za-z_][A-Za-z0-9_]*)\s*=\s*(.+?)\s*$~', $line, $m)) {
            $envValues[$m[1]] = trim($m[2], " \t\"'");
        }
    }
}

$deepseekKey = trim((string) (getenv('DEEPSEEK_API_KEY') ?: ($envValues['DEEPSEEK_API_KEY'] ?? '')));
$adminPassword = trim((string) (getenv('ADMIN_PASSWORD') ?: ($envValues['ADMIN_PASSWORD'] ?? '')));

$config = [
    'app_name'    => 'HackText',
    'app_tagline' => 'Security & privacy scanner.',
    'timezone'    => 'Australia/Perth',

    // What this scanner calls itself when it fetches a target.
    'user_agent'  => 'HackText-Security-Scanner/1.0 (authorized security testing)',

    // Optional browser User-Agent (used when the "browser User-Agent" option is ticked).
    'browser_user_agent' => 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/140.0.0.0 Safari/537.36',

    // Fetch limits for the site under test.
    'connect_timeout'     => 8,      // seconds to open a connection
    'timeout'             => 20,     // seconds for a whole request
    'max_redirects'       => 5,
    'max_body_bytes'      => 262144, // 256 KB of page kept for analysis
    'max_file_check_bytes' => 65536, // 64 KB cap for sensitive-file probes
    'request_delay_ms'    => 120,    // pause between active probes (be polite)
    'max_ai_chars'        => 14000,  // how much of the page the AI is shown
    'block_private_ips'   => false,  // when true (live server), refuse private/loopback targets
    'login_max_attempts'  => 5,      // failed logins before lockout
    'login_lockout_minutes' => 15,   // lockout window in minutes
    'admin_idle_minutes'  => 30,     // admin session auto-logout after inactivity
    'free_scan_lock'      => true,   // remember a claimed free scan by hashed IP + device token
    'crawl_max_pages'     => 60,     // same-site pages per scan (including the scanned page)
    'crawl_max_depth'     => 3,      // link depth followed by the same-site crawl
    'crawl_max_queue'     => 500,    // pending links kept while crawling
    'crawl_timeout_seconds' => 120,  // stop crawling after this many seconds

    // Portable Mozilla CA bundle; PHP on Windows often has none, so HTTPS
    // fails without it. Used for both the target scan and the DeepSeek call.
    'ca_bundle'   => __DIR__ . '/cacert.pem',

    // DeepSeek analysis. The key stays on the server.
    'deepseek'    => [
        'api_key'  => $deepseekKey,
        'endpoint' => 'https://api.deepseek.com/chat/completions',
        'model'    => 'deepseek-chat',
        'timeout'  => 60,
    ],

    // Admin login. Empty disables the gate (handy for local dev).
    'admin'       => [
        'password' => $adminPassword,
    ],

    // 3D view is hidden for now (code stays in assets/report-3d.js).
    'show_3d'     => false,

    // Stripe defaults. The admin Payments page saves overrides to data/settings.json.
    'stripe'      => [
        'secret_key' => '',
        'publishable_key' => '',
        'webhook_secret' => '',
        'test_mode' => false,
        'price_cents' => 1000,
        'currency' => 'aud',
        'credits' => 10,
    ],

    // Manual Buy Now button (set a hosted checkout URL in Admin Payments).
    'buy_now'     => [
        'enabled' => false,
        'url' => '',
    ],
];

$local = __DIR__ . '/config.local.php';
if (is_file($local)) {
    $override = require $local;
    if (is_array($override)) {
        $config = array_replace_recursive($config, $override);
    }
}

return $config;
