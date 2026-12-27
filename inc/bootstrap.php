<?php
declare(strict_types=1);

/**
 * Shared helpers. Every page includes this file first.
 */

$GLOBALS['app_config'] = require __DIR__ . '/config.php';

require __DIR__ . '/settings.php';
require __DIR__ . '/errors.php';
ht_install_error_tracking();
require __DIR__ . '/activity.php';
require __DIR__ . '/credits.php';

date_default_timezone_set((string) ($GLOBALS['app_config']['timezone'] ?? 'Australia/Perth'));

// Admin login. Session files live in the server temp dir, outside the web root.
if (session_status() === PHP_SESSION_NONE) {
    // The cookie gets an explicit expiry that matches the admin idle timeout.
    $sessionMinutes = max(1, (int) ($GLOBALS['app_config']['admin_idle_minutes'] ?? 30));
    ini_set('session.gc_maxlifetime', (string) ($sessionMinutes * 60));
    session_set_cookie_params([
        'lifetime' => $sessionMinutes * 60,
        'path' => '/',
        'secure' => !empty($_SERVER['HTTPS']) && $_SERVER['HTTPS'] !== 'off',
        'httponly' => true,
        'samesite' => 'Lax',
    ]);
    session_start();
}

/** Read a configuration value. */
function cfg(string $key, mixed $default = null): mixed
{
    return $GLOBALS['app_config'][$key] ?? $default;
}

/** The configured admin password ('' when none is set). */
function admin_password(): string
{
    $admin = cfg('admin', []);
    return trim((string) (is_array($admin) ? ($admin['password'] ?? '') : ''));
}

/** The login gate is active only when a password is configured. */
function admin_enabled(): bool
{
    return admin_password() !== '';
}

/** Is the visitor logged in? */
function admin_authed(): bool
{
    if (!admin_enabled()) {
        return true;
    }
    if (empty($_SESSION['hacktext_authed'])) {
        return false;
    }
    // Auto-log-out an admin session after a period of inactivity.
    $idleMinutes = (int) cfg('admin_idle_minutes', 30);
    $last = (int) ($_SESSION['hacktext_last'] ?? 0);
    if ($idleMinutes > 0 && $last > 0 && time() - $last > $idleMinutes * 60) {
        unset($_SESSION['hacktext_authed'], $_SESSION['hacktext_last']);
        return false;
    }
    $_SESSION['hacktext_last'] = time();
    return true;
}

/** Constant-time password check. */
function admin_attempt(string $password): bool
{
    $expected = admin_password();
    return $expected !== '' && hash_equals($expected, $password);
}

/** Log the visitor in. */
function admin_login(string $password): bool
{
    if (!admin_attempt($password)) {
        return false;
    }
    $_SESSION['hacktext_authed'] = true;
    $_SESSION['hacktext_last'] = time();
    session_regenerate_id(true);
    return true;
}

/** Stop and redirect to the login page (or return 401 JSON) when not authenticated. */
function require_admin(bool $json = false): void
{
    if (admin_authed()) {
        return;
    }
    if ($json) {
        http_response_code(401);
        header('Content-Type: application/json; charset=utf-8');
        echo json_encode(['ok' => false, 'error' => 'Log in first.']);
        exit;
    }
    header('Location: admin.php');
    exit;
}

/** A per-session CSRF token (created on first use). */
function csrf_token(): string
{
    if (empty($_SESSION['csrf'])) {
        $_SESSION['csrf'] = bin2hex(random_bytes(16));
    }
    return (string) $_SESSION['csrf'];
}

/** Constant-time CSRF check. */
function csrf_verify(string $token): bool
{
    $expected = (string) ($_SESSION['csrf'] ?? '');
    return $expected !== '' && $token !== '' && hash_equals($expected, $token);
}

/** Per-request CSP nonce for the inline script. */
function csp_nonce(): string
{
    if (empty($GLOBALS['csp_nonce'])) {
        $GLOBALS['csp_nonce'] = bin2hex(random_bytes(16));
    }
    return (string) $GLOBALS['csp_nonce'];
}

/** Escape a value for HTML. Use this for every printed value. */
function e(?string $value): string
{
    return htmlspecialchars((string) $value, ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8');
}

/** Escape for a JavaScript string literal (used for inline data only). */
function js(string $value): string
{
    return json_encode($value, JSON_HEX_TAG | JSON_HEX_AMP | JSON_HEX_APOS | JSON_HEX_QUOT | JSON_UNESCAPED_UNICODE) ?: '""';
}

/** Number of visible characters in UTF-8. */
function chars(string $text): int
{
    return mb_strlen($text, 'UTF-8');
}

/** Read a string from POST without trusting it. */
function post_string(string $key, int $max = 0): string
{
    $value = $_POST[$key] ?? '';
    if (!is_string($value)) {
        return '';
    }
    if ($max > 0) {
        $value = mb_substr($value, 0, $max, 'UTF-8');
    }
    return $value;
}

/** A cache-busting URL for a file in assets/. */
function asset(string $path): string
{
    $file = dirname(__DIR__) . '/assets/' . $path;
    $version = is_file($file) ? (string) filemtime($file) : '1';
    return 'assets/' . $path . '?v=' . $version;
}

/** Send a JSON response and stop. */
function json_out(mixed $data, int $status = 200): never
{
    http_response_code($status);
    header('Content-Type: application/json; charset=utf-8');
    header('Cache-Control: no-store');
    echo json_encode($data, JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES | JSON_INVALID_UTF8_SUBSTITUTE);
    exit;
}

/** Sticky navigation shown only to a logged-in admin. */
function render_admin_nav(): void
{
    if (!admin_enabled() || !admin_authed()) {
        return;
    }
    $current = basename((string) ($_SERVER['SCRIPT_NAME'] ?? ''));
    $links = [
        'admin.php' => 'Overview',
        'scans.php' => 'All scans',
        'errors.php' => 'Errors',
        'insights.php' => 'Insights',
        'payments.php' => 'Payments',
        'activity-log.php' => 'Activity log',
        'index.php' => 'Scanner',
    ];
    ?>
<nav class="admin-nav" aria-label="Admin">
    <div class="wrap admin-nav-inner">
        <a class="admin-nav-title" href="admin.php">Admin</a>
        <div class="admin-nav-links">
            <?php foreach ($links as $href => $label): ?>
                <a href="<?= e($href) ?>"<?= $current === $href ? ' aria-current="page"' : '' ?>><?= e($label) ?></a>
            <?php endforeach; ?>
            <a href="admin.php?logout=1">Log out</a>
        </div>
    </div>
</nav>
    <?php
}

/** The shared header. */
function render_head(string $title): void
{
    $appName = (string) cfg('app_name', 'HackText');
    $tagline = (string) cfg('app_tagline', '');
    $nonce = csp_nonce();
    header("Content-Security-Policy: default-src 'self'; script-src 'self' 'nonce-{$nonce}'; style-src 'self'; img-src 'self' data:; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'");
    header('Permissions-Policy: camera=(), microphone=(), geolocation=(), payment=(), usb=(), interest-cohort=()');
    header('X-Content-Type-Options: nosniff');
    header('Referrer-Policy: strict-origin-when-cross-origin');
    ?>
<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="color-scheme" content="light dark">
<meta name="theme-color" content="#0f766e">
<meta name="mobile-web-app-capable" content="yes">
<meta name="apple-mobile-web-app-capable" content="yes">
<meta name="apple-mobile-web-app-status-bar-style" content="default">
<meta name="apple-mobile-web-app-title" content="<?= e($appName) ?>">
<title><?= e($title) ?> · <?= e($appName) ?></title>
<meta name="description" content="Security and privacy scanner for sites you own. Checks HTTPS, headers, cookies, exposed files and trackers, with optional AI analysis.">
<link rel="icon" href="data:image/svg+xml,<svg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 100 100'><text y='.9em' font-size='90'>🛡️</text></svg>">
<link rel="stylesheet" href="<?= e(asset('style.css')) ?>">
<script type="importmap" nonce="<?= e($nonce) ?>">
{"imports":{"three":"<?= e('./' . asset('vendor/three/three.module.min.js')) ?>"}}
</script>
<script nonce="<?= e($nonce) ?>">window.HACKTEXT_SHOW_3D = <?= cfg('show_3d', false) ? 'true' : 'false' ?>; window.HACKTEXT_CSRF = <?= js(csrf_token()) ?>;</script>
</head>
<body>
<a class="skip" href="#main">Skip to content</a>
<header class="site-head">
    <div class="wrap head-inner">
        <a class="brand" href="./">
            <span class="brand-mark" aria-hidden="true">🛡️</span>
            <span class="brand-text"><?= e($appName) ?></span>
        </a>
        <p class="brand-tag"><?= e($tagline) ?></p>
    </div>
</header>
<?php render_admin_nav(); ?>
<main id="main" class="wrap">
<?php
}

/** The shared footer. */
function render_foot(): void
{
    ?>
</main>
<footer class="site-foot">
    <div class="wrap foot-inner">
        <p>
            <?= e((string) cfg('app_name')) ?> runs read-only checks and safe
            detection probes (no exploit payloads, no data is taken or stored).
            <a href="help.php">How it scans</a> ·
            <a href="audit.php">Security checklist</a> ·
            <a href="privacy.php">Privacy policy</a>
        </p>
    </div>
</footer>
<script src="<?= e(asset('activity-client.js')) ?>" defer></script>
<script src="<?= e(asset('report-tools.js')) ?>" defer></script>
<script src="<?= e(asset('app.js')) ?>" defer></script>
<?php if (!empty($GLOBALS['page_script'])): ?>
<script src="<?= e(asset((string) $GLOBALS['page_script'])) ?>" defer></script>
<?php endif; ?>
</body>
</html>
<?php
}

if (PHP_SAPI !== 'cli') {
    $GLOBALS['ht_request_started'] = microtime(true);
    ht_activity_log('http.request', [
        'method' => (string) ($_SERVER['REQUEST_METHOD'] ?? 'GET'),
        'script' => basename((string) ($_SERVER['SCRIPT_NAME'] ?? '')),
        'query' => (string) ($_SERVER['QUERY_STRING'] ?? ''),
        'admin' => admin_authed(),
    ]);
    register_shutdown_function(static function (): void {
        $seconds = microtime(true) - (float) ($GLOBALS['ht_request_started'] ?? microtime(true));
        $code = http_response_code();
        ht_activity_log('http.finish', [
            'script' => basename((string) ($_SERVER['SCRIPT_NAME'] ?? '')),
            'status' => is_int($code) ? $code : 0,
            'ms' => (int) round($seconds * 1000),
        ]);
    });
}
