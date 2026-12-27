<?php
declare(strict_types=1);

/**
 * Hidden admin page. Not linked from the public site.
 * Logging in here makes scans from this browser unlimited.
 */

require __DIR__ . '/inc/bootstrap.php';
require __DIR__ . '/inc/ratelimit.php';
require __DIR__ . '/inc/history.php';

header('X-Robots-Tag: noindex, nofollow');

if (isset($_GET['logout'])) {
    $_SESSION = [];
    if (session_status() === PHP_SESSION_ACTIVE) {
        session_destroy();
    }
    header('Location: admin.php');
    exit;
}

$ip = client_ip();
$error = '';

if (($_SERVER['REQUEST_METHOD'] ?? '') === 'POST') {
    if (!admin_enabled()) {
        $error = 'No admin password is configured (set ADMIN_PASSWORD).';
    } elseif (login_locked_out($ip)) {
        $error = 'Too many failed attempts. Try again in ' . (int) cfg('login_lockout_minutes', 15) . ' minutes.';
    } elseif (!csrf_verify(post_string('csrf', 128))) {
        $error = 'Your session expired. Refresh the page and try again.';
    } elseif (admin_login(post_string('password', 256))) {
        login_reset($ip);
        header('Location: admin.php');
        exit;
    } else {
        login_record_failure($ip);
        $error = 'Wrong password.';
    }
}

if (!admin_authed()) {
    render_head('Admin');
    ?>
    <section class="login">
        <h1>Admin</h1>
        <p>Enter the admin password to manage HackText.</p>
        <form method="post" action="admin.php" class="scan-form">
            <input type="hidden" name="csrf" value="<?= e(csrf_token()) ?>">
            <?php if ($error !== ''): ?><p class="error-inline" role="alert"><?= e($error) ?></p><?php endif; ?>
            <div class="field">
                <label for="password">Password</label>
                <input type="password" id="password" name="password" required autofocus autocomplete="current-password">
            </div>
            <button type="submit" class="primary">Log in</button>
        </form>
    </section>
    <?php
    render_foot();
    exit;
}

$all = ht_visitors_load();
$archivedScans = count(history_load());
$visitorCount = count($all);
$freeUsed = 0;
$totalCredits = 0;
$withCredits = 0;
foreach ($all as $rec) {
    if (!empty($rec['free_used'])) {
        $freeUsed++;
    }
    $c = (int) ($rec['credits'] ?? 0);
    $totalCredits += $c;
    if ($c > 0) {
        $withCredits++;
    }
}
render_head('Admin');
?>
<section class="help">
    <h1>Admin</h1>
    <p><strong>You are logged in as admin.</strong> Scans from this browser are unlimited.</p>

    <h2>Usage</h2>
    <ul>
        <li>Visitors recorded: <?= (int) $visitorCount ?></li>
        <li>Free scans used: <?= (int) $freeUsed ?></li>
        <li>Visitors with credits: <?= (int) $withCredits ?></li>
        <li>Total credits outstanding: <?= (int) $totalCredits ?></li>
        <li>Archived scans (all): <?= (int) $archivedScans ?></li>
    </ul>

    <p>
        <a href="scans.php">All scans</a> ·
        <a href="errors.php">Errors &amp; notices</a> ·
        <a href="insights.php">Insights</a> ·
        <a href="payments.php">Payments</a> ·
        <a href="activity-log.php">Activity log</a> ·
        <a href="index.php">Scanner</a> ·
        <a href="admin.php?logout=1">Log out</a>
    </p>
</section>
<?php render_foot(); ?>
