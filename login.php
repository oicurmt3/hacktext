<?php
declare(strict_types=1);

require __DIR__ . '/inc/bootstrap.php';
require __DIR__ . '/inc/ratelimit.php';

if (isset($_GET['logout'])) {
    $_SESSION = [];
    if (session_status() === PHP_SESSION_ACTIVE) {
        session_destroy();
    }
    header('Location: login.php');
    exit;
}

$ip = client_ip();
$error = '';
if (($_SERVER['REQUEST_METHOD'] ?? '') === 'POST') {
    if (login_locked_out($ip)) {
        $error = 'Too many failed attempts. Try again in ' . (int) cfg('login_lockout_minutes', 15) . ' minutes.';
    } elseif (!csrf_verify(post_string('csrf', 128))) {
        $error = 'Your session expired. Refresh the page and try again.';
    } elseif (admin_login(post_string('password', 256))) {
        login_reset($ip);
        header('Location: index.php');
        exit;
    } else {
        login_record_failure($ip);
        $error = 'Wrong password.';
    }
} elseif (admin_authed()) {
    header('Location: index.php');
    exit;
}

render_head('Log in');
?>
<section class="login">
    <h1>Log in</h1>
    <p>This scanner is private. Enter the admin password to continue.</p>
    <form method="post" action="login.php" class="scan-form">
        <input type="hidden" name="csrf" value="<?= e(csrf_token()) ?>">
        <?php if ($error !== ''): ?><p class="error-inline" role="alert"><?= e($error) ?></p><?php endif; ?>
        <div class="field">
            <label for="password">Password</label>
            <input type="password" id="password" name="password" required autofocus autocomplete="current-password">
        </div>
        <button type="submit" class="primary">Log in</button>
    </form>
</section>
<?php render_foot(); ?>
