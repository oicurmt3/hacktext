<?php
declare(strict_types=1);

require __DIR__ . '/inc/bootstrap.php';

if (isset($_GET['logout'])) {
    $_SESSION = [];
    if (session_status() === PHP_SESSION_ACTIVE) {
        session_destroy();
    }
    header('Location: login.php');
    exit;
}

$error = '';
if (($_SERVER['REQUEST_METHOD'] ?? '') === 'POST') {
    if (admin_login(post_string('password', 256))) {
        header('Location: index.php');
        exit;
    }
    $error = 'Wrong password.';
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
        <?php if ($error !== ''): ?><p class="error-inline" role="alert"><?= e($error) ?></p><?php endif; ?>
        <div class="field">
            <label for="password">Password</label>
            <input type="password" id="password" name="password" required autofocus autocomplete="current-password">
        </div>
        <button type="submit" class="primary">Log in</button>
    </form>
</section>
<?php render_foot(); ?>
