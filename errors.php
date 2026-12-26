<?php
declare(strict_types=1);

require __DIR__ . '/inc/bootstrap.php';

require_admin();

if (($_SERVER['REQUEST_METHOD'] ?? '') === 'POST' && post_string('action', 20) === 'clear') {
    ht_error_clear();
    header('Location: errors.php');
    exit;
}

$errors = array_reverse(ht_error_recent(200));
render_head('Errors & notices');
?>
<section class="help">
    <h1>Errors &amp; notices</h1>
    <p class="hint">Recent errors recorded by HackText — failed scans, invalid snapshots, PHP warnings and browser
        (JavaScript) errors. Newest first. The log lives in a protected file on the server (last 500 entries kept).</p>

    <?php if ($errors === []): ?>
        <p class="empty">No errors recorded.</p>
    <?php else: ?>
        <form method="post" class="error-toolbar">
            <button type="submit" name="action" value="clear" class="secondary">Clear error log</button>
        </form>
        <ul class="error-log">
            <?php foreach ($errors as $err): ?>
                <li class="error-entry">
                    <div class="error-meta">
                        <span class="badge sev-info"><?= e((string) ($err['source'] ?? 'error')) ?></span>
                        <time datetime="<?= e(date('c', (int) ($err['ts'] ?? 0))) ?>"><?= e(date('j M Y, H:i:s', (int) ($err['ts'] ?? 0))) ?></time>
                    </div>
                    <p class="error-message"><?= e((string) ($err['message'] ?? '')) ?></p>
                    <?php if (!empty($err['context']) && is_array($err['context'])): ?>
                        <p class="hint error-context">
                            <?php foreach ($err['context'] as $k => $v): ?><span><?= e((string) $k) ?>: <?= e((string) $v) ?></span><?php endforeach; ?>
                        </p>
                    <?php endif; ?>
                </li>
            <?php endforeach; ?>
        </ul>
    <?php endif; ?>
</section>
<?php render_foot(); ?>
