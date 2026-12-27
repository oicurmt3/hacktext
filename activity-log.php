<?php
declare(strict_types=1);

/**
 * Admin Activity log — inspect and download the full app activity trace.
 */

require __DIR__ . '/inc/bootstrap.php';

require_admin();

header('X-Robots-Tag: noindex, nofollow');

$download = (string) ($_GET['download'] ?? '');
if ($download === 'json' || $download === 'csv') {
    $entries = ht_activity_recent(100000);
    ht_activity_log('admin.activity_log_download', ['format' => $download, 'entries' => count($entries)]);
    $stamp = date('Ymd-His');
    header('Cache-Control: no-store');
    if ($download === 'json') {
        header('Content-Type: application/json; charset=utf-8');
        header('Content-Disposition: attachment; filename="hacktext-activity-' . $stamp . '.json"');
        echo json_encode($entries, JSON_PRETTY_PRINT | JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES | JSON_INVALID_UTF8_SUBSTITUTE);
        exit;
    }
    header('Content-Type: text/csv; charset=utf-8');
    header('Content-Disposition: attachment; filename="hacktext-activity-' . $stamp . '.csv"');
    $out = fopen('php://output', 'w');
    if ($out !== false) {
        fputcsv($out, ['ts', 'time_perth', 'event', 'details_json']);
        foreach ($entries as $entry) {
            $ts = (int) ($entry['ts'] ?? 0);
            $event = (string) ($entry['event'] ?? '');
            $copy = $entry;
            unset($copy['ts'], $copy['event']);
            fputcsv($out, [$ts, date('Y-m-d H:i:s', $ts), $event, json_encode($copy, JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES)]);
        }
        fclose($out);
    }
    exit;
}

$error = '';
if (($_SERVER['REQUEST_METHOD'] ?? '') === 'POST' && post_string('action', 20) === 'clear') {
    if (!csrf_verify(post_string('csrf', 128))) {
        $error = 'Your session expired. Refresh the page and try again.';
    } else {
        $count = count(ht_activity_recent(100000));
        ht_activity_clear();
        ht_activity_log('admin.activity_log_cleared', ['cleared_entries' => $count]);
        header('Location: activity-log.php?cleared=1');
        exit;
    }
}

$q = trim((string) ($_GET['q'] ?? ''));
$entries = array_reverse(ht_activity_recent(2000));
if ($q !== '') {
    $entries = array_values(array_filter($entries, static function (array $entry) use ($q): bool {
        $text = json_encode($entry, JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES);
        return is_string($text) && stripos($text, $q) !== false;
    }));
}
$total = count($entries);
$shown = array_slice($entries, 0, 300);

render_head('Activity log');
?>
<section class="help">
    <h1>Activity log</h1>
    <p class="hint">Payment processing and paid scan credits only — payment clicks and calls, Buy Now claims,
        credits granted, and paid-credit scans (spent/refunded plus the result summary). Free scans are not
        logged. Newest first; the last 10,000 events are kept in a protected server file. Secrets and page
        bodies are not logged.</p>

    <?php if (isset($_GET['cleared'])): ?><p class="notice">Activity log cleared.</p><?php endif; ?>
    <?php if ($error !== ''): ?><p class="error-inline" role="alert"><?= e($error) ?></p><?php endif; ?>

    <form method="get" action="activity-log.php" class="activity-toolbar">
        <label for="activity-q">Filter</label>
        <input type="search" id="activity-q" name="q" value="<?= e($q) ?>" placeholder="visitor id, trace, event, URL…">
        <button type="submit" class="secondary">Filter</button>
        <?php if ($q !== ''): ?><a href="activity-log.php">Reset</a><?php endif; ?>
    </form>

    <div class="activity-toolbar">
        <a href="activity-log.php?download=json">Download JSON</a>
        <a href="activity-log.php?download=csv">Download CSV</a>
        <span class="hint"><?php if ($q !== ''): ?><?= $total ?> match<?= $total === 1 ? '' : 'es' ?>; showing <?= count($shown) ?>.<?php else: ?>Showing latest <?= count($shown) ?> of <?= $total ?> (search covers the newest 2,000).<?php endif; ?></span>
    </div>

    <?php if ($shown === []): ?>
        <p class="empty">No activity recorded.</p>
    <?php else: ?>
        <ul class="error-log">
            <?php foreach ($shown as $entry): ?>
                <?php
                $ts = (int) ($entry['ts'] ?? 0);
                $event = (string) ($entry['event'] ?? '');
                $copy = $entry;
                unset($copy['ts'], $copy['event']);
                $json = json_encode($copy, JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES | JSON_INVALID_UTF8_SUBSTITUTE);
                ?>
                <li class="error-entry">
                    <div class="error-meta">
                        <span class="badge sev-info"><?= e($event) ?></span>
                        <time datetime="<?= e(date('c', $ts)) ?>"><?= e(date('j M Y, H:i:s', $ts)) ?></time>
                        <?php if (!empty($entry['trace'])): ?><span>trace <?= e((string) $entry['trace']) ?></span><?php endif; ?>
                        <?php if (!empty($entry['visitor'])): ?><span>visitor <?= e((string) $entry['visitor']) ?></span><?php endif; ?>
                    </div>
                    <details>
                        <summary>Details</summary>
                        <pre class="activity-json"><?= e((string) $json) ?></pre>
                    </details>
                </li>
            <?php endforeach; ?>
        </ul>
    <?php endif; ?>

    <form method="post" action="activity-log.php" class="error-toolbar">
        <input type="hidden" name="csrf" value="<?= e(csrf_token()) ?>">
        <button type="submit" name="action" value="clear" class="secondary">Clear activity log</button>
    </form>

    <p><a href="admin.php">Back to admin</a></p>
</section>
<?php render_foot(); ?>
