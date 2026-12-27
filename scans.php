<?php
declare(strict_types=1);

/**
 * Admin-only list of every archived scan (newest first).
 */

require __DIR__ . '/inc/bootstrap.php';
require __DIR__ . '/inc/history.php';

require_admin();

$entries = history_load();

render_head('All scans');
?>
<section class="help">
    <h1>All scans</h1>
    <p class="hint">The server archive of every scan — admin only. Newest first. Showing <?= count($entries) ?> scan<?= count($entries) === 1 ? '' : 's' ?> (latest 500 kept).</p>

    <?php if ($entries === []): ?>
        <p class="empty">No scans archived yet.</p>
    <?php else: ?>
        <div class="history-toolbar">
            <button id="scan-export-selected" type="button" class="secondary">Export selected (PDF)</button>
        </div>
        <div class="table-wrap">
        <table class="scan-table">
            <thead>
            <tr><th><input type="checkbox" id="scan-select-all" aria-label="Select all scans"></th><th>When</th><th>Target</th><th>Score</th><th>Findings</th><th>Type</th><th></th></tr>
            </thead>
            <tbody>
            <?php foreach ($entries as $e): ?>
                <?php
                $id = (string) ($e['id'] ?? '');
                $url = (string) ($e['target']['url'] ?? '');
                $ts = (int) ($e['ts'] ?? 0);
                $c = is_array($e['counts'] ?? null) ? $e['counts'] : [];
                ?>
                <tr>
                    <td><input type="checkbox" class="scan-check" value="<?= e($id) ?>" aria-label="Select this scan"></td>
                    <td><time datetime="<?= e(date('c', $ts)) ?>"><?= e(date('j M Y H:i', $ts)) ?></time></td>
                    <td class="scan-url"><a href="scan-view.php?id=<?= e(rawurlencode($id)) ?>"><?= e($url !== '' ? $url : '(unknown)') ?></a></td>
                    <td><?= (int) ($e['score'] ?? 0) ?> (<?= e((string) ($e['grade'] ?? '')) ?>)</td>
                    <td>H<?= (int) ($c['high'] ?? 0) ?> · M<?= (int) ($c['medium'] ?? 0) ?> · L<?= (int) ($c['low'] ?? 0) ?> · I<?= (int) ($c['info'] ?? 0) ?></td>
                    <td><?= !empty($e['snapshot']) ? 'Snapshot' : 'Live' ?></td>
                    <td><a href="scan-view.php?id=<?= e(rawurlencode($id)) ?>">View</a></td>
                </tr>
            <?php endforeach; ?>
            </tbody>
        </table>
        </div>
    <?php endif; ?>

    <p><a href="admin.php">Back to admin</a> · <a href="insights.php">Insights</a></p>
</section>
<?php $GLOBALS['page_script'] = 'scans.js'; ?>
<?php render_foot(); ?>
