<?php
declare(strict_types=1);

/**
 * Admin-only view of one archived scan.
 */

require __DIR__ . '/inc/bootstrap.php';
require __DIR__ . '/inc/history.php';

require_admin();

$id = (string) ($_GET['id'] ?? '');
$entry = null;
foreach (history_load() as $e) {
    if ((string) ($e['id'] ?? '') === $id) {
        $entry = $e;
        break;
    }
}

if ($entry === null) {
    http_response_code(404);
    render_head('Scan not found');
    ?>
    <section class="help">
        <h1>Scan not found</h1>
        <p><a href="scans.php">All scans</a></p>
    </section>
    <?php
    render_foot();
    exit;
}

function sv_sev_label(string $sev): string
{
    return ['high' => 'High', 'medium' => 'Medium', 'low' => 'Low', 'info' => 'Info', 'ok' => 'Pass'][$sev] ?? $sev;
}

function sv_finding_text(array $f): string
{
    $sev = (string) ($f['severity'] ?? 'info');
    $lines = ['[' . sv_sev_label($sev) . '] ' . (string) ($f['title'] ?? '')];
    if (!empty($f['detail'])) $lines[] = (string) $f['detail'];
    if (!empty($f['caveat'])) $lines[] = 'Could be a false positive: ' . (string) $f['caveat'];
    if (!empty($f['fix'])) $lines[] = 'Fix: ' . (string) $f['fix'];
    return implode("\n", $lines);
}

function sv_finding(array $f): void
{
    $sev = (string) ($f['severity'] ?? 'info');
    ?>
    <li class="finding sev-<?= e($sev) ?>">
        <div class="f-head">
            <span class="badge sev-<?= e($sev) ?>"><?= e(sv_sev_label($sev)) ?></span>
            <span><?= e((string) ($f['title'] ?? '')) ?></span>
            <button type="button" class="finding-copy" data-copy="<?= e(sv_finding_text($f)) ?>" title="Copy this finding" aria-label="Copy finding: <?= e((string) ($f['title'] ?? '')) ?>"><svg viewBox="0 0 24 24" width="14" height="14" aria-hidden="true" focusable="false"><rect x="9" y="9" width="11" height="13" rx="2" fill="none" stroke="currentColor" stroke-width="2"/><path d="M5 15H4a2 2 0 0 1-2-2V4a2 2 0 0 1 2-2h9a2 2 0 0 1 2 2v1" fill="none" stroke="currentColor" stroke-width="2"/></svg></button>
            <button type="button" class="finding-share" data-copy="<?= e(sv_finding_text($f)) ?>" title="Share this finding" aria-label="Share finding: <?= e((string) ($f['title'] ?? '')) ?>"><svg viewBox="0 0 24 24" width="14" height="14" aria-hidden="true" focusable="false"><path d="M12 3v12" fill="none" stroke="currentColor" stroke-width="2"/><path d="M7 8l5-5 5 5" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"/><path d="M5 14v5a2 2 0 0 0 2 2h10a2 2 0 0 0 2-2v-5" fill="none" stroke="currentColor" stroke-width="2"/></svg></button>
        </div>
        <?php if (!empty($f['detail'])): ?><div class="f-detail"><?= e((string) $f['detail']) ?></div><?php endif; ?>
        <?php if (!empty($f['caveat'])): ?><div class="f-caveat"><strong>Could be a false positive: </strong><?= e((string) $f['caveat']) ?></div><?php endif; ?>
        <?php if (!empty($f['fix'])): ?><div class="f-fix"><strong>Fix: </strong><?= e((string) $f['fix']) ?></div><?php endif; ?>
    </li>
    <?php
}

function sv_points(array $group): int
{
    $weights = ['high' => 15, 'medium' => 8, 'low' => 3, 'info' => 1];
    $lost = 0;
    foreach (($group['findings'] ?? []) as $f) {
        if (is_array($f)) {
            $lost += $weights[(string) ($f['severity'] ?? '')] ?? 0;
        }
    }
    return $lost;
}

function sv_groups(array $groups): void
{
    foreach ($groups as $g) {
        ?>
        <h2><?= e((string) ($g['title'] ?? '')) ?> <span class="group-count"><?= sv_points($g) ?> pts</span></h2>
        <ul class="findings">
            <?php foreach (($g['findings'] ?? []) as $f) {
                if (is_array($f)) {
                    sv_finding($f);
                }
            } ?>
        </ul>
        <?php
    }
}

function sv_discovery(array $discovery): void
{
    $subs = is_array($discovery['subdomains'] ?? null) ? $discovery['subdomains'] : [];
    $pages = is_array($discovery['pages'] ?? null) ? $discovery['pages'] : [];
    if ($subs === [] && $pages === [] && empty($discovery['subdomains_error']) && empty($discovery['pages_error'])) {
        return;
    }
    ?>
    <section class="discovery">
        <h2>Site discovery</h2>
        <p class="hint">Found from public Certificate Transparency logs, a small DNS probe list and same-site links. Informational only — not counted in the security score.</p>
        <?php if ($subs !== []): ?>
            <h3>Subdomains (<?= count($subs) ?><?= !empty($discovery['subdomains_truncated']) ? '+' : '' ?>)</h3>
            <ul class="discovery-list">
                <?php foreach ($subs as $name): ?><li><?= e((string) $name) ?></li><?php endforeach; ?>
            </ul>
        <?php elseif (!empty($discovery['subdomains_error'])): ?>
            <p class="hint">Subdomain lookup: <?= e((string) $discovery['subdomains_error']) ?></p>
        <?php endif; ?>
        <?php if ($pages !== []): ?>
            <h3><?= ($discovery['pages_source'] ?? 'live') === 'browser' ? 'Pages captured in your browser' : 'Pages crawled' ?> (<?= count($pages) ?>)</h3>
            <?php if (($discovery['pages_source'] ?? 'live') === 'browser'): ?>
                <p class="hint">Linked pages were fetched by your browser using your current session. Only URL, title, status and depth are stored.</p>
            <?php endif; ?>
            <ul class="discovery-pages">
                <?php foreach ($pages as $page): if (!is_array($page)) { continue; } ?>
                    <li><code><?= e((string) ($page['url'] ?? '')) ?></code><?php if (!empty($page['title'])): ?> — <?= e((string) $page['title']) ?><?php endif; ?><?php if (!empty($page['status'])): ?> (HTTP <?= (int) $page['status'] ?>)<?php endif; ?></li>
                <?php endforeach; ?>
            </ul>
        <?php elseif (!empty($discovery['pages_error'])): ?>
            <p class="hint">Crawl: <?= e((string) $discovery['pages_error']) ?></p>
        <?php endif; ?>
        <?php if (!empty($discovery['pages_blocked'])): $blocked = (int) $discovery['pages_blocked']; $blockedBy = (string) ($discovery['pages_blocked_provider'] ?? 'Bot protection'); ?>
            <p class="hint"><?= e($blockedBy) ?> blocked <?= $blocked ?> linked page<?= $blocked === 1 ? '' : 's' ?> while crawling; <?= $blocked === 1 ? 'it is' : 'they are' ?> not listed above. The submitted page is still analysed. For a protected site, use browser capture or allowlist the scanner IP.</p>
        <?php endif; ?>
        <?php if (!empty($discovery['subdomains_truncated']) || !empty($discovery['pages_truncated'])): ?>
            <p class="hint">Discovery stopped at its item/time limit.</p>
        <?php endif; ?>
    </section>
    <?php
}

$counts = is_array($entry['counts'] ?? null) ? $entry['counts'] : [];
$target = is_array($entry['target'] ?? null) ? $entry['target'] : [];
$ts = (int) ($entry['ts'] ?? 0);

render_head('Scan — ' . (string) ($target['url'] ?? 'report'));
?>
<section class="help">
    <p><a href="scans.php">← All scans</a></p>
    <h1>Scan report</h1>
    <p class="hint"><?= e(date('j M Y, H:i', $ts)) ?> · <?= !empty($entry['snapshot']) ? 'Snapshot' : 'Live scan' ?> · score <?= (int) ($entry['score'] ?? 0) ?>/100 (grade <?= e((string) ($entry['grade'] ?? '')) ?>)</p>
    <p><strong><?= e((string) ($target['url'] ?? '')) ?></strong>
        <?php if (!empty($target['final_url']) && $target['final_url'] !== ($target['url'] ?? '')): ?>
            → <?= e((string) $target['final_url']) ?>
        <?php endif; ?>
        <?php if (!empty($target['status'])): ?> · HTTP <?= (int) $target['status'] ?><?php endif; ?>
    </p>
    <p class="hint">Findings: <?= (int) ($counts['high'] ?? 0) ?> high · <?= (int) ($counts['medium'] ?? 0) ?> medium · <?= (int) ($counts['low'] ?? 0) ?> low · <?= (int) ($counts['info'] ?? 0) ?> info</p>
    <div class="scan-actions">
        <button type="button" class="secondary" id="copy-button">Copy report</button>
        <button type="button" class="secondary" id="pdf-button">Export PDF</button>
        <button type="button" class="secondary" id="share-button" title="Share this report with a question that asks for verification">Share</button>
    </div>
    <div id="scan-chart-mount"></div>
    <?php if (!empty($entry['meta']['note'])): ?>
        <p class="note"><?= e((string) $entry['meta']['note']) ?></p>
    <?php endif; ?>

    <?php sv_groups(is_array($entry['groups'] ?? null) ? $entry['groups'] : []); ?>

    <?php if (is_array($entry['discovery'] ?? null)) { sv_discovery($entry['discovery']); } ?>

    <?php if (!empty($entry['quality']['groups'])): ?>
        <h2>Site quality — <?= (int) ($entry['quality']['score'] ?? 0) ?>/100 (grade <?= e((string) ($entry['quality']['grade'] ?? '')) ?>)</h2>
        <?php sv_groups($entry['quality']['groups']); ?>
    <?php endif; ?>

    <?php $ai = $entry['ai'] ?? null; if (is_array($ai) && !empty($ai['enabled'])): ?>
        <h2>AI analysis</h2>
        <?php if (!empty($ai['ok'])): ?>
            <?php if (!empty($ai['summary'])): ?><p class="ai-summary"><?= e((string) $ai['summary']) ?></p><?php endif; ?>
            <?php foreach (['Security risks' => 'security', 'Privacy risks' => 'privacy'] as $label => $key): ?>
                <?php if (!empty($ai[$key])): ?>
                    <h3><?= e($label) ?></h3>
                    <ul class="findings">
                        <?php foreach ($ai[$key] as $r) {
                            if (is_array($r)) {
                                sv_finding($r);
                            }
                        } ?>
                    </ul>
                <?php endif; ?>
            <?php endforeach; ?>
            <?php if (!empty($ai['recommendations'])): ?>
                <h3>Recommendations</h3>
                <ul class="reco">
                    <?php foreach ($ai['recommendations'] as $r): ?><li><?= e((string) $r) ?></li><?php endforeach; ?>
                </ul>
            <?php endif; ?>
        <?php elseif (!empty($ai['error'])): ?>
            <p class="ai-warn"><?= e((string) $ai['error']) ?></p>
        <?php endif; ?>
    <?php endif; ?>

    <details>
        <summary>Raw archive entry (JSON)</summary>
        <pre class="mono"><?= e((string) json_encode($entry, JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE | JSON_INVALID_UTF8_SUBSTITUTE)) ?></pre>
    </details>

    <p><a href="scans.php">All scans</a></p>
</section>
<script type="application/json" id="scan-report-data"><?= (string) json_encode($entry, JSON_HEX_TAG | JSON_HEX_AMP | JSON_HEX_APOS | JSON_HEX_QUOT | JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE | JSON_INVALID_UTF8_SUBSTITUTE) ?></script>
<script src="<?= e(asset('vendor/chart.umd.min.js')) ?>" defer></script>
<script src="<?= e(asset('report-charts.js')) ?>" defer></script>
<?php $GLOBALS['page_script'] = 'scan-view.js'; ?>
<?php render_foot(); ?>
