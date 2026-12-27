<?php
declare(strict_types=1);

/**
 * Admin insights: what the archive of all scans says about the rules.
 * Aggregate counts, plus an optional DeepSeek suggestions pass.
 */

require __DIR__ . '/inc/bootstrap.php';
require __DIR__ . '/inc/deepseek.php';
require __DIR__ . '/inc/history.php';

require_admin();

$entries = history_load();
$total = count($entries);
$hosts = [];
$scoreSum = 0;
$scoreN = 0;
$findingCounts = [];
$severityTotals = ['high' => 0, 'medium' => 0, 'low' => 0, 'info' => 0];

foreach ($entries as $e) {
    $u = (string) ($e['target']['url'] ?? ($e['url'] ?? ''));
    $h = parse_url($u, PHP_URL_HOST);
    if (is_string($h) && $h !== '') {
        $hosts[$h] = true;
    }
    if (isset($e['score']) && is_numeric($e['score'])) {
        $scoreSum += (int) $e['score'];
        $scoreN++;
    }
    foreach (($e['groups'] ?? []) as $g) {
        foreach (($g['findings'] ?? []) as $f) {
            $sev = (string) ($f['severity'] ?? '');
            if ($sev === 'ok' || $sev === '') {
                continue;
            }
            $title = (string) ($f['title'] ?? '');
            $key = $sev . '|' . $title;
            if (!isset($findingCounts[$key])) {
                $findingCounts[$key] = ['severity' => $sev, 'title' => $title, 'count' => 0];
            }
            $findingCounts[$key]['count']++;
            if (isset($severityTotals[$sev])) {
                $severityTotals[$sev]++;
            }
        }
    }
}
uasort($findingCounts, static fn (array $a, array $b): int => $b['count'] <=> $a['count']);
$top = array_slice($findingCounts, 0, 25, true);
$avg = $scoreN > 0 ? round($scoreSum / $scoreN, 1) : 0;

$suggestion = '';
$suggestionItems = [];
if (($_SERVER['REQUEST_METHOD'] ?? '') === 'POST' && post_string('action', 30) === 'suggest') {
    if (!deepseek_available()) {
        $suggestion = 'AI is not configured.';
    } else {
        $lines = [];
        $lines[] = 'Archived scans: ' . $total . '; distinct sites: ' . count($hosts) . '; average security score: ' . $avg;
        $lines[] = 'Severity totals: ' . json_encode($severityTotals);
        $lines[] = 'Most common non-OK findings:';
        foreach ($top as $t) {
            $lines[] = '- [' . $t['severity'] . '] ' . $t['title'] . ' x' . $t['count'];
        }
        $lines[] = 'Latest scan summaries:';
        foreach (array_slice($entries, 0, 8) as $e) {
            $u = (string) ($e['target']['url'] ?? ($e['url'] ?? ''));
            $lines[] = '- ' . $u . ' | score ' . ($e['score'] ?? '?') . ' | ' . json_encode($e['counts'] ?? []);
        }
        $system = 'You help maintain a website security and privacy scanner. Based on aggregate finding counts from its archive of scans, suggest whether existing rules should change severity, be refined to avoid false positives, or whether new deterministic checks should be hardcoded. Be concrete and brief. Return a JSON array of objects: {"title": "...", "kind": "new-check|severity|false-positive", "why": "...", "rule": "..."}';
        $chat = deepseek_chat($system, implode("\n", $lines), 2000, 0.3, true);
        if (!empty($chat['ok'])) {
            $raw = (string) ($chat['text'] ?? '');
            $decoded = json_decode($raw, true);
            if (is_array($decoded)) {
                if (isset($decoded['findings']) && is_array($decoded['findings'])) {
                    $decoded = $decoded['findings'];
                }
                if (array_is_list($decoded) && $decoded !== [] && is_array($decoded[0] ?? null)) {
                    $suggestionItems = $decoded;
                } else {
                    $suggestion = $raw;
                }
            } else {
                $suggestion = $raw;
            }
        } else {
            $suggestion = 'AI error: ' . (string) ($chat['error'] ?? 'unknown');
        }
    }
}

render_head('Insights');
?>
<section class="help">
    <h1>Scan insights</h1>
    <p class="hint">Aggregated from the admin archive of every scan (never shown to public visitors). Use it to see which rules fire most and whether the rules should change.</p>

    <ul>
        <li>Archived scans: <strong><?= (int) $total ?></strong></li>
        <li>Distinct sites: <strong><?= (int) count($hosts) ?></strong></li>
        <li>Average security score: <strong><?= e((string) $avg) ?></strong></li>
        <li>Severity totals: high <?= (int) $severityTotals['high'] ?> · medium <?= (int) $severityTotals['medium'] ?> · low <?= (int) $severityTotals['low'] ?> · info <?= (int) $severityTotals['info'] ?></li>
    </ul>

    <h2>Most common findings</h2>
    <?php if ($top === []): ?>
        <p class="empty">No archived findings yet.</p>
    <?php else: ?>
        <table>
            <thead><tr><th>Severity</th><th>Finding</th><th>Count</th></tr></thead>
            <tbody>
            <?php foreach ($top as $t): ?>
                <tr>
                    <td><?= e($t['severity']) ?></td>
                    <td><?= e($t['title']) ?></td>
                    <td><?= (int) $t['count'] ?></td>
                </tr>
            <?php endforeach; ?>
            </tbody>
        </table>
    <?php endif; ?>

    <form method="post" action="insights.php">
        <button type="submit" name="action" value="suggest" class="primary">Ask AI for rule suggestions</button>
    </form>

    <?php if ($suggestionItems !== []): ?>
        <h2>Suggestions <span class="hint">(AI-generated — review against the code before acting)</span></h2>
        <ul class="findings">
            <?php foreach ($suggestionItems as $s): ?>
                <?php
                $kind = ai_scrub_vendor(html_entity_decode((string) ($s['kind'] ?? 'suggestion'), ENT_QUOTES | ENT_HTML5, 'UTF-8'));
                $title = ai_scrub_vendor(html_entity_decode((string) ($s['title'] ?? ''), ENT_QUOTES | ENT_HTML5, 'UTF-8'));
                $why = ai_scrub_vendor(html_entity_decode((string) ($s['why'] ?? ''), ENT_QUOTES | ENT_HTML5, 'UTF-8'));
                $rule = ai_scrub_vendor(html_entity_decode((string) ($s['rule'] ?? ''), ENT_QUOTES | ENT_HTML5, 'UTF-8'));
                ?>
                <li class="finding sev-info">
                    <div class="f-head">
                        <span class="badge sev-info"><?= e($kind) ?></span>
                        <span><?= e($title) ?></span>
                    </div>
                    <?php if ($why !== ''): ?><div class="f-detail"><?= e($why) ?></div><?php endif; ?>
                    <?php if ($rule !== ''): ?><div class="f-fix"><strong>Rule: </strong><?= e($rule) ?></div><?php endif; ?>
                </li>
            <?php endforeach; ?>
        </ul>
    <?php elseif ($suggestion !== ''): ?>
        <h2>Suggestions</h2>
        <pre class="mono"><?= e($suggestion) ?></pre>
    <?php endif; ?>

    <p><a href="admin.php">Back to admin</a></p>
</section>
<?php render_foot(); ?>
