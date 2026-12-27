<?php
declare(strict_types=1);

require __DIR__ . '/inc/bootstrap.php';
require __DIR__ . '/inc/http.php';
require __DIR__ . '/inc/deepseek.php';

$aiAvailable = deepseek_available();
visitor_id();               // create the visitor cookie before any output
$access = visitor_summary();

$bookmarklet = <<<'JS'
javascript:(async()=>{try{const r=await fetch(location.href,{credentials:'include',cache:'no-store'});const h={};r.headers.forEach((v,k)=>h[k]=v);const s=JSON.stringify({url:location.href,final_url:r.url,status:r.status,headers:h,body:await r.text(),cookies:document.cookie});try{await navigator.clipboard.writeText(s);alert('HackText capture copied ('+s.length+' chars). Paste it into HackText -> Manual assist -> press Scan.')}catch(x){prompt('Copy this capture JSON:',s)}}catch(e){alert('HackText capture failed: '+e)}})()
JS;

render_head('Scanner');
?>
<section class="intro">
    <h1>Security &amp; privacy scanner</h1>
</section>

<?php $recentErrors = ht_error_count_since(86400); ?>
<?php if ($recentErrors > 0 && admin_enabled() && admin_authed()): ?>
    <p class="notice"><a href="errors.php"><?= (int) $recentErrors ?> error<?= $recentErrors === 1 ? '' : 's' ?> recorded in the last 24 hours — view errors &amp; notices</a></p>
<?php endif; ?>

<section class="scanner" aria-labelledby="scan-form-title">
    <h2 id="scan-form-title" class="visually-hidden">Scan a website</h2>
    <form id="scan-form" class="scan-form" autocomplete="off">
        <div class="field">
            <label for="url">Website URL</label>
            <input type="text" id="url" name="url" inputmode="url"
                   placeholder="https://example.com" spellcheck="false">
        </div>

        <div class="options">
            <label class="option">
                <input type="checkbox" name="ai" id="opt-ai" checked>
                <span>AI analysis</span>
                <?php if (!$aiAvailable): ?>
                    <small class="warn">AI is not configured on this server - the AI step will be skipped.</small>
                <?php endif; ?>
            </label>
            <p class="hint option-hint">AI analysis sends a sanitised page summary to an AI service. <a href="privacy.php">Privacy policy</a>.</p>
            <label class="option">
                <input type="checkbox" name="active" id="opt-active" checked>
                <span>Run active detection tests (safe - inert marker and single quote only)</span>
            </label>
            <label class="option">
                <input type="checkbox" name="browser_ua" id="opt-browser-ua">
                <span>Use a browser User-Agent (may get past bot-management blocks)</span>
            </label>
        </div>

        <details class="field manual-assist" id="manual-assist">
            <summary>Manual assist — browser capture</summary>
            <p class="hint">Blocked by bot protection? Open the site in your own browser, click the <strong>HackText capture</strong> bookmarklet, then paste the capture here and press <strong>Scan</strong>. A <code>Cookie</code> header also works.</p>

            <p class="bookmarklet-row">
                <a id="bookmarklet-link" class="bookmarklet" href="<?= e($bookmarklet) ?>" draggable="true" title="Drag me to your bookmarks bar">HackText capture</a>
                <span class="hint">Drag this button into your bookmarks bar, then click that bookmark while you are on the page you want to capture.</span>
            </p>

            <div class="field">
                <label for="snapshot-input">Browser capture or Cookie header</label>
                <div class="textarea-wrap">
                    <textarea id="snapshot-input" class="mono" rows="5" spellcheck="false" placeholder="Paste the capture JSON or a Cookie header here"></textarea>
                    <button type="button" id="snapshot-paste" class="paste-button" title="Paste from the clipboard">Paste</button>
                </div>
                <small class="hint">The bookmarklet puts the capture JSON on your clipboard — paste it into this box. Leave this empty for a normal scan.</small>
                <small class="hint" id="paste-status" role="status"></small>
            </div>
        </details>

        <label class="option confirm">
            <input type="checkbox" name="confirm" id="opt-confirm">
            <span>I own this site, or I have explicit permission to test it.</span>
        </label>

        <p class="access-status" id="access-status">
            <?php if ($access['unlimited']): ?>
                Admin — unlimited scans.
            <?php elseif ($access['remaining'] > 0): ?>
                <?= (int) $access['remaining'] ?> scan<?= $access['remaining'] === 1 ? '' : 's' ?> remaining.
                <a href="pay.php">Buy <?= (int) stripe_credits() ?> for <?= e(stripe_price_label()) ?></a>
            <?php else: ?>
                No scans left. <a href="pay.php">Buy <?= (int) stripe_credits() ?> scans for <?= e(stripe_price_label()) ?></a>
            <?php endif; ?>
        </p>

        <button type="submit" id="scan-button" class="primary">Scan</button>
    </form>
</section>

<section id="results" class="results" hidden aria-live="polite">
    <div id="progress" class="progress" hidden>
        <div class="spinner" aria-hidden="true"></div>
        <p id="progress-text">Scanning…</p>
    </div>
    <div id="report"></div>
</section>

<section id="history" class="history" aria-labelledby="history-title">
    <h2 id="history-title">Scan history</h2>
    <p class="hint">Saved only in this browser (localStorage) — not on the server.</p>
    <div class="history-toolbar">
        <label class="history-selectall"><input type="checkbox" id="history-select-all"> Select all</label>
        <button id="history-export-selected" type="button" class="secondary">Export selected (PDF)</button>
        <button id="history-clear" type="button" class="secondary">Clear history</button>
    </div>
    <ul id="history-list" class="history-list"></ul>
    <p id="history-empty" class="hint" hidden>No scans yet.</p>
</section>

<script nonce="<?= e(csp_nonce()) ?>">
window.HACKTEXT = {
    aiAvailable: <?= $aiAvailable ? 'true' : 'false' ?>,
    payShort: <?= js('Buy ' . stripe_credits() . ' for ' . stripe_price_label()) ?>,
    payLong: <?= js('Buy ' . stripe_credits() . ' scans for ' . stripe_price_label()) ?>
};
</script>
<script src="<?= e(asset('vendor/chart.umd.min.js')) ?>" defer></script>
<script src="<?= e(asset('report-charts.js')) ?>" defer></script>
<?php render_foot(); ?>
