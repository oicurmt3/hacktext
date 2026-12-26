<?php
declare(strict_types=1);

require __DIR__ . '/inc/bootstrap.php';
require __DIR__ . '/inc/http.php';
require __DIR__ . '/inc/deepseek.php';

require_admin();

$aiAvailable = deepseek_available();
render_head('Scanner');
?>
<section class="intro">
    <h1>Security &amp; privacy scanner</h1>
</section>

<section class="scanner" aria-labelledby="scan-form-title">
    <h2 id="scan-form-title" class="visually-hidden">Scan a website</h2>
    <form id="scan-form" class="scan-form" autocomplete="off">
        <div class="field">
            <label for="url">Website URL</label>
            <input type="text" id="url" name="url" inputmode="url" required
                   placeholder="https://example.com" spellcheck="false">
        </div>

        <div class="options">
            <label class="option">
                <input type="checkbox" name="ai" id="opt-ai" checked>
                <span>AI analysis</span>
                <?php if (!$aiAvailable): ?>
                    <small class="warn">No DEEPSEEK_API_KEY found in ~/.dsh/.env - the AI step will be skipped.</small>
                <?php endif; ?>
            </label>
            <label class="option">
                <input type="checkbox" name="active" id="opt-active" checked>
                <span>Run active detection tests (safe - inert marker and single quote only)</span>
            </label>
            <label class="option">
                <input type="checkbox" name="browser_ua" id="opt-browser-ua">
                <span>Use a browser User-Agent (may get past bot-management blocks)</span>
            </label>
        </div>

        <details class="field">
            <summary>Browser cookies (optional — manual assist)</summary>
            <label for="cookies">Paste cookies from your browser session</label>
            <textarea id="cookies" name="cookies" rows="2" spellcheck="false"
                      placeholder="name=value; name2=value2"></textarea>
            <small class="hint">In DevTools → Network, open the page request and copy the
                <code>Cookie</code> request header. Sent only to the scanned host.
                Cloudflare's <code>cf_clearance</code> is tied to your IP and browser, so it may not
                validate from the scanner's server.</small>
        </details>

        <label class="option confirm">
            <input type="checkbox" name="confirm" id="opt-confirm" required>
            <span>I own this site, or I have explicit permission to test it.</span>
        </label>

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
    <div class="history-toolbar">
        <button id="history-clear" type="button" class="secondary">Clear history</button>
    </div>
    <ul id="history-list" class="history-list"></ul>
    <p id="history-empty" class="hint" hidden>No scans yet.</p>
</section>

<script nonce="<?= e(csp_nonce()) ?>">
window.HACKTEXT = { aiAvailable: <?= $aiAvailable ? 'true' : 'false' ?> };
</script>
<?php render_foot(); ?>
