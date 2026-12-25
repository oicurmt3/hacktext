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
    <p>
        Enter a URL and HackText checks it over: HTTPS and TLS, security headers,
        cookie flags, information leaks, exposed files, third-party trackers, and
        safe injection detection — then asks a DeepSeek AI for a second opinion.
    </p>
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
                <span>Ask DeepSeek AI for a deeper analysis</span>
                <?php if (!$aiAvailable): ?>
                    <small class="warn">No DEEPSEEK_API_KEY found in ~/.dsh/.env — the AI step will be skipped.</small>
                <?php endif; ?>
            </label>
            <label class="option">
                <input type="checkbox" name="active" id="opt-active" checked>
                <span>Run active detection tests (safe — inert marker and single quote only)</span>
            </label>
        </div>

        <label class="option confirm">
            <input type="checkbox" name="confirm" id="opt-confirm" required>
            <span>I own this site, or I have explicit permission to test it.</span>
        </label>

        <button type="submit" id="scan-button" class="primary">Scan</button>
        <p class="hint">
            HackText sends read-only requests and safe detection probes. It never
            exploits, writes, or downloads data. Scanning a site you don't own is illegal.
        </p>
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

<script>
window.HACKTEXT = { aiAvailable: <?= $aiAvailable ? 'true' : 'false' ?> };
</script>
<?php render_foot(); ?>
