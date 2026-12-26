<?php
declare(strict_types=1);

require __DIR__ . '/inc/bootstrap.php';
require __DIR__ . '/inc/http.php';
require __DIR__ . '/inc/deepseek.php';

require_admin();

$aiAvailable = deepseek_available();

$bookmarklet = <<<'JS'
javascript:(async()=>{try{const r=await fetch(location.href,{credentials:'include',cache:'no-store'});const h={};r.headers.forEach((v,k)=>h[k]=v);const s=JSON.stringify({url:location.href,final_url:r.url,status:r.status,headers:h,body:await r.text()});try{await navigator.clipboard.writeText(s);alert('HackText snapshot copied ('+s.length+' chars). Paste it into HackText -> Manual assist -> Analyse snapshot.')}catch(x){prompt('Copy this snapshot JSON:',s)}}catch(e){alert('HackText snapshot failed: '+e)}})()
JS;

$cookieBookmarklet = <<<'JS'
javascript:(()=>{const c=document.cookie;if(!c){alert('No JavaScript-readable cookies on this page. HttpOnly cookies (like Cloudflare cf_clearance) cannot be read by a bookmarklet - use DevTools > Network > the request > Cookie header instead.');return}const n=c.split('; ').length;try{navigator.clipboard.writeText(c);alert('Copied '+n+' cookie(s). Paste into HackText -> Browser cookies. HttpOnly cookies are not included.')}catch(e){prompt('Copy these cookies into HackText:',c)}})()
JS;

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
            <p class="bookmarklet-row">
                <a id="cookie-bookmarklet-link" class="bookmarklet" href="<?= e($cookieBookmarklet) ?>" draggable="true" title="Drag me to your bookmarks bar">HackText cookies</a>
                <span class="hint">Drag to your bookmarks bar, then click it on the site. Reads only
                    non-HttpOnly cookies via <code>document.cookie</code> — HttpOnly ones are not included.</span>
            </p>
        </details>

        <label class="option confirm">
            <input type="checkbox" name="confirm" id="opt-confirm" required>
            <span>I own this site, or I have explicit permission to test it.</span>
        </label>

        <button type="submit" id="scan-button" class="primary">Scan</button>
    </form>
</section>

<section class="manual-assist" aria-labelledby="snapshot-title">
    <h2 id="snapshot-title">Manual assist — browser snapshot</h2>
    <p class="hint">If bot protection blocks the scanner, open the page in your own browser (pass the check), then run the bookmarklet below on that page. It copies a snapshot of what the real visitor sees (status, headers, HTML). Paste it here to run the header, content and privacy checks on that response — no live requests are made from the server.</p>

    <p class="bookmarklet-row">
        <a id="bookmarklet-link" class="bookmarklet" href="<?= e($bookmarklet) ?>" draggable="true" title="Drag me to your bookmarks bar">HackText snapshot</a>
        <span class="hint">Drag this button into your bookmarks bar, then click that bookmark while you are on the page you want to snapshot.</span>
    </p>

    <details class="field">
        <summary>Bookmarklet code (copy fallback)</summary>
        <label for="bookmarklet-code">Bookmarklet</label>
        <textarea id="bookmarklet-code" class="mono" rows="4" readonly spellcheck="false"><?= e($bookmarklet) ?></textarea>
        <div><button type="button" id="copy-bookmarklet" class="secondary">Copy bookmarklet code</button></div>
        <small class="hint">Or copy the code and paste it as the URL of a new bookmark. (Typing <code>javascript:</code> in the address bar is often stripped by browsers.)</small>
    </details>

    <div class="field">
        <label for="snapshot-input">Snapshot JSON</label>
        <textarea id="snapshot-input" class="mono" rows="5" spellcheck="false" placeholder="Paste the snapshot JSON here"></textarea>
        <small class="hint">The bookmarklet puts the JSON on your clipboard — paste it into this box.</small>
    </div>
    <div><button type="button" id="snapshot-analyse" class="primary">Analyse snapshot</button></div>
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
