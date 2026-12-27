<?php
declare(strict_types=1);

require __DIR__ . '/inc/bootstrap.php';
require __DIR__ . '/inc/http.php';
require __DIR__ . '/inc/deepseek.php';

$aiAvailable = deepseek_available();
visitor_id();               // create the visitor cookie before any output
$access = visitor_summary();

$bookmarklet = <<<'JS'
javascript:(async()=>{const oldTitle=document.title;try{const r=await fetch(location.href,{credentials:'include',cache:'no-store'});const h={};r.headers.forEach((v,k)=>h[k]=v);const html=await r.text();const s={url:location.href,final_url:r.url,status:r.status,headers:h,body:html,cookies:document.cookie};const host=location.hostname.toLowerCase();const bare=host.replace(/^www\./,'');const inScope=x=>x===host||x===bare||x.endsWith('.'+bare);const links=(text,base)=>{try{const d=new DOMParser().parseFromString(text,'text/html');const o=[],seen={};for(const a of d.querySelectorAll('a[href]')){try{const u=new URL(a.getAttribute('href'),base);if(u.protocol!=='http:'&&u.protocol!=='https:')continue;if(!inScope(u.hostname.toLowerCase()))continue;u.hash='';const p=u.pathname.toLowerCase();if(/\.(?:jpg|jpeg|png|gif|svg|webp|ico|css|js|pdf|zip|rar|7z|gz|tar|mp3|mp4|mov|avi|webm|woff|woff2|ttf|eot|xlsx?|docx?|pptx?)$/.test(p)||/(?:^|[/_-])(?:log-?out|sign-?out|signout|delete|remove)(?:[/_-]|$)/i.test(p)||seen[u.href])continue;seen[u.href]=1;o.push(u.href);if(o.length>=60)break}catch(e){}}return o}catch(e){return[]}};const MAX=__HT_MAX_PAGES__,DEPTH=__HT_MAX_DEPTH__,QMAX=__HT_MAX_QUEUE__;const pages=[],seen={};const mark=u=>{try{const x=new URL(u);x.hash='';seen[x.href]=1}catch(e){}};mark(r.url);mark(location.href);const q=[];for(const l of links(html,r.url)){if(!seen[l]){seen[l]=1;q.push({u:l,d:1})}}let cut=false;while(q.length&&pages.length<MAX-1){if(q.length>QMAX){q.length=QMAX;cut=true}const it=q.shift();document.title='HackText capture '+(pages.length+2)+'/'+MAX+' — '+oldTitle;const ac=new AbortController();const tm=setTimeout(()=>ac.abort(),12000);let rr,body='';try{rr=await fetch(it.u,{credentials:'include',cache:'no-store',signal:ac.signal});body=await rr.text()}catch(e){clearTimeout(tm);continue}clearTimeout(tm);let title='';try{title=(new DOMParser().parseFromString(body,'text/html').title||'').trim().slice(0,200)}catch(e){}mark(rr.url||it.u);pages.push({url:rr.url||it.u,status:rr.status,title:title,depth:it.d});if(it.d<DEPTH){for(const l of links(body,rr.url||it.u)){if(!seen[l]){if(q.length>=QMAX){cut=true;break}seen[l]=1;q.push({u:l,d:it.d+1})}}}await new Promise(z=>setTimeout(z,80))}if(q.length)cut=true;s.pages=pages;s.pages_truncated=cut;const out=JSON.stringify(s);try{await navigator.clipboard.writeText(out);alert('HackText capture copied ('+out.length+' chars, '+pages.length+' linked pages). Paste it into HackText -> Manual assist -> press Scan.')}catch(x){prompt('Copy this capture JSON:',out)}}catch(e){alert('HackText capture failed: '+e)}finally{document.title=oldTitle}})()
JS;
$bookmarklet = str_replace(
    ['__HT_MAX_PAGES__', '__HT_MAX_DEPTH__', '__HT_MAX_QUEUE__'],
    [(string) max(1, (int) cfg('crawl_max_pages', 60)), (string) max(0, (int) cfg('crawl_max_depth', 3)), (string) max(1, (int) cfg('crawl_max_queue', 500))],
    $bookmarklet
);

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
            <p class="hint">Blocked by bot protection? Open the site in your own browser and click the <strong>HackText capture</strong> bookmarklet. It captures the page <em>and</em> follows same-site links inside your browser, using your session. Paste the result here and press <strong>Scan</strong>. A <code>Cookie</code> header also works.</p>

            <p class="bookmarklet-row">
                <a id="bookmarklet-link" class="bookmarklet" href="<?= e($bookmarklet) ?>" draggable="true" title="Drag me to your bookmarks bar">HackText capture</a>
                <span class="hint">Drag this button into your bookmarks bar, then click that bookmark while you are on the page you want to capture. It also records linked pages (URL, title, status and depth) fetched by your browser.</span>
            </p>

            <div class="field">
                <label for="snapshot-input">Browser capture or Cookie header</label>
                <div class="textarea-wrap">
                    <textarea id="snapshot-input" class="mono" rows="5" spellcheck="false" placeholder="Paste the capture JSON or a Cookie header here"></textarea>
                    <button type="button" id="snapshot-paste" class="paste-button" title="Paste from the clipboard">Paste</button>
                </div>
                <small class="hint">The bookmarklet puts the page + linked-page capture JSON on your clipboard — paste it into this box. Leave this empty for a normal scan.</small>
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
