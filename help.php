<?php
declare(strict_types=1);

require __DIR__ . '/inc/bootstrap.php';

render_head('How it scans');
?>
<section class="help">
    <h1>Every check, and how it is scanned</h1>
    <p>
        HackText runs read-only, non-destructive checks: it fetches the page,
        inspects the response, and makes a few targeted probe requests. It never
        exploits, writes to, or downloads data from the target. Each finding is
        graded high / medium / low / info (or shown as a green pass).
    </p>
    <p>
        <strong>Scan options:</strong> <em>AI analysis</em> asks AI for a second opinion;
        <em>active detection</em> runs the safe injection probes; <em>browser User-Agent</em>
        presents the scanner as a desktop browser (browser headers, a per-scan cookie jar, gzip
        decoding), which can get past bot-management (Cloudflare/Akamai) responses that differ
        from what real visitors see.
        <em>Manual assist</em> offers a bookmarklet that captures a page from your own browser
        (status, headers, HTML and readable cookies), then follows same-site links in that
        browser tab (up to 60 pages, depth 3) and records each linked page's URL, title, status
        and depth. Paste that capture to run the header, content and privacy checks on the
        browser-visible response, plus live TLS/certificate, DNS, open-port and AI checks.
        When linked-page metadata is included, Site discovery uses those browser-fetched pages
        and skips the live server crawl. You can also paste a plain
        <code>Cookie</code> header (DevTools → Network → the page request), e.g. after solving a
        challenge by hand: that runs a full live scan with those cookies. Cookies are sent only
        to the scanned host. Note that Cloudflare's <code>cf_clearance</code> is tied to your IP
        and browser, so it may not validate from the scanner's server.
    </p>

    <section>
        <h2>HTTPS &amp; TLS</h2>
        <div class="check"><h3>HTTP redirects to HTTPS</h3><p>Requests <code>http://host</code> and checks whether the server answers with a redirect to <code>https://</code>.</p></div>
        <div class="check"><h3>HTTPS available (on HTTP targets)</h3><p>If the target is plain HTTP, tries <code>https://host</code> to see whether a secure version exists at all.</p></div>
        <div class="check"><h3>Certificate validity</h3><p>Verifies the TLS certificate against the bundled CA store; an untrusted or self-signed certificate is flagged.</p></div>
        <div class="check"><h3>Certificate expiry</h3><p>Reads the certificate's expiry date and flags expired, expiring within 14 days, or within 30 days.</p></div>
        <div class="check"><h3>Strict-Transport-Security (HSTS)</h3><p>Reads the <code>Strict-Transport-Security</code> header and checks <code>max-age</code>, <code>includeSubDomains</code> and <code>preload</code>.</p></div>
        <div class="check"><h3>TLS version and cipher</h3><p>Opens a real TLS connection and reads the negotiated protocol (e.g. TLS 1.3) and cipher suite.</p></div>
        <div class="check"><h3>TLS 1.0 / 1.1 still accepted</h3><p>Forces a TLS 1.0 and a TLS 1.1 handshake and flags the server if it accepts either obsolete version.</p></div>
        <div class="check"><h3>Response stability</h3><p>Fetches the page twice and flags when the two responses differ, which can mean bot management or A/B testing is making individual findings unreliable.</p></div>
        <div class="check"><h3>Bot-protection block page</h3><p>Recognises Cloudflare, Akamai, Imperva, DataDome, PerimeterX, Sucuri and AWS WAF challenge/block pages (e.g. Cloudflare "Just a moment…" or "Attention Required!"). When the scan only got the block page it adds a "Scan reliability" warning, because the other findings describe that page rather than the real site.</p></div>
    </section>

    <section>
        <h2>Security headers</h2>
        <div class="check"><h3>Content-Security-Policy (CSP)</h3><p>Reads the <code>Content-Security-Policy</code> header (and checks for a <code>&lt;meta&gt;</code> fallback), then flags a missing policy or a weak one that allows <code>'unsafe-inline'</code>, <code>'unsafe-eval'</code> or a wildcard source. A <code>Content-Security-Policy-Report-Only</code> header is flagged separately: it reports violations but does not enforce.</p></div>
        <div class="check"><h3>X-Content-Type-Options</h3><p>Checks that the header is <code>nosniff</code>.</p></div>
        <div class="check"><h3>Clickjacking protection</h3><p>Checks for <code>X-Frame-Options</code> or a CSP <code>frame-ancestors</code> directive.</p></div>
        <div class="check"><h3>Permissions-Policy</h3><p>Checks whether the browser feature-permission header is present.</p></div>
        <div class="check"><h3>Cross-Origin-Opener/Resource-Policy</h3><p>Notes whether COOP/CORP are set (informational — not required for every site).</p></div>
        <div class="check"><h3>CORS</h3><p>Reads <code>Access-Control-Allow-Origin</code>; flags a wildcard (<code>*</code>), a wildcard combined with credentials, and sends a probe request with a fake <code>Origin</code> to detect origin reflection.</p></div>
        <div class="check"><h3>Cache-Control</h3><p>Checks whether sensitive responses set <code>Cache-Control: no-store</code> so they are not cached by browsers or proxies.</p></div>
    </section>

    <section>
        <h2>Cookies</h2>
        <div class="check"><h3>Secure / HttpOnly / SameSite</h3><p>Parses every <code>Set-Cookie</code> header and checks each cookie for the <code>Secure</code>, <code>HttpOnly</code> and <code>SameSite</code> flags.</p></div>
        <div class="check"><h3>Session cookie without a login</h3><p>If a session cookie is set but the page has no password field, flags that every visitor is being issued a session identifier.</p></div>
    </section>

    <section>
        <h2>Information disclosure</h2>
        <div class="check"><h3>Server / technology version</h3><p>Reads <code>Server</code>, <code>X-Powered-By</code>, <code>X-AspNet-Version</code>, <code>X-Generator</code> and <code>X-Runtime</code> and flags any that reveal a software version.</p></div>
        <div class="check"><h3>Email address exposure</h3><p>Searches the HTML for <code>mailto:</code> links and bare email addresses.</p></div>
        <div class="check"><h3>API keys / secrets in page source</h3><p>Searches the HTML for known key patterns: Google API keys (<code>AIza…</code>), Stripe secrets (<code>sk_live_…</code>), AWS access keys (<code>AKIA…</code>), GitHub tokens (<code>ghp_…</code>) and Slack tokens (<code>xox…</code>).</p></div>
        <div class="check"><h3>Web application firewall</h3><p>Detects common WAF signatures (Cloudflare, Akamai, Sucuri, Incapsula, AWS) in the response headers.</p></div>
        <div class="check"><h3>Verbose error messages</h3><p>Flags internal error text (stack traces, SQL errors) leaked into the page.</p></div>
        <div class="check"><h3>CMS version / XML-RPC / WordPress REST</h3><p>Flags a software version in a <code>generator</code> meta tag and, for WordPress sites, checks whether the <code>xmlrpc.php</code> endpoint is reachable and whether <code>/wp-json/wp/v2/users</code> exposes a user list.</p></div>
        <div class="check"><h3>Sensitive data in URLs</h3><p>Flags sensitive query parameter names (<code>token</code>, <code>api_key</code>, <code>password</code>, <code>secret</code>, …) in the scanned URL and in the page's links.</p></div>
    </section>

    <section>
        <h2>Content &amp; third-party</h2>
        <div class="check"><h3>Mixed content</h3><p>On HTTPS pages, finds <code>http://</code> resources (scripts, styles, iframes = active; images/media = passive).</p></div>
        <div class="check"><h3>Forms over HTTPS</h3><p>On HTTPS pages, finds form actions that post to a plain <code>http://</code> address.</p></div>
        <div class="check"><h3>Subresource Integrity</h3><p>Finds cross-origin <code>&lt;script&gt;</code> and <code>&lt;link rel=stylesheet&gt;</code> that lack an <code>integrity</code> attribute.</p></div>
        <div class="check"><h3>security.txt</h3><p>Requests <code>/.well-known/security.txt</code> and <code>/security.txt</code> and checks for a 200.</p></div>
        <div class="check"><h3>Privacy-policy link</h3><p>Looks for a link whose text or URL contains "privacy".</p></div>
        <div class="check"><h3>Canvas / font fingerprinting</h3><p>Scans inline JavaScript for canvas read-back (<code>getContext</code>/<code>toDataURL</code>/<code>getImageData</code>) and font-enumeration (<code>document.fonts</code>) patterns, plus known fingerprinting-library script names.</p></div>
        <div class="check"><h3>Admin entry point</h3><p>Finds links that suggest an admin or login area, especially a URL parameter like <code>?admin=1</code>.</p></div>
        <div class="check"><h3>Inline scripts / handlers</h3><p>Counts inline <code>&lt;script&gt;</code> blocks and inline <code>onclick</code>/<code>onload</code> handlers, which block a strict CSP.</p></div>
        <div class="check"><h3>Form CSRF token</h3><p>Checks POST forms for a hidden CSRF/token/nonce field.</p></div>
        <div class="check"><h3>Beta / pre-release library</h3><p>Flags resource URLs whose path suggests a beta or alpha version.</p></div>
        <div class="check"><h3>javascript: URLs</h3><p>Flags <code>javascript:</code> URLs, which are an XSS vector if any part is user-controlled.</p></div>
        <div class="check"><h3>Login / CAPTCHA</h3><p>Detects login forms and whether a CAPTCHA/reCAPTCHA is referenced, as a hint at brute-force protection.</p></div>
        <div class="check"><h3>File upload</h3><p>Flags file-upload fields (server-side validation cannot be confirmed externally).</p></div>
    </section>

    <section>
        <h2>Privacy &amp; tracking</h2>
        <div class="check"><h3>Referrer-Policy</h3><p>Reads the <code>Referrer-Policy</code> header and checks how much of the URL it leaks.</p></div>
        <div class="check"><h3>Known trackers</h3><p>Searches the page and its resource hosts for ~20 known trackers (Google Analytics/Ads, Facebook Pixel, Hotjar, FullStory, Clarity, TikTok, LinkedIn Insight, Criteo, and more).</p></div>
        <div class="check"><h3>Third-party resource hosts</h3><p>Flags loading from common CDN/font/map/WAF hosts (Google Fonts, jsDelivr, Google Maps, AWS WAF, etc.).</p></div>
        <div class="check"><h3>Tracking scripts</h3><p>Flags scripts whose filename suggests tracking (<code>track.js</code>, <code>analytics.js</code>, <code>pixel.js</code>, …).</p></div>
        <div class="check"><h3>Consent management platform</h3><p>Detects consent platforms (OneTrust, Cookiebot, …) and flags trackers loaded without one.</p></div>
        <div class="check"><h3>Google Translate widget</h3><p>Detects the Google Translate widget (<code>translate.google.com</code> / <code>translate.googleapis.com</code>), which sends page content to Google.</p></div>
    </section>

    <section>
        <h2>Exposed files &amp; directories</h2>
        <div class="check"><h3>Sensitive files</h3><p>Requests ~30 common risky paths (<code>/.env</code>, <code>/.git/config</code>, backups, configs, debug logs, phpinfo, …) and flags any that return 200; 403 is treated as protected.</p></div>
        <div class="check"><h3>Directory listing</h3><p>Requests common directories and looks for "Index of /" style listing markers.</p></div>
    </section>

    <section>
        <h2>Open ports</h2>
        <div class="check"><h3>TCP port scan</h3><p>Attempts a TCP connection to common ports (FTP 21, SSH 22, HTTP 80, HTTPS 443, MySQL 3306, PostgreSQL 5432, alt-web 8080/8443) and lists any that are open.</p></div>
    </section>

    <section>
        <h2>Email &amp; DNS</h2>
        <div class="check"><h3>SPF</h3><p>Looks up TXT records and checks for a <code>v=spf1</code> record.</p></div>
        <div class="check"><h3>DMARC</h3><p>Looks up <code>_dmarc.</code> TXT records and checks for a <code>v=DMARC1</code> policy.</p></div>
        <div class="check"><h3>CAA</h3><p>Queries the CAA DNS record (with a DNS-over-HTTPS fallback) to see which certificate authorities may issue.</p></div>
    </section>

    <section>
        <h2>Injection detection (active, optional)</h2>
        <div class="check"><h3>Reflected input (possible XSS)</h3><p>Injects an inert random marker into each query parameter and checks whether the page echoes it back unescaped.</p></div>
        <div class="check"><h3>SQL injection (error-based)</h3><p>Appends a single quote to each query parameter and looks for SQL error signatures in the response. No destructive payloads are ever used.</p></div>
    </section>

    <section>
        <h2>Site quality (not counted in the security score)</h2>
        <div class="check"><h3>Accessibility</h3><p>Images without alt text, form fields without a label, links with no accessible name, iframes without a title, missing <code>html lang</code> or viewport meta, duplicate ids, missing <code>h1</code>, positive tabindex.</p></div>
        <div class="check"><h3>SEO &amp; metadata</h3><p>Title and meta-description presence/length, canonical link, Open Graph/Twitter tags, favicon, robots noindex, JSON-LD structured data, hreflang alternates.</p></div>
        <div class="check"><h3>Performance</h3><p>Response compression (<code>Content-Encoding</code>), response time, HTML size, render-blocking scripts in <code>&lt;head&gt;</code>, images without width/height, redirect hops.</p></div>
    </section>
</section>
<?php render_foot(); ?>
