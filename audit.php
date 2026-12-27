<?php
declare(strict_types=1);

require __DIR__ . '/inc/bootstrap.php';

render_head('Security checklist');
?>
<section class="help">
    <h1>Security checklist — what the scan covers vs. what needs review</h1>
    <p>
        HackText is a <em>black-box scanner</em>: it only sees what a site sends over the wire. Controls that live in source code, server config, or process cannot be seen from outside and are marked <em>Review</em>.
    </p>
    <p class="legend">
        <span class="badge sev-ok">Scanned</span> checked automatically ·
        <span class="badge sev-medium">Partial</span> only part is detectable ·
        <span class="badge sev-info">Review</span> needs manual code/config/process review
        &nbsp;·&nbsp; priority: 🔴 critical &nbsp; 🟠 high &nbsp; 🟡 medium
    </p>
    <p class="legend">
        <strong>Score impact</strong> — the most one finding from that check can cost:
        high −15 · medium −8 · low −3 · info −1 point per finding.
        <em>Not scored</em> means the item is manual review or detection only and does not change the score.
    </p>

    <section>
        <h2>1. Authentication and Access Control</h2>
        <div class="check"><h3><span class="badge sev-info">Review</span> 🔴 Secure authentication <span class="score-chip score-none">not scored</span></h3><p>Use of established auth libraries or identity providers is not visible externally.</p></div>
        <div class="check"><h3><span class="badge sev-info">Review</span> 🔴 Password hashing <span class="score-chip score-none">not scored</span></h3><p>Argon2id/bcrypt hashing is server-side only.</p></div>
        <div class="check"><h3><span class="badge sev-info">Review</span> 🔴 Server-side authorisation <span class="score-chip score-none">not scored</span></h3><p>Per-operation permission checks are not visible externally.</p></div>
        <div class="check"><h3><span class="badge sev-info">Review</span> 🔴 Least-privilege access <span class="score-chip score-none">not scored</span></h3><p>The permission model is internal.</p></div>
        <div class="check"><h3><span class="badge sev-medium">Partial</span> 🔴 Secure session management <span class="score-chip">up to −15 pts</span></h3><p>Cookie flags are checked; session-ID randomness and storage are not visible.</p></div>
        <div class="check"><h3><span class="badge sev-ok">Scanned</span> 🔴 Secure cookies <span class="score-chip">up to −15 pts</span></h3><p>Parses <code>Set-Cookie</code> for Secure, HttpOnly and SameSite.</p></div>
        <div class="check"><h3><span class="badge sev-info">Review</span> 🔴 Session invalidation <span class="score-chip score-none">not scored</span></h3><p>Logout and timeout handling are server-side.</p></div>
        <div class="check"><h3><span class="badge sev-info">Review</span> 🟠 Multifactor authentication <span class="score-chip score-none">not scored</span></h3><p>Not detectable externally (a CAPTCHA is not MFA).</p></div>
        <div class="check"><h3><span class="badge sev-medium">Partial</span> 🟠 Brute-force protection <span class="score-chip">up to −1 pt</span></h3><p>Detects a login form and CAPTCHA hint; cannot confirm throttling or lockout.</p></div>
        <div class="check"><h3><span class="badge sev-info">Review</span> 🟠 Secure account recovery <span class="score-chip score-none">not scored</span></h3><p>Recovery-token mechanism is server-side only.</p></div>
    </section>

    <section>
        <h2>2. Application and Code Security</h2>
        <div class="check"><h3><span class="badge sev-info">Review</span> 🔴 Input validation <span class="score-chip score-none">not scored</span></h3><p>Server-side type/format/length rules are not visible externally.</p></div>
        <div class="check"><h3><span class="badge sev-medium">Partial</span> 🔴 SQL injection prevention <span class="score-chip">up to −15 pts</span></h3><p>Single-quote error probe catches a vulnerable site; cannot confirm prepared statements are used everywhere.</p></div>
        <div class="check"><h3><span class="badge sev-medium">Partial</span> 🔴 Cross-site scripting prevention <span class="score-chip">up to −8 pts</span></h3><p>Reflected-marker probe catches unescaped output; cannot confirm context-aware encoding.</p></div>
        <div class="check"><h3><span class="badge sev-ok">Scanned</span> 🔴 CSRF protection <span class="score-chip">up to −3 pts</span></h3><p>Checks POST forms for a hidden CSRF/token/nonce field.</p></div>
        <div class="check"><h3><span class="badge sev-info">Review</span> 🔴 Secure API endpoints <span class="score-chip score-none">not scored</span></h3><p>Requires authenticated API testing.</p></div>
        <div class="check"><h3><span class="badge sev-medium">Partial</span> 🔴 Secure file uploads <span class="score-chip">up to −1 pt</span></h3><p>Detects file-upload fields; cannot verify server-side validation or storage.</p></div>
        <div class="check"><h3><span class="badge sev-medium">Partial</span> 🔴 Secret management <span class="score-chip">up to −15 pts</span></h3><p>Flags secrets leaked into the page; cannot confirm server-side vaulting.</p></div>
        <div class="check"><h3><span class="badge sev-info">Review</span> 🟠 Command injection prevention <span class="score-chip score-none">not scored</span></h3><p>Not probed (invasive); requires code review.</p></div>
        <div class="check"><h3><span class="badge sev-info">Review</span> 🟠 Path traversal prevention <span class="score-chip score-none">not scored</span></h3><p>Not probed; requires targeted testing.</p></div>
        <div class="check"><h3><span class="badge sev-info">Review</span> 🟠 Dependency security <span class="score-chip score-none">not scored</span></h3><p>Version disclosure gives a hint; dependency scanning (SCA) is internal.</p></div>
    </section>

    <section>
        <h2>3. Browser and Network Security</h2>
        <div class="check"><h3><span class="badge sev-ok">Scanned</span> 🔴 HTTPS everywhere <span class="score-chip">up to −15 pts</span></h3><p>Checks the HTTP→HTTPS redirect and certificate validity.</p></div>
        <div class="check"><h3><span class="badge sev-ok">Scanned</span> 🔴 HTTP Strict Transport Security <span class="score-chip">up to −8 pts</span></h3><p>Checks the HSTS header (max-age, includeSubDomains, preload).</p></div>
        <div class="check"><h3><span class="badge sev-ok">Scanned</span> 🔴 Content Security Policy <span class="score-chip">up to −8 pts</span></h3><p>Checks the CSP header/meta and flags weak directives.</p></div>
        <div class="check"><h3><span class="badge sev-ok">Scanned</span> 🔴 Clickjacking protection <span class="score-chip">up to −8 pts</span></h3><p>Checks X-Frame-Options and CSP frame-ancestors.</p></div>
        <div class="check"><h3><span class="badge sev-ok">Scanned</span> 🔴 MIME-type protection <span class="score-chip">up to −3 pts</span></h3><p>Checks X-Content-Type-Options: nosniff.</p></div>
        <div class="check"><h3><span class="badge sev-ok">Scanned</span> 🟠 Referrer protection <span class="score-chip">up to −3 pts</span></h3><p>Checks the Referrer-Policy header.</p></div>
        <div class="check"><h3><span class="badge sev-ok">Scanned</span> 🟠 Secure CORS <span class="score-chip">up to −15 pts</span></h3><p>Checks Access-Control-Allow-Origin (wildcard, credentials, origin reflection).</p></div>
        <div class="check"><h3><span class="badge sev-ok">Scanned</span> 🟠 Browser permissions <span class="score-chip">up to −3 pts</span></h3><p>Checks the Permissions-Policy header.</p></div>
        <div class="check"><h3><span class="badge sev-ok">Scanned</span> 🟠 Sensitive cache protection <span class="score-chip">up to −1 pt</span></h3><p>Checks for Cache-Control: no-store on the response.</p></div>
        <div class="check"><h3><span class="badge sev-ok">Scanned</span> 🟡 Third-party resource integrity <span class="score-chip">up to −3 pts</span></h3><p>Checks external scripts/styles for an integrity attribute.</p></div>
    </section>

    <section>
        <h2>4. Hosting and Infrastructure Security</h2>
        <div class="check"><h3><span class="badge sev-medium">Partial</span> 🔴 Secure hosting configuration <span class="score-chip">up to −15 pts</span></h3><p>Detects exposed files and admin interfaces; cannot confirm unused services are disabled.</p></div>
        <div class="check"><h3><span class="badge sev-medium">Partial</span> 🔴 Security patching <span class="score-chip">up to −8 pts</span></h3><p>Version disclosure hints at outdated software; cannot confirm the patching cadence.</p></div>
        <div class="check"><h3><span class="badge sev-medium">Partial</span> 🔴 Database access restrictions <span class="score-chip">up to −1 pt</span></h3><p>An open MySQL port is flagged; cannot confirm firewall rules.</p></div>
        <div class="check"><h3><span class="badge sev-info">Review</span> 🔴 Encrypted backups <span class="score-chip score-none">not scored</span></h3><p>Hosting/configuration setting.</p></div>
        <div class="check"><h3><span class="badge sev-info">Review</span> 🔴 Hosting account MFA <span class="score-chip score-none">not scored</span></h3><p>Account-level setting.</p></div>
        <div class="check"><h3><span class="badge sev-ok">Scanned</span> 🟠 Web application firewall <span class="score-chip score-none">not scored</span></h3><p>Detects Cloudflare, Akamai, Sucuri, Incapsula and AWS WAF.</p></div>
        <div class="check"><h3><span class="badge sev-medium">Partial</span> 🟠 DDoS protection <span class="score-chip score-none">not scored</span></h3><p>A CDN/WAF (Cloudflare) implies it; cannot confirm.</p></div>
        <div class="check"><h3><span class="badge sev-info">Review</span> 🟠 Security monitoring <span class="score-chip score-none">not scored</span></h3><p>Server-side process.</p></div>
        <div class="check"><h3><span class="badge sev-info">Review</span> 🟠 Secure deployment pipeline <span class="score-chip score-none">not scored</span></h3><p>Process.</p></div>
        <div class="check"><h3><span class="badge sev-info">Review</span> 🟠 Environment separation <span class="score-chip score-none">not scored</span></h3><p>Process/configuration.</p></div>
    </section>

    <section>
        <h2>5. Privacy and Personal Data Protection</h2>
        <div class="check"><h3><span class="badge sev-info">Review</span> 🔴 Data minimisation <span class="score-chip score-none">not scored</span></h3><p>What is collected is a policy decision, not externally visible.</p></div>
        <div class="check"><h3><span class="badge sev-info">Review</span> 🔴 Encryption at rest <span class="score-chip score-none">not scored</span></h3><p>Database/volume encryption is not visible externally.</p></div>
        <div class="check"><h3><span class="badge sev-info">Review</span> 🔴 Privacy by default <span class="score-chip score-none">not scored</span></h3><p>Default settings are not visible externally.</p></div>
        <div class="check"><h3><span class="badge sev-info">Review</span> 🔴 Data retention controls <span class="score-chip score-none">not scored</span></h3><p>Retention/purging is a policy/process.</p></div>
        <div class="check"><h3><span class="badge sev-info">Review</span> 🔴 Secure data deletion <span class="score-chip score-none">not scored</span></h3><p>Process.</p></div>
        <div class="check"><h3><span class="badge sev-ok">Scanned</span> 🟠 Privacy transparency <span class="score-chip">up to −3 pts</span></h3><p>Detects a privacy-policy link on the page.</p></div>
        <div class="check"><h3><span class="badge sev-ok">Scanned</span> 🟠 Consent management <span class="score-chip">up to −1 pt</span></h3><p>Detects consent platforms and flags trackers loaded without one.</p></div>
        <div class="check"><h3><span class="badge sev-info">Review</span> 🟠 User data controls <span class="score-chip score-none">not scored</span></h3><p>Access/correct/delete workflows are not externally visible.</p></div>
        <div class="check"><h3><span class="badge sev-info">Review</span> 🟠 Privacy-safe logging <span class="score-chip score-none">not scored</span></h3><p>Log contents are not externally visible.</p></div>
        <div class="check"><h3><span class="badge sev-info">Review</span> 🟠 Incident response <span class="score-chip score-none">not scored</span></h3><p>Operational/NDB process.</p></div>
    </section>

    <p class="hint">Remediation guidance for every scanned finding is included in the report itself, under each item's "Fix" line.</p>
</section>
<?php render_foot(); ?>
