<?php
declare(strict_types=1);

require __DIR__ . '/inc/bootstrap.php';

render_head('Security checklist');
?>
<section class="help">
    <h1>Security checklist — what the scan covers vs. what needs review</h1>
    <p>
        Security has three layers: <strong>application</strong> (code), <strong>hosting/infrastructure</strong> (server, database, network), and <strong>privacy</strong> (how personal data is handled). HackText is a <em>black-box scanner</em> — it can only see what a site sends over the wire. Controls that live in source code, server config, or process cannot be seen from outside and are marked <em>Review</em>.
    </p>
    <p class="legend">
        <span class="badge sev-ok">Scanned</span> HackText checks this automatically ·
        <span class="badge sev-medium">Partial</span> only part is detectable (often just the failure mode) ·
        <span class="badge sev-info">Review</span> needs a manual code / config / process review
    </p>

    <section>
        <h2>1. Application security</h2>
        <div class="check"><h3><span class="badge sev-medium">Partial</span> SQL injection prevention</h3><p>Probes each query parameter with a single quote and flags SQL errors. Cannot confirm prepared statements are used everywhere.</p></div>
        <div class="check"><h3><span class="badge sev-medium">Partial</span> Cross-site scripting (XSS) protection</h3><p>Injects an inert marker and flags unescaped reflection. Cannot confirm context-aware output encoding.</p></div>
        <div class="check"><h3><span class="badge sev-ok">Scanned</span> Cross-site request forgery (CSRF) protection</h3><p>Checks POST forms for a hidden CSRF/token/nonce field.</p></div>
        <div class="check"><h3><span class="badge sev-info">Review</span> Server-side input validation</h3><p>Validation rules run on the server; they are not visible from outside.</p></div>
        <div class="check"><h3><span class="badge sev-medium">Partial</span> Authentication security</h3><p>Detects a login form and whether a CAPTCHA is referenced. Cannot verify password verification or lockout behaviour.</p></div>
        <div class="check"><h3><span class="badge sev-info">Review</span> Multi-factor authentication (MFA)</h3><p>Not detectable externally. (A CAPTCHA is not MFA.)</p></div>
        <div class="check"><h3><span class="badge sev-info">Review</span> Role-based access control (RBAC)</h3><p>Server-side; not visible externally.</p></div>
        <div class="check"><h3><span class="badge sev-info">Review</span> Object-level authorisation (IDOR)</h3><p>Requires authenticated testing of record access.</p></div>
        <div class="check"><h3><span class="badge sev-medium">Partial</span> Secure session management</h3><p>Checks cookie flags and a session issued without login. Cannot detect session-ID regeneration or timeout.</p></div>
        <div class="check"><h3><span class="badge sev-info">Review</span> Password security (hashing)</h3><p>The hashing algorithm (Argon2/bcrypt) is server-side only.</p></div>
        <div class="check"><h3><span class="badge sev-info">Review</span> Secure password recovery</h3><p>Token mechanism is server-side only.</p></div>
        <div class="check"><h3><span class="badge sev-medium">Partial</span> Brute-force protection</h3><p>Detects a login form and CAPTCHA hint. Cannot confirm rate limiting or lockout thresholds.</p></div>
        <div class="check"><h3><span class="badge sev-medium">Partial</span> Secure file uploads</h3><p>Detects file-upload fields. Cannot verify server-side validation or storage location.</p></div>
        <div class="check"><h3><span class="badge sev-info">Review</span> Command injection prevention</h3><p>Not probed (would be invasive); requires code review.</p></div>
        <div class="check"><h3><span class="badge sev-info">Review</span> Secure API endpoints</h3><p>Requires authenticated API testing.</p></div>
        <div class="check"><h3><span class="badge sev-ok">Scanned</span> Security headers</h3><p>CSP, HSTS, X-Content-Type-Options, X-Frame-Options, Referrer-Policy, Permissions-Policy, CORS.</p></div>
        <div class="check"><h3><span class="badge sev-ok">Scanned</span> Error handling</h3><p>Flags stack traces, SQL errors and verbose error text leaked into the page.</p></div>
        <div class="check"><h3><span class="badge sev-info">Review</span> Secure password/account changes</h3><p>Reauthentication requirements are server-side only.</p></div>
        <div class="check"><h3><span class="badge sev-info">Review</span> Business logic protection</h3><p>Requires code review of prices, quantities, permissions, etc.</p></div>
        <div class="check"><h3><span class="badge sev-info">Review</span> Secure dependency management</h3><p>Version disclosure gives a hint; dependency scanning (SCA) is internal.</p></div>
    </section>

    <section>
        <h2>2. Hosting and server security</h2>
        <div class="check"><h3><span class="badge sev-ok">Scanned</span> HTTPS everywhere</h3><p>Checks the HTTP→HTTPS redirect and the HSTS header.</p></div>
        <div class="check"><h3><span class="badge sev-ok">Scanned</span> Secure TLS configuration</h3><p>Checks the negotiated TLS version/cipher and probes TLS 1.0/1.1.</p></div>
        <div class="check"><h3><span class="badge sev-ok">Scanned</span> Web application firewall (WAF)</h3><p>Detects Cloudflare, Akamai, Sucuri, Incapsula and AWS WAF signatures.</p></div>
        <div class="check"><h3><span class="badge sev-medium">Partial</span> Server firewall</h3><p>Detects open ports; cannot confirm firewall rules or which services are meant to be public.</p></div>
        <div class="check"><h3><span class="badge sev-info">Review</span> Hosting account protection</h3><p>cPanel/hosting-account MFA and access are account settings.</p></div>
        <div class="check"><h3><span class="badge sev-info">Review</span> Database isolation</h3><p>Server configuration; not visible externally.</p></div>
        <div class="check"><h3><span class="badge sev-medium">Partial</span> Secrets management</h3><p>Flags secrets leaked into the page; cannot confirm vaulting or file placement.</p></div>
        <div class="check"><h3><span class="badge sev-info">Review</span> Secure file permissions</h3><p>Filesystem permissions are not visible externally.</p></div>
        <div class="check"><h3><span class="badge sev-info">Review</span> Automated backups</h3><p>Hosting/configuration setting.</p></div>
        <div class="check"><h3><span class="badge sev-info">Review</span> Backup restoration testing</h3><p>Operational process.</p></div>
        <div class="check"><h3><span class="badge sev-medium">Partial</span> Software and server patching</h3><p>Version disclosure hints at outdated software; cannot confirm the patching cadence.</p></div>
        <div class="check"><h3><span class="badge sev-info">Review</span> Malware and intrusion monitoring</h3><p>Server-side process.</p></div>
    </section>

    <section>
        <h2>3. Privacy and personal information protection</h2>
        <div class="check"><h3><span class="badge sev-info">Review</span> Data minimisation</h3><p>What is collected is a policy decision, not externally visible.</p></div>
        <div class="check"><h3><span class="badge sev-ok">Scanned</span> Privacy policy</h3><p>Detects a privacy-policy link on the page.</p></div>
        <div class="check"><h3><span class="badge sev-ok">Scanned</span> Consent management</h3><p>Detects consent platforms and flags trackers loaded without one.</p></div>
        <div class="check"><h3><span class="badge sev-info">Review</span> Encryption at rest</h3><p>Database/volume encryption is not visible externally.</p></div>
        <div class="check"><h3><span class="badge sev-ok">Scanned</span> Encryption in transit</h3><p>TLS/HTTPS is checked (certificate, protocol, cipher).</p></div>
        <div class="check"><h3><span class="badge sev-info">Review</span> Data retention controls</h3><p>Retention and purging are policy/process.</p></div>
        <div class="check"><h3><span class="badge sev-info">Review</span> User data access and deletion</h3><p>Process; not externally visible.</p></div>
        <div class="check"><h3><span class="badge sev-medium">Partial</span> Privacy-conscious analytics</h3><p>Detects trackers and third-party hosts; cannot judge whether collection is necessary.</p></div>
        <div class="check"><h3><span class="badge sev-medium">Partial</span> Third-party data protection</h3><p>Detects third-party hosts; cannot assess their own security.</p></div>
        <div class="check"><h3><span class="badge sev-info">Review</span> Privacy breach response</h3><p>Operational/NDB process.</p></div>
    </section>

    <section>
        <h2>4. Monitoring, auditing and operational security</h2>
        <div class="check"><h3><span class="badge sev-info">Review</span> Security event logging</h3><p>Server-side.</p></div>
        <div class="check"><h3><span class="badge sev-info">Review</span> Audit trails</h3><p>Application-side.</p></div>
        <div class="check"><h3><span class="badge sev-info">Review</span> Real-time security alerts</h3><p>Process.</p></div>
        <div class="check"><h3><span class="badge sev-medium">Partial</span> Rate limiting and bot protection</h3><p>CAPTCHA and WAF are hints; cannot confirm rate limits.</p></div>
        <div class="check"><h3><span class="badge sev-medium">Partial</span> DDoS protection</h3><p>A WAF/CDN (Cloudflare) implies it; cannot confirm.</p></div>
        <div class="check"><h3><span class="badge sev-medium">Partial</span> DNS and domain protection</h3><p>Checks SPF/DMARC/CAA; DNSSEC and registrar MFA are not visible.</p></div>
        <div class="check"><h3><span class="badge sev-info">Review</span> Secure deployment process</h3><p>Process.</p></div>
        <div class="check"><h3><span class="badge sev-info">Review</span> Regular security testing</h3><p>This scan is a starting point; periodic pentests and retesting are a process.</p></div>
    </section>

    <p class="hint">Remediation guidance for every scanned finding is already included in the report itself, under each item's "Fix" line.</p>
</section>
<?php render_foot(); ?>
