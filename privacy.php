<?php
declare(strict_types=1);

require __DIR__ . '/inc/bootstrap.php';

render_head('Privacy policy');
?>
<section class="privacy">
    <h1>Privacy policy</h1>
    <p>
        HackText is a security-and-privacy scanner. It runs no analytics and
        no third-party trackers. It sets a cookie (<code>ht_visitor</code>) to
        remember your free scan and any scans you buy, a random device token
        cookie (<code>ht_device</code>) with a matching browser
        <code>localStorage</code> entry so a cleared cookie doesn’t reset the
        free scan, plus a session cookie if you log in as an admin.
    </p>

    <h2>One free scan</h2>
    <p>
        To enforce the one-free-scan limit, we keep a private server-side ledger
        (<code>data/free_claims.json</code>) holding only SHA-256 hashes of your
        IP address and device token, with the time the free scan was claimed. Raw
        IP addresses and raw device tokens are not stored in that ledger. It is
        used only to decide whether the free scan is still available, not for
        advertising. Clearing cookies alone won’t reset the free scan because
        the device token is also mirrored in browser localStorage.
    </p>

    <h2>Scans, credits and payments</h2>
    <p>
        Each visitor gets one free scan. After that, scans are bought in packs
        of <?= (int) stripe_credits() ?> for <?= e(stripe_price_label()) ?>.
        Card payments go through Stripe Checkout; Stripe handles the card
        details and HackText never sees them. For Stripe payments we store the
        Checkout session id and your remaining scan count, tied to the
        <code>ht_visitor</code> cookie.
    </p>
    <p>
        Alternatively, if the site offers a <strong>Buy Now</strong> button, it
        takes you to the site owner’s hosted payment link (for example PayPal or
        Stripe). HackText stores a pending payment claim with your visitor id,
        amount and scan pack until the owner confirms the payment, then adds the
        scans.
    </p>
    <p>
        For paid orders only, the admin keeps an activity log of payment events
        and paid scan credits: payment page clicks, provider responses, credits
        granted/spent/refunded, and the paid scan’s URL, score and issue list
        with its history id. Free scans are not logged. The log keeps the last
        10,000 events and is not shown publicly.
    </p>

    <h2>What happens when you run a scan</h2>
    <ul>
        <li>The scanner fetches the URL you provide and inspects its response.</li>
        <li>To find related pages, it looks up your domain’s public Certificate
            Transparency records (via Cert Spotter, with crt.sh as a fallback), probes a
            short list of common subdomain names in DNS, and fetches same-site links
            found on the submitted page (up to 60 pages, depth 3). The discovered
            subdomains and crawled pages are stored with the scan result and shown in
            the Site discovery section. If you use the HackText capture bookmarklet,
            those linked pages are fetched inside your browser with your session
            instead; HackText stores only their URL, title, HTTP status and depth,
            not their HTML.</li>
        <li>If you leave <strong>AI analysis</strong> enabled, a sanitised summary of
            that response (headers, cookies, forms, scripts, and a capped slice of
            the HTML) is sent to <strong>DeepSeek</strong>'s API to look for further
            issues. The page content is treated strictly as untrusted data, and your
            DeepSeek API key never leaves the server.</li>
        <li>Your scan history is kept only in this browser (localStorage) so you can
            reopen your scans. Clear it any time with the "Clear history" button.</li>
        <li>Each scan is also kept in a private, admin-only archive on the server so
            the site owner can review results and improve the scanner's rules. It is
            not shown to other visitors. The archive keeps the latest 500 scans;
            older entries drop off.</li>
        <li>Errors on the server (a failed scan, an invalid snapshot, a PHP warning or a
            browser error) are logged with the time and a little context — never passwords
            or tokens — so problems can be diagnosed. The error log keeps the last 500
            entries and can be cleared from the Errors page.</li>
    </ul>

    <h2>Turning the AI step off</h2>
    <p>
        Uncheck the <strong>AI analysis</strong> box on the scanner page to run the
        mechanical checks only - nothing is sent to DeepSeek.
    </p>

    <h2>What we do not collect</h2>
    <p>
        No personal data, no analytics, no third-party trackers, and no cross-site
        cookies. Scans never write to the target site.
    </p>
</section>
<?php render_foot(); ?>
