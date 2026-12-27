<?php
declare(strict_types=1);

/**
 * The scan engine. Every check is read-only and non-destructive. The two
 * "active" checks (reflected-input and SQL-error detection) only use an inert
 * marker and a single quote - no exploit payloads, nothing is written back.
 */

require_once __DIR__ . '/http.php';

/** One finding: severity is high|medium|low|info|ok. */
function finding(string $severity, string $title, string $detail = '', string $fix = ''): array
{
    return ['severity' => $severity, 'title' => $title, 'detail' => $detail, 'fix' => $fix];
}

/** A passing check (shown green, never lowers the score). */
function okf(string $title, string $detail = ''): array
{
    return finding('ok', $title, $detail, '');
}

/**
 * Plain-language "this might be a false positive" notes for findings that rely
 * on what can be seen from outside. Shown in the UI and in the text/PDF report.
 */
function add_finding_caveats(array $groups): array
{
    $exact = [
        'Login form has no visible CAPTCHA' => "No CAPTCHA in the page does not mean the login is unprotected. Rate limiting and lockouts happen on the server, where the scanner can't see them.",
        'File upload form present' => "The scanner can't see server-side checks (file type, size, renaming) — you may already have them. This is a reminder to check, not proof something is wrong.",
        'Form(s) without a visible CSRF token' => "The scanner only looks for a hidden token field. Some sites protect forms another way (cookies, headers or server-side checks), so this could be a false alarm.",
        'No privacy-policy link found' => "The link may be added by JavaScript or live at a common path like /privacy. Check your site before treating this as missing.",
        'Trackers present with no consent platform' => "A consent tool may load in a way the scanner can't see (from another script or domain). Confirm before adding one.",
        'Session cookie set with no login form' => "This can be normal — a session may be started for forms, a cart or a CMS. Check whether your site needs it.",
        'No admin entry point visible' => "This only means no admin/login link appeared in this page's HTML. Hidden admin pages or server-side rules may protect one the scanner can't see.",
        'No tracking scripts detected' => "This only checks script file names. Trackers loaded from other domains or with different names may be missed.",
        'No known third-party trackers detected' => "This only looks for common tracker domains in the page. Trackers loaded another way may be missed.",
        'No obvious fingerprinting' => "This only looks for common patterns in inline scripts. Fingerprinting can also happen in external code the scanner can't inspect.",
        'No CORS headers (same-origin by default)' => "This only checks this page's response. Other URLs (like APIs) may have their own CORS settings.",
        'No query parameters to test' => "This is a scanner limitation, not a problem with your site.",
        'Responses differ between requests' => "Pages can change for harmless reasons (time, nonces, A/B tests), so findings from this scan may be less reliable.",
        'No security.txt' => "The scanner only looked at /.well-known/security.txt and /security.txt. The file could still exist elsewhere.",
        'No CAA record' => "DNS answers can be cached — if you just added one, wait a little and re-scan.",
        'No SPF record' => "DNS answers can be cached — if you just added one, wait a little and re-scan.",
        'No DMARC record' => "DNS answers can be cached — if you just added one, wait a little and re-scan.",
        'No obvious injection reflection or SQL errors' => "Only the URL parameters were tested (not forms or headers), so this does not prove the site is free of injection bugs.",
        'No inline scripts or event handlers' => "This only sees the HTML as sent. Scripts and handlers added by external JavaScript at run time are not visible.",
        'No third-party resource hosts' => "This only checks a list of common CDN and font hosts; other third-party hosts could exist.",
    ];
    $prefixes = [
        'Open port ' => "The scanner can only test from where it runs. On shared hosting the service may belong to the host, and a port reachable here may be blocked from the internet.",
        'Input reflected for parameter' => "Echoing a test value back can be harmless. A developer should confirm whether the input is properly escaped.",
        'Possible SQL injection' => "The database error after a quote is a strong hint, but it can have other causes. Confirm before treating it as exploitable.",
    ];

    foreach ($groups as $gi => $group) {
        foreach (($group['findings'] ?? []) as $fi => $f) {
            if (!is_array($f) || !empty($f['caveat'])) {
                continue;
            }
            $title = (string) ($f['title'] ?? '');
            $text = $exact[$title] ?? '';
            if ($text === '') {
                foreach ($prefixes as $prefix => $caveat) {
                    if (str_starts_with($title, $prefix)) {
                        $text = $caveat;
                        break;
                    }
                }
            }
            if ($text !== '') {
                $groups[$gi]['findings'][$fi]['caveat'] = $text;
            }
        }
    }
    return $groups;
}

function scan_error(string $message): array
{
    return ['ok' => false, 'error' => $message];
}

function score_grade(int $score): string
{
    if ($score >= 90) return 'A';
    if ($score >= 75) return 'B';
    if ($score >= 60) return 'C';
    if ($score >= 45) return 'D';
    return 'F';
}

function is_ssl_error(int $errno): bool
{
    return in_array($errno, [35, 51, 58, 60, 66, 82, 83], true);
}

function friendly_curl_error(int $errno, string $error): string
{
    return match ($errno) {
        6   => 'the host name could not be resolved.',
        7   => 'the server could not be reached.',
        28  => 'the request timed out.',
        47  => 'too many redirects.',
        35, 51, 58, 60, 66 => 'there is a TLS certificate problem (' . ($error !== '' ? $error : 'untrusted certificate') . ').',
        default => ($error !== '' ? $error : 'unknown error ' . $errno) . '.',
    };
}

/** Build the scheme://host[:port] origin from a URL. */
function origin_of(string $url): string
{
    $p = parse_url($url);
    $origin = ($p['scheme'] ?? 'https') . '://' . ($p['host'] ?? '');
    if (!empty($p['port'])) {
        $origin .= ':' . (int) $p['port'];
    }
    return $origin;
}

/* ------------------------------------------------------------------ *
 * HTTPS / TLS
 * ------------------------------------------------------------------ */

function check_https(array $ctx): array
{
    $findings = [];
    $scheme = (string) $ctx['scheme'];
    $origin = origin_of($ctx['final_url']);

    if ($scheme === 'http') {
        // Does https work at all? Probe the same host over TLS (not http again).
        $port = parse_url($ctx['final_url'], PHP_URL_PORT);
        $httpsUrl = 'https://' . $ctx['host'] . ($port !== null ? ':' . $port : '') . '/';
        $https = http_fetch($httpsUrl, ['follow' => false]);
        if ($https['status'] > 0 || $https['errno'] === 0) {
            $findings[] = finding(
                'high',
                'HTTPS works but the site is served over plain HTTP',
                'The page is reachable on HTTPS, but this URL uses http:// and does not upgrade, so traffic is unencrypted.',
                'Redirect every http:// request to https:// and set an HSTS header.'
            );
        } else {
            $findings[] = finding(
                'high',
                'No HTTPS - traffic is unencrypted',
                'The site is only reachable over plain HTTP. Passwords, cookies and private content travel in clear text.',
                'Enable TLS (HTTPS) on the server and redirect http:// to https://.'
            );
        }
        $findings = array_merge($findings, ht_logged_check('check_hsts', $ctx));
        return $findings;
    }

    // https target: certificate expiry.
    $cert = $ctx['cert'];
    if (is_array($cert)) {
        $days = $cert['expiring_days'];
        if ($days !== null) {
            if ($days < 0) {
                $findings[] = finding('high', 'TLS certificate has expired', 'The certificate expired on ' . ($cert['expire_str'] ?: 'an unknown date') . '.', 'Renew the certificate now.');
            } elseif ($days < 14) {
                $findings[] = finding('medium', 'TLS certificate expires in ' . $days . ' day' . ($days === 1 ? '' : 's'), 'It expires on ' . ($cert['expire_str'] ?: 'an unknown date') . '.', 'Renew the certificate before it lapses.');
            } elseif ($days < 30) {
                $findings[] = finding('low', 'TLS certificate expires in ' . $days . ' days', 'It expires on ' . ($cert['expire_str'] ?: 'an unknown date') . '.', 'Schedule a renewal.');
            }
        }
    }

    // Does http:// redirect to https://?
    $httpProbe = http_fetch(str_replace('https://', 'http://', $origin) . '/', ['follow' => false]);
    $location = header_first($httpProbe['headers'], 'location');
    $redirectsToHttps = in_array($httpProbe['status'], [301, 302, 303, 307, 308], true)
        && $location !== ''
        && strtolower((string) parse_url($location, PHP_URL_SCHEME)) === 'https';
    if ($redirectsToHttps) {
        $findings[] = okf('HTTP redirects to HTTPS', 'Plain http:// requests are redirected to the secure site.');
    } elseif ($httpProbe['status'] === 0 || $httpProbe['status'] >= 400) {
        $findings[] = finding(
            'info',
            'HTTP is unavailable (no plaintext content)',
            'The http:// request returned ' . ($httpProbe['status'] ? 'HTTP ' . $httpProbe['status'] : 'an error') . ', so the site does not serve content over plain HTTP (though it also does not redirect).',
            'Optionally add an http:// to https:// redirect for cleanliness.'
        );
    } else {
        $findings[] = finding(
            'medium',
            'HTTP does not redirect to HTTPS',
            'A visitor (or attacker) can reach the site over unencrypted http://, allowing a downgrade or cookie theft if HSTS is absent.',
            'Redirect every http:// request to https://.'
        );
    }

    $findings = array_merge($findings, ht_logged_check('check_hsts', $ctx));
    return $findings;
}

function check_hsts(array $ctx): array
{
    $findings = [];
    $hsts = header_first($ctx['headers'], 'strict-transport-security');
    if ($hsts === '') {
        $findings[] = finding(
            'medium',
            'Missing Strict-Transport-Security (HSTS)',
            'Without HSTS the browser will happily use http:// first, which lets an attacker strip encryption on the first visit.',
            "Send the header: Strict-Transport-Security: max-age=31536000; includeSubDomains"
        );
        return $findings;
    }
    $lower = strtolower($hsts);
    $maxAge = 0;
    if (preg_match('~max-age\s*=\s*(\d+)~i', $hsts, $m)) {
        $maxAge = (int) $m[1];
    }
    $subdomains = str_contains($lower, 'includesubdomains');
    $preload = str_contains($lower, 'preload');
    if ($maxAge >= 15552000 && $subdomains) {
        $findings[] = okf('HSTS present and strong', 'max-age=' . $maxAge . ' with includeSubDomains.');
    } elseif ($maxAge > 0 && $maxAge < 15552000) {
        $findings[] = finding('low', 'HSTS max-age is short', 'max-age=' . $maxAge . ' seconds protects for less than the recommended 6 months.', 'Use max-age=31536000 (a year) with includeSubDomains.');
    } elseif (!$subdomains) {
        $findings[] = finding('low', 'HSTS is missing includeSubDomains', 'Subdomains remain reachable over http://.', 'Add includeSubDomains to the HSTS header.');
    }
    if ($preload) {
        $findings[] = okf('HSTS preload is set', 'The domain can be added to the browser preload list.');
    }
    return $findings;
}

/* ------------------------------------------------------------------ *
 * TLS version / cipher negotiation
 * ------------------------------------------------------------------ */

/**
 * Open a TLS connection and read the negotiated protocol and cipher. This is
 * the only reliable way to see which TLS version the server actually picks.
 */
function check_tls_version(array $ctx): array
{
    $findings = [];
    if (($ctx['scheme'] ?? '') !== 'https') {
        return $findings; // plain-HTTP targets are already flagged elsewhere
    }
    $host = (string) ($ctx['host'] ?? '');
    if ($host === '') {
        return $findings;
    }
    $port = (int) (parse_url($ctx['final_url'], PHP_URL_PORT) ?: 443);

    $context = stream_context_create([
        'ssl' => [
            'verify_peer' => false,
            'verify_peer_name' => false,
            'allow_self_signed' => true,
            'SNI_enabled' => true,
            'peer_name' => $host,
        ],
    ]);
    $errno = 0;
    $errstr = '';
    $conn = @stream_socket_client("ssl://{$host}:{$port}", $errno, $errstr, 10, STREAM_CLIENT_CONNECT, $context);
    if ($conn === false) {
        return $findings; // could not negotiate TLS for a version probe - not critical
    }
    $meta = stream_get_meta_data($conn);
    fclose($conn);

    $protocol = (string) ($meta['crypto']['protocol'] ?? '');
    $cipher = (string) ($meta['crypto']['cipher_name'] ?? '');
    if ($protocol === '') {
        return $findings;
    }

    if (preg_match('~1\.0|1\.1~', $protocol)) {
        $findings[] = finding(
            'high',
            'TLS ' . $protocol . ' in use (obsolete)',
            'The server negotiated ' . $protocol . ', which is deprecated and open to modern attacks.',
            'Disable TLS 1.0 and 1.1 and allow only TLS 1.2 and 1.3.'
        );
    } elseif (stripos($protocol, '1.3') !== false) {
        $findings[] = okf('TLS ' . $protocol . ' in use', 'Negotiated ' . $protocol . ' with cipher ' . ($cipher !== '' ? $cipher : 'unknown') . '.');
    } else {
        $findings[] = finding('low', 'TLS ' . $protocol . ' in use (1.3 preferred)', 'Negotiated ' . $protocol . ' with cipher ' . ($cipher !== '' ? $cipher : 'unknown') . '. TLS 1.3 is newer and faster.', 'Enable TLS 1.3 on the server where possible.');
    }

    if ($cipher !== '' && preg_match('~(RC4|DES|3DES|NULL|EXPORT|ANON|MD5)~i', $cipher)) {
        $findings[] = finding('medium', 'Weak TLS cipher negotiated', 'The connection used cipher "' . $cipher . '", which is weak or broken.', 'Enable only modern AEAD suites (AES-GCM, ChaCha20-Poly1305) and disable legacy ciphers.');
    }

    return $findings;
}

/* ------------------------------------------------------------------ *
 * Open ports
 * ------------------------------------------------------------------ */

function port_services(): array
{
    return [
        21 => 'FTP',
        22 => 'SSH',
        80 => 'HTTP',
        443 => 'HTTPS',
        3306 => 'MySQL',
        5432 => 'PostgreSQL',
        8080 => 'HTTP (alt)',
        8443 => 'HTTPS (alt)',
    ];
}

function check_ports(array $ctx): array
{
    $findings = [];
    $host = (string) ($ctx['host'] ?? '');
    if ($host === '' || !function_exists('fsockopen')) {
        return [finding('info', 'Port scan unavailable', 'The server cannot run a TCP port scan.', '')];
    }
    $isSelf = false;
    foreach ([($_SERVER['SERVER_NAME'] ?? ''), ($_SERVER['HTTP_HOST'] ?? '')] as $selfName) {
        $selfName = strtolower(trim(explode(':', (string) $selfName)[0]));
        if ($selfName !== '' && $selfName === strtolower($host)) {
            $isSelf = true;
        }
    }

    $open = [];
    foreach (port_services() as $port => $name) {
        $errno = 0;
        $errstr = '';
        $fp = @fsockopen($host, $port, $errno, $errstr, 1.0);
        if ($fp !== false) {
            $open[$port] = $name;
            fclose($fp);
        }
    }

    foreach ($open as $port => $name) {
        $findings[] = finding(
            'info',
            'Open port ' . $port . ' (' . $name . ')',
            'TCP port ' . $port . ' is reachable. On shared hosting the port may belong to the host rather than your own site.',
            'No action needed unless the service is unexpected or unnecessary.'
        );
    }
    if ($open === []) {
        $findings[] = okf('No common ports open', 'None of the checked common ports responded to a TCP connect.');
    }
    if ($isSelf && $open !== []) {
        $findings[] = finding('info', 'Port check ran on the target\'s own server', 'The scanner and the target are the same host, so a locally reachable port may not be exposed to the internet.', 'Check the port from an outside network before acting on it.');
    }
    return $findings;
}

/* ------------------------------------------------------------------ *
 * Security headers
 * ------------------------------------------------------------------ */

function check_headers(array $ctx): array
{
    $findings = [];
    $h = $ctx['headers'];

    // Content-Security-Policy (HTTP header, with a <meta> tag as a weaker fallback).
    $csp = header_first($h, 'content-security-policy');
    $cspReportOnly = header_first($h, 'content-security-policy-report-only');
    $cspMeta = false;
    if ($csp === '') {
        $body = (string) ($ctx['body'] ?? '');
        if ($body !== '' && preg_match('~<meta\b[^>]*content-security-policy[^>]*>~i', $body)) {
            $cspMeta = true;
        }
    }
    if ($csp === '' && !$cspMeta && $cspReportOnly !== '') {
        $findings[] = finding(
            'low',
            'CSP is report-only (not enforced)',
            'A Content-Security-Policy-Report-Only header is present, but it only reports violations and does not block anything.',
            'Move the policy to an enforcing Content-Security-Policy header once you have confirmed it is safe.'
        );
    } elseif ($csp === '' && !$cspMeta) {
        $findings[] = finding(
            'medium',
            'No Content-Security-Policy (CSP)',
            'CSP is your main defence against injected scripts (XSS). Without it, a single injection point can run arbitrary JavaScript.',
            "Add a CSP header, e.g. Content-Security-Policy: default-src 'self'"
        );
    } elseif ($csp === '' && $cspMeta) {
        $findings[] = finding(
            'low',
            'CSP is only a <meta> tag (no HTTP header)',
            'A Content-Security-Policy is present only as a <meta> tag, which is weaker and cannot set frame-ancestors or sandbox.',
            'Send the CSP as an HTTP header as well as the meta tag.'
        );
    } else {
        $weak = [];
        $severe = [];
        if (stripos($csp, 'unsafe-inline') !== false) {
            $weak[] = "allows 'unsafe-inline'";
        }
        if (stripos($csp, 'unsafe-eval') !== false) {
            $severe[] = "allows 'unsafe-eval'";
        }
        // Only a bare "*" (any source) is dangerous; a subdomain wildcard like *.cdn.example is normal.
        if (preg_match('~(?:^|;)\s*(?:default-src|script-src)\b[^;]*?\*(?!\.)~i', $csp)) {
            $severe[] = 'uses a wildcard (*) source';
        }
        // A scheme-only source such as "connect-src https:" allows ANY host with that scheme.
        if (preg_match('~(https?):(?=\s|;|$)~i', $csp)) {
            $weak[] = 'uses a scheme-only source (any https host)';
        }
        if ($severe !== [] || $weak !== []) {
            $all = array_merge($severe, $weak);
            $severity = $severe !== [] ? 'medium' : 'low';
            $findings[] = finding($severity, 'Content-Security-Policy is weak', 'CSP is present but ' . implode(', ', $all) . ', which greatly reduces its protection.', "Tighten the policy and prefer nonces or hashes over 'unsafe-inline'.");
        } else {
            $findings[] = okf('Content-Security-Policy present', 'A CSP header is set without obvious wildcards or unsafe keywords.');
        }
    }

    // X-Content-Type-Options
    $xcto = strtolower(header_first($h, 'x-content-type-options'));
    if ($xcto === 'nosniff') {
        $findings[] = okf('X-Content-Type-Options: nosniff', 'The browser will not guess content types (MIME sniffing is blocked).');
    } else {
        $findings[] = finding('low', 'Missing X-Content-Type-Options', 'Without nosniff a browser may interpret a file as HTML/script when it is not.', 'Send: X-Content-Type-Options: nosniff');
    }

    // Clickjacking / framing
    $xfo = header_first($h, 'x-frame-options');
    $frameAncestors = preg_match('~(?:^|;)\s*frame-ancestors\b~i', $csp);
    if ($xfo === '' && !$frameAncestors) {
        $findings[] = finding(
            'medium',
            'No clickjacking protection',
            'The page can be framed by another site (neither X-Frame-Options nor CSP frame-ancestors is set), so a malicious site could overlay it with fake buttons.',
            "Send X-Frame-Options: DENY or add 'frame-ancestors 'none'' to your CSP."
        );
    } elseif ($xfo === '' && $frameAncestors) {
        $findings[] = okf('Clickjacking protected by CSP', "CSP frame-ancestors is set (no X-Frame-Options header, which is fine).");
    } else {
        $findings[] = okf('X-Frame-Options is set', $xfo);
    }

    // Permissions-Policy
    $pp = header_first($h, 'permissions-policy');
    if ($pp === '') {
        $findings[] = finding(
            'low',
            'Missing Permissions-Policy',
            'The browser grants camera, microphone and location by default; a policy lets you restrict what your pages may use.',
            "Send e.g. Permissions-Policy: camera=(), microphone=(), geolocation=()"
        );
    } else {
        $findings[] = okf('Permissions-Policy present', 'Browser feature permissions are restricted.');
    }

    // Cross-origin isolation headers (informational)
    $coop = header_first($h, 'cross-origin-opener-policy');
    $corp = header_first($h, 'cross-origin-resource-policy');
    if ($coop === '' && $corp === '') {
        $findings[] = finding('info', 'No Cross-Origin-Opener/Resource-Policy', 'These headers harden against cross-origin data leaks; not every site needs them.', 'Consider COOP/CORP when you handle sensitive data in the browser.');
    }

    return $findings;
}

/* ------------------------------------------------------------------ *
 * Cookies
 * ------------------------------------------------------------------ */

function parse_cookies(array $headers): array
{
    $cookies = [];
    foreach (header_all($headers, 'set-cookie') as $raw) {
        $parts = array_map('trim', explode(';', $raw));
        $first = array_shift($parts) ?? '';
        $eq = strpos($first, '=');
        $name = $eq === false ? $first : substr($first, 0, $eq);
        $lower = strtolower(implode(';', $parts));
        $cookies[] = [
            'name' => $name,
            'secure' => str_contains($lower, 'secure'),
            'httponly' => str_contains($lower, 'httponly'),
            'samesite' => preg_match('~samesite\s*=\s*(\w+)~i', implode(';', $parts), $m) ? strtolower($m[1]) : null,
            'raw' => $raw,
        ];
    }
    return $cookies;
}

function looks_like_session(string $name): bool
{
    return (bool) preg_match('~(session|sess|sid|token|auth|jwt|login|phpsessid|csrf)~i', $name);
}

function check_cookies(array $ctx): array
{
    $findings = [];
    $cookies = parse_cookies($ctx['headers']);
    if ($cookies === []) {
        return [okf('No cookies set', 'The response sets no cookies, which is good for privacy.')];
    }
    $https = ($ctx['scheme'] ?? '') === 'https';
    foreach ($cookies as $cookie) {
        $name = $cookie['name'];
        $label = $name === '' ? '(unnamed cookie)' : $name;
        if (!$cookie['secure']) {
            $findings[] = finding(
                $https ? 'high' : 'medium',
                'Cookie "' . $label . '" is missing the Secure flag',
                $https
                    ? 'This cookie is set over HTTPS but can also be sent over plain HTTP, where it can be read on the wire.'
                    : 'This cookie can be sent over plain HTTP and read on the wire.',
                'Set the Secure flag on every cookie (and serve the whole site over HTTPS).'
            );
        }
        if (!$cookie['httponly']) {
            $findings[] = finding(
                looks_like_session($name) ? 'medium' : 'low',
                'Cookie "' . $label . '" is missing HttpOnly',
                'JavaScript on the page can read this cookie, so an XSS bug can steal the session.',
                'Set the HttpOnly flag on cookies that JavaScript never needs.'
            );
        }
        if ($cookie['samesite'] === null) {
            $findings[] = finding(
                looks_like_session($name) ? 'medium' : 'low',
                'Cookie "' . $label . '" has no SameSite attribute',
                'Without SameSite the browser may attach this cookie to cross-site requests, enabling CSRF and some info leaks.',
                "Set SameSite=Lax (or Strict) on the cookie."
            );
        } elseif ($cookie['samesite'] === 'none' && !$cookie['secure']) {
            $findings[] = finding('medium', 'Cookie "' . $label . '" uses SameSite=None without Secure', 'Browsers reject SameSite=None cookies that are not Secure, so it may be dropped.', "Add the Secure flag (SameSite=None requires it).");
        }
    }
    if ($findings === []) {
        $findings[] = okf('Cookie flags look good', 'All cookies have Secure, HttpOnly and a SameSite value.');
    }
    return $findings;
}

/* ------------------------------------------------------------------ *
 * Information disclosure
 * ------------------------------------------------------------------ */

function check_disclosure(array $ctx): array
{
    $findings = [];
    $h = $ctx['headers'];

    $server = header_first($h, 'server');
    if ($server !== '' && preg_match('~/(\d+\.\d+)~', $server)) {
        $findings[] = finding('low', 'Server version is disclosed', 'The Server header reveals the exact version (' . $server . '), which helps an attacker pick known exploits.', 'Strip the version from the Server header (or remove it).');
    } elseif ($server !== '') {
        $findings[] = okf('Server header is generic', 'Server: ' . $server . ' (no version number).');
    }

    foreach ([
        'x-powered-by' => 'Technology stack is disclosed',
        'x-aspnet-version' => 'ASP.NET version is disclosed',
        'x-aspnetmvc-version' => 'ASP.NET MVC version is disclosed',
        'x-generator' => 'Content-management system is disclosed',
        'x-runtime' => 'Application runtime is disclosed',
    ] as $header => $title) {
        $value = header_first($h, $header);
        if ($value !== '') {
            $findings[] = finding('low', $title, 'The ' . $header . ' header reveals "' . $value . '", which tells an attacker which software and version you run.', 'Remove this header (each server/proxy has a setting for it).');
        }
    }

    return $findings;
}

/* ------------------------------------------------------------------ *
 * Privacy & tracking
 * ------------------------------------------------------------------ */

function tracker_needles(): array
{
    return [
        'Google Analytics' => ['google-analytics.com', 'googletagmanager.com'],
        'Google Ads / DoubleClick' => ['doubleclick.net', 'googlesyndication.com', 'googleadservices.com', 'adsbygoogle'],
        'Facebook Pixel' => ['facebook.net', 'connect.facebook.net', 'fbq('],
        'Hotjar' => ['hotjar.com'],
        'Mixpanel' => ['mixpanel.com'],
        'Segment' => ['segment.io', 'segment.com/analytics'],
        'Amplitude' => ['amplitude.com'],
        'FullStory' => ['fullstory.com'],
        'Microsoft Clarity' => ['clarity.ms', 'microsoft.com/clarity'],
        'TikTok Pixel' => ['analytics.tiktok.com'],
        'LinkedIn Insight' => ['px.ads.linkedin.com', 'snap.licdn.com'],
        'Criteo' => ['criteo.com', 'criteo.net'],
        'Taboola' => ['taboola.com'],
        'Outbrain' => ['outbrain.com'],
        'comScore' => ['scorecardresearch.com'],
        'Quantcast' => ['quantserve.com'],
        'AddThis' => ['addthis.com'],
        'Cloudflare Insights' => ['cloudflareinsights.com'],
        'Matomo' => ['matomo.', 'piwik.'],
        'Plausible' => ['plausible.io'],
    ];
}

function trackers_found(array $ctx): array
{
    $haystacks = [
        strtolower((string) $ctx['body']),
        strtolower(implode(' ', $ctx['external_hosts'] ?? [])),
    ];
    $found = [];
    foreach (tracker_needles() as $label => $needles) {
        foreach ($needles as $needle) {
            foreach ($haystacks as $hay) {
                if ($needle !== '' && str_contains($hay, $needle)) {
                    $found[] = $label;
                    continue 3;
                }
            }
        }
    }
    return array_values(array_unique($found));
}

function check_privacy(array $ctx): array
{
    $findings = [];
    $h = $ctx['headers'];

    // Referrer-Policy
    $rp = strtolower(header_first($h, 'referrer-policy'));
    if ($rp === '') {
        $findings[] = finding(
            'low',
            'No Referrer-Policy',
            'When a visitor follows a link, the browser may send the full page URL (including query strings) to the next site.',
            "Send Referrer-Policy: strict-origin-when-cross-origin or no-referrer."
        );
    } elseif (in_array($rp, ['no-referrer', 'same-origin'], true)) {
        $findings[] = okf('Referrer-Policy is privacy-friendly', 'Referrer-Policy: ' . $rp);
    } elseif (str_contains($rp, 'unsafe-url')) {
        $findings[] = finding('low', 'Referrer-Policy leaks the full URL', 'Referrer-Policy: unsafe-url sends the complete URL to third parties.', 'Switch to strict-origin-when-cross-origin or no-referrer.');
    } else {
        $findings[] = okf('Referrer-Policy is set', 'Referrer-Policy: ' . $rp);
    }

    // Third-party trackers
    $trackers = trackers_found($ctx);
    if ($trackers !== []) {
        $count = count($trackers);
        $findings[] = finding(
            $count >= 3 ? 'medium' : 'low',
            $count . ' third-party tracker' . ($count === 1 ? '' : 's') . ' detected',
            'Found: ' . implode(', ', $trackers) . '. These share visitor data with third parties, a privacy consideration.',
            'Keep only the trackers you truly need, self-host analytics, and disclose them in your privacy policy.'
        );
    } else {
        $findings[] = okf('No known third-party trackers detected', 'No common analytics or ad trackers were found in the page.');
    }

    // Third-party content in general (info)
    $hosts = array_values(array_filter((array) ($ctx['external_hosts'] ?? [])));
    if (count($hosts) > 4) {
        $findings[] = finding('info', 'Many third-party hosts referenced', 'The page loads content from ' . count($hosts) . ' different external hosts, widening the data-sharing surface.', 'Review which third parties are necessary and what data they receive.');
    }

    if (header_first($h, 'clear-site-data') !== '') {
        $findings[] = okf('Clear-Site-Data is set', 'The site can ask the browser to clear stored data on logout.');
    }

    return $findings;
}

/* ------------------------------------------------------------------ *
 * Exposed files & directory listing
 * ------------------------------------------------------------------ */

function sensitive_paths(): array
{
    return [
        '/.env' => 'high', '/.env.local' => 'high', '/.env.production' => 'high', '/.env.backup' => 'high',
        '/.git/config' => 'high', '/.git/HEAD' => 'high',
        '/wp-config.php.bak' => 'high', '/wp-config.php~' => 'high', '/wp-config.php.old' => 'high', '/wp-config.php.save' => 'high',
        '/config.php.bak' => 'high', '/config.local.php' => 'high', '/config.php~' => 'high', '/config.inc.php' => 'medium',
        '/backup.zip' => 'high', '/backup.sql' => 'high', '/backup.tar.gz' => 'high', '/db.sql' => 'high', '/database.sql' => 'high', '/dump.sql' => 'high',
        '/.htaccess' => 'medium', '/web.config' => 'medium',
        '/phpinfo.php' => 'medium', '/info.php' => 'low', '/test.php' => 'low',
        '/server-status' => 'medium', '/server-info' => 'medium',
        '/debug.log' => 'medium', '/error_log' => 'medium', '/error.log' => 'medium', '/.DS_Store' => 'low',
        '/crossdomain.xml' => 'low', '/clientaccesspolicy.xml' => 'low',
        '/robots.txt' => 'info', '/sitemap.xml' => 'info',
    ];
}

function check_files(array $ctx): array
{
    $findings = [];
    $origin = origin_of($ctx['final_url']);
    $delay = (int) cfg('request_delay_ms', 120);
    $cap = (int) cfg('max_file_check_bytes', 65536);
    // Soft-404 guard: some dev servers (e.g. `php -S`) serve the homepage for
    // any extensionless path, which looks like a 200 but is not a real file.
    $homeFingerprint = substr((string) $ctx['body'], 0, 80);

    foreach (sensitive_paths() as $path => $severity) {
        usleep($delay * 1000);
        $res = http_fetch($origin . $path, ['max_bytes' => $cap]);
        if ($res['status'] === 200) {
            if ($homeFingerprint !== '' && substr((string) $res['body'], 0, 80) === $homeFingerprint) {
                continue; // homepage served for a missing path - not a real file
            }
            if ($severity === 'info') {
                $findings[] = finding('info', 'Public file: ' . $path, 'This file is publicly reachable. For robots.txt/sitemap this is normal; for others it may expose information.', 'Review whether this file should be public.');
            } else {
                $findings[] = finding(
                    $severity,
                    'Sensitive file exposed: ' . $path,
                    'The path ' . $path . ' returned HTTP 200, so it can be downloaded by anyone.',
                    'Block this path at the server (deny in .htaccess/nginx), and rotate any secrets it contained.'
                );
            }
        } elseif ($res['status'] === 403) {
            // Protected - good. Only note the most sensitive ones.
            if (in_array($path, ['/.env', '/.git/config', '/.htaccess', '/web.config'], true)) {
                $findings[] = okf($path . ' is blocked', 'Returns 403, so the server is protecting it.');
            }
        }
    }

    // Directory listing
    $dirs = ['/assets/', '/uploads/', '/images/', '/css/', '/js/', '/admin/', '/backup/', '/wp-content/uploads/'];
    $listMarkers = ['<title>index of', 'index of /', 'parent directory', '[to parent directory]', 'directory listing'];
    foreach ($dirs as $dir) {
        usleep($delay * 1000);
        $res = http_fetch($origin . $dir, ['max_bytes' => $cap]);
        if ($res['status'] === 200) {
            $lower = strtolower((string) $res['body']);
            foreach ($listMarkers as $marker) {
                if (str_contains($lower, $marker)) {
                    $findings[] = finding('low', 'Directory listing enabled: ' . $dir, 'The server shows a list of files in this directory, which may reveal private or unlinked files.', 'Turn off directory indexes (Options -Indexes) or add an index file.');
                    break;
                }
            }
        }
    }

    if ($findings === []) {
        $findings[] = okf('No exposed sensitive files or directory listings', 'Common risky paths return 404 or are blocked.');
    }
    return $findings;
}

/* ------------------------------------------------------------------ *
 * Injection detection (safe: inert marker + single quote only)
 * ------------------------------------------------------------------ */

function check_injection(array $ctx): array
{
    $findings = [];
    $p = parse_url($ctx['final_url']);
    $query = $p['query'] ?? '';
    if ($query === '') {
        return [finding('info', 'No query parameters to test', 'The scanned URL has no query string, so reflected-input and SQL-error tests were skipped. Form-based inputs are not probed automatically.', 'To test form inputs, open the page and run it through a dedicated scanner.')];
    }
    parse_str($query, $params);
    $keys = array_slice(array_keys($params), 0, 6);
    $base = (($p['scheme'] ?? 'https') . '://' . ($p['host'] ?? '') . (isset($p['port']) ? ':' . $p['port'] : '') . ($p['path'] ?? '/'));
    $delay = (int) cfg('request_delay_ms', 120);

    foreach ($keys as $key) {
        // 1) reflected input (possible XSS)
        $marker = 'ht' . bin2hex(random_bytes(4));
        $testParams = $params;
        $testParams[$key] = $marker;
        usleep($delay * 1000);
        $res = http_fetch($base . '?' . http_build_query($testParams));
        if (str_contains((string) $res['body'], $marker)) {
            $findings[] = finding(
                'medium',
                'Input reflected for parameter "' . $key . '" (possible reflected XSS)',
                'A test value for "' . $key . '" was echoed back into the page. This can mean the input is printed without escaping, which is the basis of reflected cross-site scripting.',
                'HTML-escape every output with htmlspecialchars(...), and use a CSP as a second line of defence.'
            );
        }

        // 2) SQL error detection
        usleep($delay * 1000);
        $testParams = $params;
        $testParams[$key] = (string) $testParams[$key] . "'";
        $res = http_fetch($base . '?' . http_build_query($testParams));
        $sqlHit = sql_error_signature((string) $res['body']);
        if ($sqlHit !== '') {
            $findings[] = finding(
                'high',
                'Possible SQL injection in parameter "' . $key . '"',
                'Adding a single quote produced a database error (' . $sqlHit . '), which strongly suggests the input is used in a query without parameterisation.',
                'Use parameterised queries (PDO prepared statements) for every query and never concatenate input into SQL.'
            );
        } elseif (php_error_signature((string) $res['body'])) {
            $findings[] = finding('low', 'Application errors are leaked', 'Probing parameter "' . $key . '" produced a verbose PHP/application error in the response, which gives an attacker information.', 'Turn off display_errors in production and show a generic error page instead.');
        }
    }

    if ($findings === []) {
        $findings[] = okf('No obvious injection reflection or SQL errors', 'The tested parameters were not reflected and did not produce SQL or verbose errors.');
    }
    return $findings;
}

function sql_error_signature(string $body): string
{
    $patterns = [
        'SQL syntax', 'mysql_fetch', 'mysql_num_rows', 'mysqli_', 'PDOException',
        'PostgreSQL', 'Postgres', 'SQLite', 'ORA-[0-9]{4,5}', 'Microsoft OLE DB',
        'ODBC Driver', 'Unclosed quotation mark', 'syntax error at or near',
        'Warning: mysql', 'supplied argument is not a valid MySQL', 'SQLSTATE',
        'you have an error in your SQL syntax', 'Fatal error: Uncaught PDOException',
    ];
    foreach ($patterns as $pattern) {
        if (preg_match('~' . preg_quote($pattern, '~') . '~i', $body)) {
            return $pattern;
        }
    }
    return '';
}

function php_error_signature(string $body): bool
{
    return (bool) preg_match('~(Fatal error|Warning:|Notice:|Deprecated:|Undefined (variable|index|array key)|Uncaught (Error|Exception))~i', $body);
}

/* ------------------------------------------------------------------ *
 * HTML extraction (feeds the AI analyst)
 * ------------------------------------------------------------------ */

function html_extract(array $ctx): array
{
    $body = (string) $ctx['body'];
    $out = [
        'title' => '',
        'forms' => [],
        'scripts' => [],
        'external_hosts' => [],
        'meta' => [],
        'comment_count' => 0,
        'has_password_field' => false,
    ];
    if ($body === '') {
        return $out;
    }

    $doc = new DOMDocument();
    $prev = libxml_use_internal_errors(true);
    $doc->loadHTML('<?xml encoding="UTF-8">' . $body, LIBXML_NOWARNING | LIBXML_NOERROR);
    libxml_clear_errors();
    libxml_use_internal_errors($prev);

    $targetHost = (string) ($ctx['host'] ?? '');

    $titles = $doc->getElementsByTagName('title');
    if ($titles->length > 0) {
        $out['title'] = trim((string) $titles->item(0)->textContent);
    }

    $collectHost = function (string $url) use (&$out, $targetHost): void {
        if ($url === '') return;
        $host = (string) parse_url($url, PHP_URL_HOST);
        if ($host === '') return;
        $host = strtolower($host);
        if ($targetHost !== '' && $host === $targetHost) return;
        if (!in_array($host, $out['external_hosts'], true)) {
            $out['external_hosts'][] = $host;
        }
    };

    foreach ($doc->getElementsByTagName('form') as $form) {
        if (count($out['forms']) >= 5) break;
        $inputs = [];
        $hasPassword = false;
        foreach ($form->getElementsByTagName('input') as $input) {
            $type = strtolower((string) $input->getAttribute('type'));
            if ($type === 'password') $hasPassword = true;
            $name = (string) $input->getAttribute('name');
            if ($name !== '') $inputs[] = $name;
            if (count($inputs) >= 12) break;
        }
        if ($hasPassword) $out['has_password_field'] = true;
        $out['forms'][] = [
            'action' => (string) $form->getAttribute('action'),
            'method' => strtoupper((string) $form->getAttribute('method') ?: 'get'),
            'has_password' => $hasPassword,
            'inputs' => $inputs,
        ];
    }

    foreach ($doc->getElementsByTagName('script') as $script) {
        if (count($out['scripts']) >= 15) break;
        $src = (string) $script->getAttribute('src');
        if ($src !== '') {
            $collectHost($src);
            $out['scripts'][] = $src;
        } elseif (trim((string) $script->textContent) !== '') {
            $out['scripts'][] = '(inline) ' . mb_substr(trim((string) $script->textContent), 0, 160, 'UTF-8');
        }
    }

    foreach ($doc->getElementsByTagName('a') as $a) {
        $collectHost((string) $a->getAttribute('href'));
    }
    foreach ($doc->getElementsByTagName('img') as $img) {
        $collectHost((string) $img->getAttribute('src'));
    }
    foreach ($doc->getElementsByTagName('link') as $link) {
        $collectHost((string) $link->getAttribute('href'));
    }
    foreach ($doc->getElementsByTagName('iframe') as $iframe) {
        $collectHost((string) $iframe->getAttribute('src'));
    }
    $out['external_hosts'] = array_slice(array_values(array_unique($out['external_hosts'])), 0, 40);

    foreach ($doc->getElementsByTagName('meta') as $meta) {
        if (count($out['meta']) >= 20) break;
        $name = strtolower((string) ($meta->getAttribute('name') ?: $meta->getAttribute('http-equiv') ?: $meta->getAttribute('property')));
        $content = (string) $meta->getAttribute('content');
        if ($name !== '' && $content !== '') {
            $out['meta'][] = [$name, mb_substr($content, 0, 200, 'UTF-8')];
        }
    }

    // Count HTML comments (they often leak notes, TODOs, old code).
    preg_match_all('~<!--(.*?)-->~s', $body, $comments);
    $out['comment_count'] = count($comments[1] ?? []);

    return $out;
}

/** Parse an HTML body once (null when empty or unparseable). */
function html_doc(string $body): ?DOMDocument
{
    if ($body === '') {
        return null;
    }
    $doc = new DOMDocument();
    $prev = libxml_use_internal_errors(true);
    $loaded = $doc->loadHTML('<?xml encoding="UTF-8">' . $body, LIBXML_NOWARNING | LIBXML_NOERROR);
    libxml_clear_errors();
    libxml_use_internal_errors($prev);
    return $loaded ? $doc : null;
}

function check_cors(array $ctx): array
{
    $findings = [];
    $acao = header_first($ctx['headers'], 'access-control-allow-origin');
    $creds = strtolower(header_first($ctx['headers'], 'access-control-allow-credentials'));

    if ($acao === '') {
        $findings[] = okf('No CORS headers (same-origin by default)', 'Cross-origin reads are not allowed, which is the safe default.');
        return $findings;
    }
    if ($acao === '*') {
        if ($creds === 'true') {
            $findings[] = finding('high', 'CORS allows any origin, with credentials', 'Access-Control-Allow-Origin: * combined with Access-Control-Allow-Credentials: true lets any site read authenticated responses.', 'Never combine a wildcard origin with credentials; allow only explicit origins.');
        } else {
            $findings[] = finding('low', 'CORS allows any origin', 'Access-Control-Allow-Origin: * lets any website read this response - only safe for public, non-sensitive data.', 'Restrict to explicit origins if the data is not public.');
        }
        return $findings;
    }

    // Specific origin(s): test whether an arbitrary Origin is reflected back.
    $probe = http_fetch($ctx['final_url'], ['headers' => ['Origin: https://hacktext-test.invalid']]);
    $reflected = header_first($probe['headers'], 'access-control-allow-origin');
    if ($reflected !== '' && strtolower($reflected) === 'https://hacktext-test.invalid') {
        $findings[] = finding(
            $creds === 'true' ? 'high' : 'medium',
            'CORS reflects any origin',
            'The server echoed an arbitrary Origin back in Access-Control-Allow-Origin' . ($creds === 'true' ? ', and credentials are allowed, so authenticated data is exposed' : '') . '.',
            'Allow only explicit, trusted origins and never echo the request Origin.'
        );
    } else {
        $findings[] = okf('CORS is restricted', 'Access-Control-Allow-Origin: ' . $acao);
    }
    return $findings;
}

function check_mixed_content(array $ctx): array
{
    $findings = [];
    if (($ctx['scheme'] ?? '') !== 'https') {
        return $findings;
    }
    $doc = html_doc((string) $ctx['body']);
    if ($doc === null) {
        return $findings;
    }

    $active = [];
    $passive = [];
    foreach ($doc->getElementsByTagName('script') as $el) {
        $src = (string) $el->getAttribute('src');
        if (preg_match('~^http://~i', $src)) $active[] = $src;
    }
    foreach ($doc->getElementsByTagName('iframe') as $el) {
        $src = (string) $el->getAttribute('src');
        if (preg_match('~^http://~i', $src)) $active[] = $src;
    }
    foreach ($doc->getElementsByTagName('link') as $el) {
        if (!str_contains(strtolower((string) $el->getAttribute('rel')), 'stylesheet')) continue;
        $href = (string) $el->getAttribute('href');
        if (preg_match('~^http://~i', $href)) $active[] = $href;
    }
    foreach (['img', 'audio', 'video', 'source'] as $tag) {
        foreach ($doc->getElementsByTagName($tag) as $el) {
            $src = (string) $el->getAttribute('src');
            if (preg_match('~^http://~i', $src)) $passive[] = $src;
        }
    }
    $active = array_values(array_unique($active));
    $passive = array_values(array_unique($passive));

    if ($active !== []) {
        $findings[] = finding('high', count($active) . ' active mixed-content resource(s)', 'Scripts, styles or iframes are loaded over http:// on a secure page, so the browser may block them or an attacker could tamper with them. Example: ' . $active[0], 'Serve these resources over https://.');
    }
    if ($passive !== []) {
        $findings[] = finding('low', count($passive) . ' passive mixed-content resource(s)', 'Images or media load over http:// on a secure page. Example: ' . $passive[0], 'Serve these resources over https://.');
    }
    if ($active === [] && $passive === []) {
        $findings[] = okf('No mixed content', 'All resources on this secure page are loaded over HTTPS.');
    }
    return $findings;
}

function check_forms_https(array $ctx): array
{
    $findings = [];
    if (($ctx['scheme'] ?? '') !== 'https') {
        return $findings;
    }
    $doc = html_doc((string) $ctx['body']);
    if ($doc === null) {
        return $findings;
    }
    $insecure = [];
    foreach ($doc->getElementsByTagName('form') as $form) {
        $action = (string) $form->getAttribute('action');
        if ($action === '' || str_starts_with($action, '//')) {
            continue; // relative or protocol-relative - inherits the page's https
        }
        if (strtolower((string) parse_url($action, PHP_URL_SCHEME)) === 'http') {
            $insecure[] = $action;
        }
    }
    if ($insecure !== []) {
        $findings[] = finding('high', 'Form submits over plain HTTP', 'A form on this secure page posts to http:// (' . implode(', ', array_slice($insecure, 0, 2)) . '), so submitted data travels unencrypted.', 'Use a relative or https:// form action.');
    } else {
        $findings[] = okf('Forms submit over HTTPS', 'No form on this page posts to a plain http:// address.');
    }
    return $findings;
}

function check_sri(array $ctx): array
{
    $findings = [];
    $doc = html_doc((string) $ctx['body']);
    if ($doc === null) {
        return $findings;
    }
    $host = (string) ($ctx['host'] ?? '');
    $missing = [];
    foreach ($doc->getElementsByTagName('script') as $el) {
        $src = (string) $el->getAttribute('src');
        if ($src === '') continue;
        $sh = strtolower((string) parse_url($src, PHP_URL_HOST));
        if ($sh === '' || $sh === $host) continue; // relative or same-origin
        if ((string) $el->getAttribute('integrity') === '') $missing[] = $src;
    }
    foreach ($doc->getElementsByTagName('link') as $el) {
        if (!str_contains(strtolower((string) $el->getAttribute('rel')), 'stylesheet')) continue;
        $href = (string) $el->getAttribute('href');
        if ($href === '') continue;
        $hh = strtolower((string) parse_url($href, PHP_URL_HOST));
        if ($hh === '' || $hh === $host) continue;
        if ((string) $el->getAttribute('integrity') === '') $missing[] = $href;
    }
    $missing = array_values(array_unique($missing));
    if ($missing !== []) {
        $findings[] = finding('low', count($missing) . ' external script(s)/stylesheet(s) without Subresource Integrity', 'Cross-origin assets load without an integrity attribute, so a compromised CDN could inject code. Example: ' . $missing[0], 'Add integrity="sha384-…" (and crossorigin) to external scripts and styles.');
    } else {
        $findings[] = okf('External scripts/styles are integrity-checked', 'Cross-origin scripts and styles carry an integrity attribute (or none are loaded).');
    }
    return $findings;
}

function check_privacy_policy(array $ctx): array
{
    $findings = [];
    $doc = html_doc((string) $ctx['body']);
    if ($doc === null) {
        return $findings;
    }
    $found = false;
    foreach ($doc->getElementsByTagName('a') as $a) {
        $text = strtolower((string) $a->textContent);
        $href = strtolower((string) $a->getAttribute('href'));
        if (str_contains($text, 'privacy') || str_contains($href, 'privacy')) {
            $found = true;
            break;
        }
    }
    if (!$found) {
        $findings[] = finding('low', 'No privacy-policy link found', 'The page does not link to a privacy policy, which privacy laws (GDPR, CCPA) generally require when you collect data.', 'Publish a privacy policy and link to it, usually in the footer.');
    } else {
        $findings[] = okf('Privacy policy linked', 'A privacy-policy link was found on the page.');
    }
    return $findings;
}

function check_canvas_fingerprinting(array $ctx): array
{
    $findings = [];
    $body = (string) $ctx['body'];
    if ($body === '') {
        return $findings;
    }
    $inline = '';
    $external = [];
    $doc = html_doc($body);
    if ($doc !== null) {
        foreach ($doc->getElementsByTagName('script') as $el) {
            $src = (string) $el->getAttribute('src');
            if ($src !== '') {
                $external[] = $src;
            } else {
                $inline .= ' ' . (string) $el->textContent;
            }
        }
    }
    $hay = strtolower($inline);
    $canvas = str_contains($hay, 'getcontext') && (str_contains($hay, 'todataurl') || str_contains($hay, 'getimagedata'));
    $font = str_contains($hay, 'document.fonts') || str_contains($hay, 'fonts.check') || str_contains($hay, 'fonts.load');
    $fingerprintLib = false;
    foreach ($external as $src) {
        if (stripos($src, 'fingerprint') !== false || stripos($src, 'clientjs') !== false || stripos($src, 'evercookie') !== false) {
            $fingerprintLib = true;
            break;
        }
    }
    if ($canvas) {
        $findings[] = finding('medium', 'Possible canvas fingerprinting', 'Inline JavaScript draws to a canvas and reads pixels back (getContext/toDataURL/getImageData) - a common fingerprinting technique.', 'Identify which script does this and decide whether it is necessary.');
    }
    if ($font) {
        $findings[] = finding('low', 'Possible font fingerprinting', 'Inline JavaScript enumerates installed fonts (document.fonts/check/load).', 'Avoid font enumeration.');
    }
    if ($fingerprintLib) {
        $findings[] = finding('medium', 'Fingerprinting library detected', 'A script URL suggests a fingerprinting library such as FingerprintJS.', 'Review whether this third-party script is required.');
    }
    if (!$canvas && !$font && !$fingerprintLib) {
        $findings[] = okf('No obvious fingerprinting', 'No clear canvas, font-enumeration or fingerprint-library patterns in inline scripts.');
    }
    return $findings;
}

function check_securitytxt(array $ctx): array
{
    $findings = [];
    $origin = origin_of($ctx['final_url']);
    $found = false;
    foreach (['/.well-known/security.txt', '/security.txt'] as $path) {
        $res = http_fetch($origin . $path, ['max_bytes' => 65536]);
        if ($res['status'] === 200) {
            $found = true;
            break;
        }
    }
    if ($found) {
        $findings[] = okf('security.txt present', 'The site publishes a security.txt (RFC 9116) contact for security researchers.');
    } else {
        $findings[] = finding('low', 'No security.txt', 'There is no security.txt file, so researchers have no clear channel to report vulnerabilities.', 'Add /.well-known/security.txt with Contact and Expires fields.');
    }
    return $findings;
}

/** Query CAA records portably: dns_get_record first, then DNS-over-HTTPS. */
function dns_caa_lookup(string $domain): ?array
{
    if (defined('DNS_CAA')) {
        $r = @dns_get_record($domain, DNS_CAA);
        if ($r !== false) {
            return is_array($r) ? $r : [];
        }
    }
    // Fallback: Cloudflare DNS-over-HTTPS (returns JSON).
    if (!function_exists('curl_init')) {
        return null;
    }
    $ch = curl_init('https://cloudflare-dns.com/dns-query?name=' . rawurlencode($domain) . '&type=CAA');
    if ($ch === false) {
        return null;
    }
    $caBundle = (string) cfg('ca_bundle', '');
    curl_setopt_array($ch, [
        CURLOPT_RETURNTRANSFER => true,
        CURLOPT_CONNECTTIMEOUT => 6,
        CURLOPT_TIMEOUT => 10,
        CURLOPT_SSL_VERIFYPEER => true,
        CURLOPT_SSL_VERIFYHOST => 2,
        CURLOPT_HTTPHEADER => ['Accept: application/dns-json'],
    ]);
    if ($caBundle !== '' && is_file($caBundle)) {
        curl_setopt($ch, CURLOPT_CAINFO, $caBundle);
    }
    $body = curl_exec($ch);
    curl_close($ch);
    $json = json_decode((string) $body, true);
    if (!is_array($json) || ($json['Status'] ?? -1) !== 0) {
        return null;
    }
    $out = [];
    foreach ((array) ($json['Answer'] ?? []) as $ans) {
        if (($ans['type'] ?? 0) === 257) {
            $out[] = $ans;
        }
    }
    return $out;
}

function check_dns(array $ctx): array
{
    $findings = [];
    $host = (string) ($ctx['host'] ?? '');
    if ($host === '' || filter_var($host, FILTER_VALIDATE_IP) !== false) {
        return [finding('info', 'DNS checks skipped', 'The target is an IP address, so SPF/DMARC/CAA do not apply.', '')];
    }
    if (!function_exists('dns_get_record')) {
        return [finding('info', 'DNS checks unavailable', 'The server cannot perform DNS lookups.', '')];
    }
    // Email auth is normally published on the apex, not a www. subdomain.
    $domain = $host;
    if (str_starts_with($domain, 'www.')) {
        $domain = substr($domain, 4);
    }

    $spf = false;
    foreach (@dns_get_record($domain, DNS_TXT) ?: [] as $rec) {
        $txt = implode('', (array) ($rec['txt'] ?? []));
        if (stripos($txt, 'v=spf1') === 0) {
            $spf = true;
            break;
        }
    }
    if ($spf) {
        $findings[] = okf('SPF record present', 'An SPF (v=spf1) record is published for ' . $domain . '.');
    } else {
        $findings[] = finding('low', 'No SPF record', 'Without SPF, anyone can spoof email that appears to come from ' . $domain . '.', 'Publish a TXT record starting v=spf1 …');
    }

    $dmarc = false;
    foreach (@dns_get_record('_dmarc.' . $domain, DNS_TXT) ?: [] as $rec) {
        $txt = implode('', (array) ($rec['txt'] ?? []));
        if (stripos($txt, 'v=DMARC1') === 0) {
            $dmarc = true;
            break;
        }
    }
    if ($dmarc) {
        $findings[] = okf('DMARC record present', 'A DMARC policy is published for ' . $domain . '.');
    } else {
        $findings[] = finding('low', 'No DMARC record', 'Without DMARC, spoofed email from ' . $domain . ' is not rejected by receiving servers.', 'Publish a _dmarc TXT record: v=DMARC1; p=…');
    }

    $caa = dns_caa_lookup($domain);
    if ($caa === null) {
        $findings[] = finding('info', 'CAA check unavailable', 'The CAA record could not be queried from this server.', '');
    } elseif ($caa === []) {
        $findings[] = finding('low', 'No CAA record', 'Without a CAA record, any certificate authority can issue a certificate for ' . $domain . '.', 'Publish a CAA record naming your certificate authority.');
    } else {
        $findings[] = okf('CAA record present', 'A CAA record restricts which certificate authorities may issue for ' . $domain . '.');
    }

    return $findings;
}

function check_old_tls(array $ctx): array
{
    $findings = [];
    if (($ctx['scheme'] ?? '') !== 'https' || !function_exists('curl_init')) {
        return $findings;
    }
    // To actually test old TLS we must cap the MAXIMUM version too; otherwise
    // CURLOPT_SSLVERSION only sets a minimum and the client negotiates upward.
    if (!defined('CURL_SSLVERSION_MAX_TLSv1_0') || !defined('CURL_SSLVERSION_MAX_TLSv1_1')) {
        return [finding('info', 'TLS 1.0/1.1 check unavailable', 'This PHP build cannot cap the negotiated TLS version, so old-protocol support could not be probed.', 'Check the server TLS configuration directly.')];
    }
    $host = (string) ($ctx['host'] ?? '');
    $port = (int) (parse_url($ctx['final_url'], PHP_URL_PORT) ?: 443);
    $url = 'https://' . $host . ($port !== 443 ? ':' . $port : '') . '/';

    foreach ([
        '1.0' => CURL_SSLVERSION_TLSv1_0 | CURL_SSLVERSION_MAX_TLSv1_0,
        '1.1' => CURL_SSLVERSION_TLSv1_1 | CURL_SSLVERSION_MAX_TLSv1_1,
    ] as $label => $sslver) {
        $ch = curl_init($url);
        if ($ch === false) {
            continue;
        }
        curl_setopt_array($ch, [
            CURLOPT_SSL_VERIFYPEER => false,
            CURLOPT_SSL_VERIFYHOST => 0,
            CURLOPT_SSLVERSION => $sslver,
            CURLOPT_RETURNTRANSFER => true,
            CURLOPT_CONNECTTIMEOUT => 8,
            CURLOPT_TIMEOUT => 12,
            CURLOPT_NOBODY => true,
        ]);
        curl_exec($ch);
        $errno = (int) curl_errno($ch);
        curl_close($ch);
        if ($errno === 0) {
            $findings[] = finding('high', 'TLS ' . $label . ' is still enabled', 'The server completed a TLS ' . $label . ' handshake, which is obsolete and unsafe.', 'Disable TLS 1.0 and 1.1 on the server.');
        }
    }
    if ($findings === []) {
        $findings[] = okf('TLS 1.0/1.1 disabled', 'The server refused TLS 1.0 and 1.1 handshakes.');
    }
    return $findings;
}

/* ------------------------------------------------------------------ *
 * Admin entry points
 * ------------------------------------------------------------------ */

function check_admin_entry(array $ctx): array
{
    $findings = [];
    $doc = html_doc((string) $ctx['body']);
    if ($doc === null) {
        return $findings;
    }
    $adminLinks = [];
    $queryAdmin = false;
    foreach ($doc->getElementsByTagName('a') as $a) {
        $href = (string) $a->getAttribute('href');
        $hrefLower = strtolower($href);
        $text = strtolower(trim((string) $a->textContent));
        if (preg_match('~[?&](?:admin|is_admin|admin_mode)\s*=\s*(?:1|true|yes)~i', $href)
            || preg_match('~^\?[^#]*admin~i', $href)) {
            $queryAdmin = true;
            $adminLinks[] = $href;
        } elseif (str_contains($text, 'admin') || str_contains($hrefLower, 'admin')
            || str_contains($hrefLower, '/login') || str_contains($hrefLower, 'login.')) {
            $adminLinks[] = $href;
        }
    }
    $adminLinks = array_values(array_unique($adminLinks));

    if ($queryAdmin) {
        $findings[] = finding(
            'medium',
            'Admin entry point via query parameter',
            'The page links to an admin area using a URL parameter (e.g. ?admin=1), which is security by obscurity rather than real authentication.',
            'Protect the admin area with a real authenticated session on every request and remove the public link.'
        );
    } elseif ($adminLinks !== []) {
        $findings[] = finding(
            'low',
            'Admin or login entry point visible',
            'The page exposes a link to an admin or login area: ' . implode(', ', array_slice($adminLinks, 0, 3)) . '.',
            'Confirm the area is protected by real authentication (and rate limiting).'
        );
    } else {
        $findings[] = okf('No admin entry point visible', 'No obvious admin or login links found on the page.');
    }
    return $findings;
}

/* ------------------------------------------------------------------ *
 * Inline scripts / handlers (CSP adoption blocker)
 * ------------------------------------------------------------------ */

function check_inline_csp(array $ctx): array
{
    $findings = [];
    $body = (string) $ctx['body'];
    if ($body === '') {
        return $findings;
    }
    $inlineScripts = (int) preg_match_all('~<script\b(?![^>]*\bsrc\s*=)[^>]*>~i', $body);
    $handlers = (int) preg_match_all('~\son[a-z]+\s*=~i', $body);

    if ($inlineScripts > 0 || $handlers > 0) {
        $findings[] = finding(
            'low',
            'Inline scripts/handlers block a strict CSP',
            $inlineScripts . ' inline <script> block(s) and ' . $handlers . ' inline event handler(s) were found, so a strict CSP would need nonces/hashes or refactoring.',
            "Move scripts to external files and use addEventListener instead of onclick, then adopt a CSP without 'unsafe-inline'."
        );
    } else {
        $findings[] = okf('No inline scripts or event handlers', "Scripts are external, so a strict CSP can be applied without 'unsafe-inline'.");
    }
    return $findings;
}

/* ------------------------------------------------------------------ *
 * Session cookie without a login (tracking by default)
 * ------------------------------------------------------------------ */

function check_session_without_login(array $ctx): array
{
    $findings = [];
    $hasSession = false;
    foreach (parse_cookies($ctx['headers']) as $cookie) {
        if (looks_like_session((string) $cookie['name'])) {
            $hasSession = true;
            break;
        }
    }
    if (!$hasSession) {
        return $findings;
    }
    $doc = html_doc((string) $ctx['body']);
    $hasLogin = false;
    if ($doc !== null) {
        foreach ($doc->getElementsByTagName('input') as $input) {
            if (strtolower((string) $input->getAttribute('type')) === 'password') {
                $hasLogin = true;
                break;
            }
        }
    }
    if (!$hasLogin) {
        $findings[] = finding(
            'low',
            'Session cookie set with no login form',
            'A session cookie is issued even though the page shows no login, so every visitor receives a session identifier (which can enable tracking).',
            'Only start a session when a login or form submission actually needs it.'
        );
    }
    return $findings;
}

/* ------------------------------------------------------------------ *
 * Third-party resource hosts (privacy)
 * ------------------------------------------------------------------ */

function third_party_resource_hosts(): array
{
    return [
        'fonts.googleapis.com', 'fonts.gstatic.com',
        'ajax.googleapis.com', 'cdnjs.cloudflare.com',
        'cdn.jsdelivr.net', 'unpkg.com',
        'code.jquery.com', 'use.fontawesome.com',
        'stackpath.bootstrapcdn.com', 'maxcdn.bootstrapcdn.com',
        'maps.googleapis.com', 'maps.gstatic.com', 'awswaf.com',
        'translate.google.com', 'translate.googleapis.com',
    ];
}

function check_google_translate(array $ctx): array
{
    $findings = [];
    $body = strtolower((string) $ctx['body']);
    $found = str_contains($body, 'translate.google.com')
        || str_contains($body, 'translate.googleapis.com')
        || str_contains($body, 'google.translate.translateelement');
    if ($found) {
        $findings[] = finding(
            'low',
            'Google Translate widget detected',
            'The page loads Google Translate, which receives the page content and visitor data from Google\'s servers.',
            'Load Google Translate only after the user asks for it, or use a self-hosted translation approach.'
        );
    }
    return $findings;
}

function check_third_party_resources(array $ctx): array
{
    $findings = [];
    $body = strtolower((string) $ctx['body']);
    if ($body === '') {
        return $findings;
    }
    $found = [];
    foreach (third_party_resource_hosts() as $host) {
        if (str_contains($body, $host)) {
            $found[] = $host;
        }
    }
    if ($found !== []) {
        $findings[] = finding(
            'info',
            'Loads resources from third-party host(s)',
            'The page loads resources from ' . implode(', ', array_slice($found, 0, 3)) . ', which reveals the visitor IP and User-Agent to that host.',
            'Self-host these resources where possible.'
        );
    } else {
        $findings[] = okf('No third-party resource hosts', 'The page does not load resources from common third-party CDNs or font hosts.');
    }
    return $findings;
}

/* ------------------------------------------------------------------ *
 * Site quality: accessibility, SEO/metadata, performance
 * ------------------------------------------------------------------ */

/** True when a form control has a reasonable accessible name. */
function quality_control_has_label(DOMElement $el, DOMDocument $doc): bool
{
    if (trim((string) $el->getAttribute('aria-label')) !== '') {
        return true;
    }
    if (trim((string) $el->getAttribute('aria-labelledby')) !== '') {
        return true;
    }
    if (trim((string) $el->getAttribute('title')) !== '') {
        return true;
    }
    $id = (string) $el->getAttribute('id');
    if ($id !== '') {
        foreach ($doc->getElementsByTagName('label') as $label) {
            if ((string) $label->getAttribute('for') === $id) {
                return true;
            }
        }
    }
    $parent = $el->parentNode;
    while ($parent instanceof DOMElement) {
        if (strtolower($parent->nodeName) === 'label') {
            return true;
        }
        $parent = $parent->parentNode;
    }
    return false;
}

function check_accessibility(array $ctx): array
{
    $findings = [];
    $doc = html_doc((string) ($ctx['body'] ?? ''));
    if ($doc === null) {
        return $findings;
    }

    // <html lang>
    $html = $doc->getElementsByTagName('html')->item(0);
    $lang = $html ? trim((string) $html->getAttribute('lang')) : '';
    if ($lang === '') {
        $findings[] = finding('low', 'Missing lang attribute on <html>', 'Assistive technology may use the wrong pronunciation or language rules without a lang attribute.', 'Add lang="en-AU" (or the page\'s language) to <html>.');
    } else {
        $findings[] = okf('Document language is set', 'lang="' . $lang . '"');
    }

    // viewport meta
    $viewport = false;
    foreach ($doc->getElementsByTagName('meta') as $meta) {
        if (strtolower((string) $meta->getAttribute('name')) === 'viewport') {
            $viewport = trim((string) $meta->getAttribute('content')) !== '';
            break;
        }
    }
    if (!$viewport) {
        $findings[] = finding('low', 'No mobile viewport meta tag', 'Without a viewport meta tag, phones render the page zoomed out at desktop width.', 'Add <meta name="viewport" content="width=device-width, initial-scale=1">.');
    }

    // images without alt
    $imgsNoAlt = 0;
    $imgCount = 0;
    foreach ($doc->getElementsByTagName('img') as $img) {
        $imgCount++;
        if (!$img->hasAttribute('alt')) {
            $imgsNoAlt++;
        }
    }
    if ($imgsNoAlt > 0) {
        $findings[] = finding('low', $imgsNoAlt . ' image' . ($imgsNoAlt === 1 ? '' : 's') . ' without alt text', 'Images without an alt attribute are invisible to screen readers.', 'Use alt="" for decorative images, or a short description for meaningful ones.');
    } elseif ($imgCount > 0) {
        $findings[] = okf('All images have alt text', $imgCount . ' image(s) have an alt attribute.');
    }

    // form controls without a label
    $unlabelled = 0;
    $controls = 0;
    foreach (['input', 'select', 'textarea'] as $tag) {
        foreach ($doc->getElementsByTagName($tag) as $control) {
            if ($tag === 'input' && in_array(strtolower((string) $control->getAttribute('type')), ['hidden', 'submit', 'button', 'reset', 'image'], true)) {
                continue;
            }
            $controls++;
            if (!quality_control_has_label($control, $doc)) {
                $unlabelled++;
            }
        }
    }
    if ($unlabelled > 0) {
        $findings[] = finding('low', $unlabelled . ' form field' . ($unlabelled === 1 ? '' : 's') . ' without a label', 'Fields without a <label> (or aria-label) are hard to use with a screen reader.', 'Give each field a <label for="…"> or aria-label.');
    } elseif ($controls > 0) {
        $findings[] = okf('All form fields have labels', $controls . ' field(s) labelled.');
    }

    // links with no accessible name
    $namelessLinks = 0;
    foreach ($doc->getElementsByTagName('a') as $a) {
        if (!$a->hasAttribute('href')) {
            continue;
        }
        $text = trim((string) $a->textContent);
        $hasAlt = false;
        foreach ($a->getElementsByTagName('img') as $img) {
            if (trim((string) $img->getAttribute('alt')) !== '') {
                $hasAlt = true;
                break;
            }
        }
        if ($text === '' && !$hasAlt && trim((string) $a->getAttribute('aria-label')) === '' && trim((string) $a->getAttribute('title')) === '') {
            $namelessLinks++;
        }
    }
    if ($namelessLinks > 0) {
        $findings[] = finding('low', $namelessLinks . ' link' . ($namelessLinks === 1 ? '' : 's') . ' with no accessible name', 'A link with no text (or aria-label) cannot be understood by screen readers.', 'Add link text or an aria-label.');
    }

    // iframes without title
    $iframesNoTitle = 0;
    foreach ($doc->getElementsByTagName('iframe') as $iframe) {
        if (trim((string) $iframe->getAttribute('title')) === '') {
            $iframesNoTitle++;
        }
    }
    if ($iframesNoTitle > 0) {
        $findings[] = finding('low', $iframesNoTitle . ' <iframe>' . ($iframesNoTitle === 1 ? '' : 's') . ' without a title', 'Frames without a title give screen-reader users no idea what they contain.', 'Add a title attribute describing the frame.');
    }

    // duplicate ids
    $ids = [];
    foreach ($doc->getElementsByTagName('*') as $el) {
        $id = (string) $el->getAttribute('id');
        if ($id !== '') {
            $ids[$id] = ($ids[$id] ?? 0) + 1;
        }
    }
    $dupes = array_keys(array_filter($ids, static fn (int $n): bool => $n > 1));
    if ($dupes !== []) {
        $findings[] = finding('low', count($dupes) . ' duplicate id' . (count($dupes) === 1 ? '' : 's'), 'Duplicate ids break label references and DOM lookups. Example: ' . implode(', ', array_slice($dupes, 0, 3)) . '.', 'Make every id unique.');
    }

    // headings
    $h1Count = $doc->getElementsByTagName('h1')->length;
    if ($h1Count === 0) {
        $findings[] = finding('low', 'No <h1> heading', 'The page has no top-level heading, so its structure is unclear to screen readers.', 'Add one <h1> describing the page.');
    } elseif ($h1Count > 1) {
        $findings[] = finding('info', 'Multiple <h1> headings (' . $h1Count . ')', 'Several top-level headings can make the page outline confusing.', 'Prefer a single <h1> and use <h2> for sections.');
    }

    // positive tabindex
    $tabPositive = 0;
    foreach ($doc->getElementsByTagName('*') as $el) {
        $tab = (string) $el->getAttribute('tabindex');
        if ($tab !== '' && preg_match('~^\d+$~', $tab) && (int) $tab > 0) {
            $tabPositive++;
        }
    }
    if ($tabPositive > 0) {
        $findings[] = finding('low', $tabPositive . ' element' . ($tabPositive === 1 ? '' : 's') . ' with positive tabindex', 'Positive tabindex values override the natural tab order and usually confuse keyboard users.', 'Use tabindex="0" or reorder the DOM instead.');
    }

    return $findings;
}

function check_seo(array $ctx): array
{
    $findings = [];
    $doc = html_doc((string) ($ctx['body'] ?? ''));
    if ($doc === null) {
        return $findings;
    }

    $title = '';
    $titles = $doc->getElementsByTagName('title');
    if ($titles->length > 0) {
        $title = trim((string) $titles->item(0)->textContent);
    }
    if ($title === '') {
        $findings[] = finding('low', 'Missing <title>', 'The page has no title; browsers and search results show the URL instead.', 'Add a descriptive <title>.');
    } else {
        $len = mb_strlen($title, 'UTF-8');
        if ($len < 15) {
            $findings[] = finding('info', 'Page title is short (' . $len . ' chars)', 'A short title wastes space in search results.', 'Aim for roughly 15–60 characters.');
        } elseif ($len > 60) {
            $findings[] = finding('info', 'Page title is long (' . $len . ' chars)', 'Long titles get truncated in search results.', 'Keep it under about 60 characters.');
        } else {
            $findings[] = okf('Page title length is good', $len . ' characters.');
        }
    }

    $description = '';
    foreach ($doc->getElementsByTagName('meta') as $meta) {
        if (strtolower((string) $meta->getAttribute('name')) === 'description') {
            $description = trim((string) $meta->getAttribute('content'));
            break;
        }
    }
    if ($description === '') {
        $findings[] = finding('low', 'Missing meta description', 'Search engines may pick an arbitrary snippet when there is no description.', 'Add <meta name="description" content="…">.');
    } else {
        $dlen = mb_strlen($description, 'UTF-8');
        if ($dlen < 50) {
            $findings[] = finding('info', 'Meta description is short (' . $dlen . ' chars)', 'A short description is less useful in search results.', 'Aim for roughly 50–160 characters.');
        } elseif ($dlen > 160) {
            $findings[] = finding('info', 'Meta description is long (' . $dlen . ' chars)', 'Descriptions longer than about 160 characters get truncated.', 'Trim it to about 160 characters.');
        } else {
            $findings[] = okf('Meta description length is good', $dlen . ' characters.');
        }
    }

    $canonical = false;
    $icon = false;
    $hreflang = 0;
    foreach ($doc->getElementsByTagName('link') as $link) {
        $rel = strtolower((string) $link->getAttribute('rel'));
        if (str_contains($rel, 'canonical')) {
            $canonical = true;
        }
        if (str_contains($rel, 'icon')) {
            $icon = true;
        }
        if (str_contains($rel, 'alternate') && trim((string) $link->getAttribute('hreflang')) !== '') {
            $hreflang++;
        }
    }
    $og = 0;
    $robots = '';
    foreach ($doc->getElementsByTagName('meta') as $meta) {
        $prop = strtolower((string) $meta->getAttribute('property'));
        $name = strtolower((string) $meta->getAttribute('name'));
        if (str_starts_with($prop, 'og:') || str_starts_with($name, 'twitter:')) {
            $og++;
        }
        if ($name === 'robots') {
            $robots .= ' ' . (string) $meta->getAttribute('content');
        }
    }
    if (!$canonical) {
        $findings[] = finding('info', 'No canonical link', 'Without <link rel="canonical">, search engines may treat duplicate URLs as separate pages.', 'Add a canonical link to the preferred URL.');
    }
    if ($og === 0) {
        $findings[] = finding('info', 'No Open Graph / Twitter card tags', 'Shared links will not get a rich preview card.', 'Add og:title, og:description, og:image (and twitter:card).');
    }
    if (!$icon) {
        $findings[] = finding('info', 'No favicon link', 'Browsers will request /favicon.ico anyway — but it may 404.', 'Add <link rel="icon" href="…">.');
    }
    if (stripos($robots, 'noindex') !== false) {
        $findings[] = finding('info', 'Page is marked noindex', 'Search engines are told not to index this page (robots meta:' . $robots . ').', 'Remove the noindex unless it is intended.');
    }

    $jsonLd = 0;
    foreach ($doc->getElementsByTagName('script') as $script) {
        if (strtolower(trim((string) $script->getAttribute('type'))) === 'application/ld+json') {
            $jsonLd++;
        }
    }
    if ($jsonLd === 0) {
        $findings[] = finding('info', 'No structured data (JSON-LD)', 'The page has no schema.org JSON-LD block, so rich results are less likely.', 'Add JSON-LD structured data for the page type.');
    } else {
        $findings[] = okf('Structured data present', $jsonLd . ' JSON-LD block(s) found.');
    }
    if ($hreflang > 0) {
        $findings[] = okf('hreflang alternates present', $hreflang . ' alternate language link(s) found.');
    }

    return $findings;
}

function check_performance(array $ctx): array
{
    $findings = [];
    $h = is_array($ctx['headers'] ?? null) ? $ctx['headers'] : [];
    $body = (string) ($ctx['body'] ?? '');

    $enc = strtolower(header_first($h, 'content-encoding'));
    if ($enc !== '' && preg_match('~gzip|br|deflate~', $enc)) {
        $findings[] = okf('Response is compressed', 'Content-Encoding: ' . $enc);
    } elseif ($body !== '') {
        $findings[] = finding('low', 'Response is not compressed', 'The HTML response is sent without gzip/brotli compression, so it takes longer to download.', 'Enable gzip or brotli compression on the server/CDN.');
    }

    if (isset($ctx['time']) && is_numeric($ctx['time'])) {
        $time = (float) $ctx['time'];
        if ($time > 3.0) {
            $findings[] = finding('low', 'Slow response (' . round($time, 1) . ' s)', 'The main HTML response took more than 3 seconds.', 'Check hosting, caching and server response time (TTFB).');
        } else {
            $findings[] = okf('Response time ' . round($time, 2) . ' s', 'The main HTML response arrived in ' . round($time, 2) . ' s.');
        }
    }

    if ($body !== '') {
        $kb = strlen($body) / 1024;
        if ($kb > 500) {
            $findings[] = finding('low', 'Large HTML document (' . round($kb) . ' KB)', 'The HTML alone is over 500 KB, which slows rendering on slow connections.', 'Trim the markup (menus, inline scripts/styles, comments).');
        } elseif ($kb > 150) {
            $findings[] = finding('info', 'HTML document is ' . round($kb) . ' KB', 'A large HTML document is slower to download and parse.', 'Consider trimming the markup.');
        } else {
            $findings[] = okf('HTML document size ' . round($kb, 1) . ' KB', 'The main HTML response is a reasonable size.');
        }
    }

    $doc = html_doc($body);
    if ($doc !== null) {
        $blocking = 0;
        $head = $doc->getElementsByTagName('head')->item(0);
        if ($head instanceof DOMElement) {
            foreach ($head->getElementsByTagName('script') as $script) {
                if (!$script->hasAttribute('src')) {
                    continue;
                }
                if ($script->hasAttribute('defer') || $script->hasAttribute('async')) {
                    continue;
                }
                if (strtolower((string) $script->getAttribute('type')) === 'module') {
                    continue;
                }
                $blocking++;
            }
        }
        if ($blocking > 0) {
            $findings[] = finding('low', $blocking . ' render-blocking script' . ($blocking === 1 ? '' : 's') . ' in <head>', 'Scripts in <head> without defer or async block the browser from painting the page.', 'Add defer (or async) to non-critical scripts.');
        } else {
            $findings[] = okf('No render-blocking scripts in <head>', 'Every script in <head> has defer/async or is a module.');
        }

        $noDims = 0;
        foreach ($doc->getElementsByTagName('img') as $img) {
            if (!$img->hasAttribute('width') || !$img->hasAttribute('height')) {
                $noDims++;
            }
        }
        if ($noDims > 0) {
            $findings[] = finding('info', $noDims . ' image' . ($noDims === 1 ? '' : 's') . ' without width/height', 'Images without width and height can cause layout shift (CLS).', 'Set width and height attributes so the browser reserves space.');
        }
    }

    if (isset($ctx['redirects']) && (int) $ctx['redirects'] > 1) {
        $findings[] = finding('info', 'Redirect chain of ' . (int) $ctx['redirects'] . ' hops', 'Each redirect adds latency before the page loads.', 'Point links directly at the final URL.');
    }

    return $findings;
}

/** Build the separately-scored site-quality report (not part of the security score). */
function quality_report(array $ctx): array
{
    $groups = [];
    $groups['accessibility'] = ['title' => 'Accessibility', 'findings' => ht_logged_check('check_accessibility', $ctx)];
    $groups['seo'] = ['title' => 'SEO & metadata', 'findings' => ht_logged_check('check_seo', $ctx)];
    $groups['performance'] = ['title' => 'Performance', 'findings' => ht_logged_check('check_performance', $ctx)];

    $counts = ['high' => 0, 'medium' => 0, 'low' => 0, 'info' => 0, 'ok' => 0];
    foreach ($groups as $group) {
        foreach ($group['findings'] as $f) {
            $severity = (string) $f['severity'];
            if (isset($counts[$severity])) {
                $counts[$severity]++;
            }
        }
    }
    $score = 100 - ($counts['high'] * 15 + $counts['medium'] * 8 + $counts['low'] * 3 + $counts['info'] * 1);
    $score = max(0, min(100, $score));

    return ['score' => $score, 'grade' => score_grade($score), 'counts' => $counts, 'groups' => array_values($groups)];
}

/* ------------------------------------------------------------------ *
 * Contact form hardening (CSRF, exposed email)
 * ------------------------------------------------------------------ */

function check_form_csrf(array $ctx): array
{
    $findings = [];
    $doc = html_doc((string) $ctx['body']);
    if ($doc === null) {
        return $findings;
    }
    $postForms = 0;
    $withToken = 0;
    foreach ($doc->getElementsByTagName('form') as $form) {
        if (strtolower((string) $form->getAttribute('method') ?: 'get') !== 'post') {
            continue;
        }
        $postForms++;
        foreach ($form->getElementsByTagName('input') as $input) {
            $type = strtolower((string) $input->getAttribute('type'));
            $name = strtolower((string) $input->getAttribute('name'));
            if ($type === 'hidden' && preg_match('~(csrf|_token|token|nonce|authenticity)~i', $name)) {
                $withToken++;
                break;
            }
        }
    }
    if ($postForms === 0) {
        return $findings; // nothing to check
    }
    if ($withToken === $postForms) {
        $findings[] = okf('Forms have CSRF protection', 'Every POST form includes a CSRF token field.');
    } else {
        $findings[] = finding(
            'low',
            'Form(s) without a visible CSRF token',
            ($postForms - $withToken) . ' of ' . $postForms . ' POST form(s) have no CSRF token field, so they may be open to cross-site request forgery.',
            'Add a server-generated CSRF token as a hidden field and validate it on submit.'
        );
    }
    return $findings;
}

function check_exposed_email(array $ctx): array
{
    $findings = [];
    $body = (string) $ctx['body'];
    if ($body === '') {
        return $findings;
    }
    $emails = [];
    if (preg_match_all('~mailto:\s*([^\s"\'>]+)~i', $body, $m)) {
        $emails = array_merge($emails, $m[1]);
    }
    if (preg_match_all('~[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}~', $body, $m2)) {
        $emails = array_merge($emails, $m2[0]);
    }
    $emails = array_values(array_unique($emails));
    if ($emails !== []) {
        $findings[] = finding(
            'info',
            'Email address exposed in page',
            'The page exposes an email address in its source (' . implode(', ', array_slice($emails, 0, 3)) . '), which invites scraping and spam.',
            'Use a contact form with anti-spam protection, or obfuscate the address.'
        );
    } else {
        $findings[] = okf('No email address exposed', 'No mailto: links or bare email addresses found in the page.');
    }
    return $findings;
}

function check_beta_cdn(array $ctx): array
{
    $findings = [];
    $body = (string) $ctx['body'];
    if ($body === '') {
        return $findings;
    }
    $urls = [];
    if (preg_match_all('~(?:src|href)\s*=\s*["\']([^"\']*(?:beta|alpha)[^"\']*)["\']~i', $body, $m)) {
        $urls = $m[1];
    }
    $urls = array_values(array_unique($urls));
    if ($urls !== []) {
        $findings[] = finding(
            'low',
            'Beta/pre-release library version loaded',
            'A resource URL suggests a beta or pre-release version: ' . implode(', ', array_slice($urls, 0, 2)) . '.',
            'Pin a current stable release and add Subresource Integrity.'
        );
    } else {
        $findings[] = okf('No beta/pre-release library versions', 'No resource URLs suggest beta or pre-release versions.');
    }
    return $findings;
}

function check_tracking_scripts(array $ctx): array
{
    $findings = [];
    $doc = html_doc((string) $ctx['body']);
    if ($doc === null) {
        return $findings;
    }
    $trackers = [];
    foreach ($doc->getElementsByTagName('script') as $script) {
        $src = (string) $script->getAttribute('src');
        if ($src === '') {
            continue;
        }
        $base = strtolower(basename((string) parse_url($src, PHP_URL_PATH)));
        if (preg_match('~(?:^|[._-])(track|tracking|analytics|pixel|telemetry|beacon|fingerprint)(?:[._-]|$)~i', $base)) {
            $trackers[] = $src;
        }
    }
    $trackers = array_values(array_unique($trackers));
    if ($trackers !== []) {
        $findings[] = finding(
            'info',
            'Tracking/analytics script detected',
            'A script name suggests tracking or analytics: ' . implode(', ', array_slice($trackers, 0, 3)) . '.',
            'Review what it collects and where it sends data; disclose it in a privacy policy.'
        );
    } else {
        $findings[] = okf('No tracking scripts detected', 'No script names suggest tracking or analytics.');
    }
    return $findings;
}

/* ------------------------------------------------------------------ *
 * API keys / secrets in page source
 * ------------------------------------------------------------------ */

function check_exposed_secrets(array $ctx): array
{
    $findings = [];
    $body = (string) $ctx['body'];
    if ($body === '') {
        return $findings;
    }

    $high = [];
    $medium = [];
    foreach ([
        'AWS access key' => '~AKIA[0-9A-Z]{16}~',
        'Stripe secret key' => '~sk_live_[0-9a-zA-Z]{10,}~',
        'GitHub token' => '~gh[pousr]_[0-9a-zA-Z]{30,}~',
        'Slack token' => '~xox[baprs]-[0-9a-zA-Z-]{10,}~',
    ] as $label => $regex) {
        if (preg_match($regex, $body)) {
            $high[] = $label;
        }
    }
    foreach ([
        'Google API key' => '~AIza[0-9A-Za-z_\-]{30,}~',
        'Stripe publishable key' => '~pk_live_[0-9a-zA-Z]{10,}~',
    ] as $label => $regex) {
        if (preg_match($regex, $body)) {
            $medium[] = $label;
        }
    }

    if ($high !== []) {
        $findings[] = finding(
            'high',
            'Secret exposed in page source',
            'The page source contains a real secret: ' . implode(', ', $high) . '. These must never reach the browser.',
            'Revoke/rotate the secret immediately and move it server-side.'
        );
    } elseif ($medium !== []) {
        $findings[] = finding(
            'medium',
            'API key exposed in page source',
            'The page source contains ' . implode(', ', $medium) . ', which can be abused (e.g. quota theft) if unrestricted.',
            'Restrict the key by HTTP referrer and API, set a quota, and rotate it.'
        );
    } else {
        $findings[] = okf('No API keys or secrets in page source', 'No known API-key or secret patterns were found in the page.');
    }
    return $findings;
}

function check_javascript_urls(array $ctx): array
{
    $findings = [];
    $body = (string) $ctx['body'];
    if ($body === '') {
        return $findings;
    }
    $count = (int) preg_match_all('~(?:href|src|action)\s*=\s*["\']javascript:~i', $body);
    if ($count > 0) {
        $findings[] = finding(
            'low',
            'javascript: URL(s) used',
            $count . ' javascript: URL(s) found in the page. These are an XSS vector if any part is user-controlled.',
            'Replace with a real anchor href or an addEventListener handler.'
        );
    } else {
        $findings[] = okf('No javascript: URLs', 'No javascript: URLs found in the page.');
    }
    return $findings;
}

/* ------------------------------------------------------------------ *
 * Response stability (bot management / A-B testing detection)
 * ------------------------------------------------------------------ */

function check_response_stability(array $ctx): array
{
    $findings = [];
    $second = http_fetch((string) $ctx['url'], ['follow' => true]);
    if ($second['errno'] !== 0 && $second['status'] === 0) {
        return $findings; // second fetch failed — cannot compare
    }

    $diffs = [];
    if ((int) $second['status'] !== (int) $ctx['status']) {
        $diffs[] = 'status (' . (int) $ctx['status'] . ' vs ' . (int) $second['status'] . ')';
    }
    foreach ([
        'strict-transport-security', 'content-security-policy', 'x-frame-options',
        'x-content-type-options', 'server', 'permissions-policy', 'referrer-policy',
        'access-control-allow-origin',
    ] as $header) {
        $a = header_first($ctx['headers'], $header);
        $b = header_first($second['headers'], $header);
        if ($header === 'content-security-policy') {
            // A per-request nonce changes every time — it is not a response difference.
            $a = preg_replace("~'nonce-[^']+'~i", "'nonce-…'", $a) ?? $a;
            $b = preg_replace("~'nonce-[^']+'~i", "'nonce-…'", $b) ?? $b;
        }
        if ($a !== $b) {
            $diffs[] = $header . ' header';
        }
    }
    if ((int) $ctx['status'] === 200 && (int) $second['status'] === 200) {
        $a = (string) $ctx['body'];
        $b = (string) $second['body'];
        $denominator = max(1, max(strlen($a), strlen($b)));
        if (abs(strlen($a) - strlen($b)) / $denominator > 0.15) {
            $diffs[] = 'page content';
        }
    }

    if ($diffs !== []) {
        $findings[] = finding(
            'info',
            'Responses differ between requests',
            'Two identical requests returned different ' . implode(', ', array_unique(array_slice($diffs, 0, 5))) . '. This usually means bot management (Cloudflare/Akamai) or A/B testing, so individual findings may be unreliable.',
            'Re-scan to confirm findings.'
        );
    }
    return $findings;
}

/* ------------------------------------------------------------------ *
 * Bot-protection block / challenge page detection
 * ------------------------------------------------------------------ */

/**
 * Recognise a bot-protection challenge or block page.
 * Returns ['provider' => string, 'kind' => string, 'status' => int] or null.
 */
function bot_block_signature(array $ctx): ?array
{
    $status = (int) ($ctx['status'] ?? 0);
    $body = strtolower((string) ($ctx['body'] ?? ''));
    $headers = is_array($ctx['headers'] ?? null) ? $ctx['headers'] : [];
    $cfMitigated = strtolower(header_first($headers, 'cf-mitigated'));

    $blockStatus = in_array($status, [403, 429, 503], true);
    $cfMarked = ($cfMitigated === 'challenge' || $cfMitigated === 'block');

    $provider = '';
    $kind = '';

    // Cloudflare's challenge-platform script is also injected into normal 200
    // pages, so body markers alone only count for a block status (or when the
    // page is clearly the challenge page).
    $cfBody = str_contains($body, 'just a moment...')
        || str_contains($body, 'enable javascript and cookies to continue')
        || str_contains($body, 'cf_chl_opt')
        || str_contains($body, 'cf_chl_')
        || str_contains($body, '/cdn-cgi/challenge-platform')
        || str_contains($body, 'cf-browser-verification')
        || str_contains($body, '__cf_chl');
    $cfTitle = str_contains($body, 'attention required! | cloudflare')
        || str_contains($body, '<title>just a moment...');

    if ($cfMarked || $cfTitle || ($blockStatus && $cfBody)) {
        $provider = 'Cloudflare';
        $kind = ($cfMitigated === 'block'
            || str_contains($body, 'attention required')
            || str_contains($body, 'error 1020')
            || str_contains($body, 'cf-error-details')) ? 'block page' : 'challenge page';
    } elseif ($blockStatus && (str_contains($body, 'incapsula incident id') || str_contains($body, '_incapsula_resource'))) {
        $provider = 'Imperva/Incapsula';
        $kind = 'block page';
    } elseif ($blockStatus && (str_contains($body, 'datadome') || str_contains($body, 'captcha-delivery.com'))) {
        $provider = 'DataDome';
        $kind = 'challenge page';
    } elseif ($blockStatus && (str_contains($body, 'px-captcha') || str_contains($body, 'perimeterx'))) {
        $provider = 'PerimeterX';
        $kind = 'challenge page';
    } elseif ($blockStatus && str_contains($body, 'access denied') && str_contains($body, 'reference #')) {
        $provider = 'Akamai';
        $kind = 'block page';
    } elseif ($blockStatus && str_contains($body, 'sucuri website firewall')) {
        $provider = 'Sucuri';
        $kind = 'block page';
    } elseif ($blockStatus && (str_contains($body, 'aws-waf-token') || (str_contains($body, 'request blocked') && str_contains($body, 'aws')))) {
        $provider = 'AWS WAF';
        $kind = 'block page';
    } elseif ($blockStatus
        && (str_contains($body, 'verify you are human')
            || str_contains($body, 'are you a robot')
            || str_contains($body, 'checking your browser')
            || str_contains($body, 'captcha'))
    ) {
        $provider = 'bot protection';
        $kind = 'challenge/block page';
    }

    if ($provider === '') {
        return null;
    }
    return ['provider' => $provider, 'kind' => $kind, 'status' => $status];
}

function check_bot_block(array $ctx): array
{
    $findings = [];
    $sig = bot_block_signature($ctx);
    if ($sig === null) {
        return $findings;
    }
    $findings[] = finding(
        'info',
        'Bot protection blocked the scan (' . $sig['provider'] . ' ' . $sig['kind'] . ')',
        'The scanner got a ' . $sig['provider'] . ' ' . $sig['kind'] . ' (HTTP ' . $sig['status'] . '), not the real site. The findings and score in this report describe that page, not the application, so they may be misleading.',
        'Re-scan from an allowed network, or use Manual assist → browser capture (the bookmarklet fetches the page in your own browser), or allowlist the scanner IP in the WAF.'
    );
    return $findings;
}

/* ------------------------------------------------------------------ *
 * Login / brute-force protection, file upload, consent, WAF, errors
 * ------------------------------------------------------------------ */

function check_login_security(array $ctx): array
{
    $findings = [];
    $doc = html_doc((string) $ctx['body']);
    if ($doc === null) {
        return $findings;
    }
    $hasLogin = false;
    foreach ($doc->getElementsByTagName('form') as $form) {
        foreach ($form->getElementsByTagName('input') as $input) {
            if (strtolower((string) $input->getAttribute('type')) === 'password') {
                $hasLogin = true;
                break 2;
            }
        }
    }
    if (!$hasLogin) {
        return $findings;
    }
    $body = strtolower((string) $ctx['body']);
    $hasCaptcha = str_contains($body, 'recaptcha') || str_contains($body, 'hcaptcha')
        || str_contains($body, 'turnstile') || str_contains($body, 'captcha');
    if ($hasCaptcha) {
        $findings[] = okf('Login form has CAPTCHA protection', 'A login form is present and a CAPTCHA/reCAPTCHA is referenced, which helps against brute force.');
    } else {
        $findings[] = finding('info', 'Login form has no visible CAPTCHA', 'A login form is present but no CAPTCHA/reCAPTCHA is referenced in the page, so brute-force protection cannot be confirmed externally.', 'Add a CAPTCHA/reCAPTCHA and rate limiting to the login.');
    }
    return $findings;
}

function check_file_upload(array $ctx): array
{
    $findings = [];
    $doc = html_doc((string) $ctx['body']);
    if ($doc === null) {
        return $findings;
    }
    foreach ($doc->getElementsByTagName('input') as $input) {
        if (strtolower((string) $input->getAttribute('type')) === 'file') {
            $findings[] = finding('info', 'File upload form present', 'The page has a file-upload field. Server-side validation (MIME type by magic bytes, renaming, size limits) cannot be confirmed externally.', 'Validate files server-side and store them outside the web root.');
            break;
        }
    }
    return $findings;
}

function check_consent_platform(array $ctx): array
{
    $findings = [];
    $body = strtolower((string) $ctx['body']);
    if ($body === '') {
        return $findings;
    }
    $found = [];
    foreach (['onetrust', 'cookiebot', 'usercentrics', 'didomi', 'quantcast', 'trustarc', 'cookieyes', 'consentmanager', 'borlabs', 'complianz'] as $platform) {
        if (str_contains($body, $platform)) {
            $found[] = $platform;
        }
    }
    if ($found !== []) {
        $findings[] = okf('Consent management platform detected', 'A consent platform is referenced (' . implode(', ', array_slice($found, 0, 2)) . ').');
    } elseif (trackers_found($ctx) !== []) {
        $findings[] = finding('info', 'Trackers present with no consent platform', 'Third-party trackers are loaded but no consent management platform was detected in the page.', 'Add a consent management platform or load trackers only after opt-in.');
    }
    return $findings;
}

function check_waf(array $ctx): array
{
    $findings = [];
    $headers = $ctx['headers'];
    $server = strtolower(header_first($headers, 'server'));
    $waf = '';
    if (str_contains($server, 'cloudflare') || header_first($headers, 'cf-ray') !== '') {
        $waf = 'Cloudflare';
    } elseif (header_first($headers, 'x-sucuri-id') !== '' || str_contains($server, 'sucuri')) {
        $waf = 'Sucuri';
    } elseif (str_contains($server, 'akamai') || header_first($headers, 'x-akamai-transformed') !== '') {
        $waf = 'Akamai';
    } elseif (str_contains($server, 'incapsula') || header_first($headers, 'x-cdn') !== '') {
        $waf = 'Incapsula';
    } elseif (header_first($headers, 'x-amzn-requestid') !== '' || header_first($headers, 'x-amz-cf-id') !== '') {
        $waf = 'AWS';
    }
    if ($waf !== '') {
        $findings[] = okf('Web application firewall detected', 'The site appears to sit behind a WAF: ' . $waf . '.');
    }
    return $findings;
}

function check_verbose_errors(array $ctx): array
{
    $findings = [];
    $body = (string) $ctx['body'];
    if ($body === '') {
        return $findings;
    }
    $hits = [];
    foreach (['Fatal error', 'Stack trace', 'Traceback (most recent call last)', 'Uncaught Exception', 'Uncaught Error', 'SQLSTATE', 'PDOException'] as $pattern) {
        if (stripos($body, $pattern) !== false) {
            $hits[] = $pattern;
        }
    }
    if ($hits !== []) {
        $findings[] = finding('low', 'Verbose error messages in page', 'The page reveals internal error text (' . implode(', ', array_slice($hits, 0, 4)) . '), which gives an attacker implementation details.', 'Turn off display_errors and show generic error pages.');
    }
    return $findings;
}

/* ------------------------------------------------------------------ *
 * CMS disclosure and dangerous endpoints
 * ------------------------------------------------------------------ */

function check_cms(array $ctx): array
{
    $findings = [];
    $body = strtolower((string) $ctx['body']);

    // CMS/technology version: from a <meta name="generator"> tag or a WordPress asset ?ver= query string.
    $html = (string) $ctx['body'];
    $version = '';
    $doc = html_doc($html);
    if ($doc !== null) {
        foreach ($doc->getElementsByTagName('meta') as $meta) {
            if (strtolower((string) $meta->getAttribute('name')) === 'generator') {
                $content = trim((string) $meta->getAttribute('content'));
                if (preg_match('~\d+(\.\d+)+~', $content, $m)) {
                    $version = $m[0];
                }
                break;
            }
        }
    }
    if ($version === '' && preg_match('~(?:wp-content|wp-includes)[^"\'\s]*[?&]ver=(\d+(?:\.\d+)+)~i', $html, $m)) {
        $version = $m[1];
    }
    if ($version !== '') {
        $findings[] = finding('low', 'CMS/technology version disclosed', 'The page reveals its software version (' . $version . '), which helps attackers pick known exploits.', 'Remove the generator meta tag or asset version query strings, or suppress the version.');
    }

    // WordPress XML-RPC endpoint (a common brute-force / DDoS amplification vector).
    if (str_contains($body, 'wp-content') || str_contains($body, 'wp-includes') || str_contains($body, 'wordpress')) {
        $origin = origin_of($ctx['final_url']);
        $res = http_fetch($origin . '/xmlrpc.php', ['max_bytes' => 65536]);
        if ($res['status'] === 200 || $res['status'] === 405) {
            $findings[] = finding('low', 'XML-RPC endpoint exposed', 'The WordPress XML-RPC endpoint (xmlrpc.php) is reachable, a common brute-force and DDoS amplification vector.', 'Disable XML-RPC unless it is genuinely needed.');
        }

        // WordPress REST API user enumeration.
        $users = http_fetch($origin . '/wp-json/wp/v2/users', ['max_bytes' => 65536]);
        if ($users['status'] === 200 && preg_match('~^\s*\[~', $users['body'])) {
            $findings[] = finding(
                'medium',
                'WordPress REST API exposes a user list',
                'GET /wp-json/wp/v2/users returns JSON, which can reveal author accounts for enumeration.',
                'Restrict /wp-json/wp/v2/users or require authentication (e.g. via a plugin or server rule).'
            );
        }
    }

    return $findings;
}

function check_cache_control(array $ctx): array
{
    $findings = [];
    $cc = strtolower(header_first($ctx['headers'], 'cache-control'));
    if (str_contains($cc, 'no-store')) {
        $findings[] = okf('Cache-Control: no-store', 'The response tells caches not to store it.');
    } else {
        $findings[] = finding('info', 'No Cache-Control: no-store', 'The response does not set no-store, so sensitive content may be cached by browsers or proxies.', 'Send Cache-Control: no-store on pages with personal or sensitive data.');
    }
    return $findings;
}

function check_sensitive_url_data(array $ctx): array
{
    $findings = [];
    $names = 'token|access_token|api_key|apikey|password|passwd|secret|signature|jwt|credential|sessid|session_id|private_key';

    // The scanned URL itself.
    $query = (string) parse_url($ctx['final_url'], PHP_URL_QUERY);
    if ($query !== '' && preg_match('~[?&](' . $names . ')=~i', '?' . $query)) {
        $findings[] = finding('low', 'Sensitive data in URL query string', 'The scanned URL carries a sensitive parameter name in its query string, which leaks via Referer headers, logs and browser history.', 'Move tokens, keys and secrets out of the URL (use POST bodies or headers).');
    }

    // Links in the page.
    $doc = html_doc((string) $ctx['body']);
    if ($doc !== null) {
        $found = [];
        foreach ($doc->getElementsByTagName('a') as $a) {
            $href = (string) $a->getAttribute('href');
            if (preg_match('~[?&](' . $names . ')=~i', $href)) {
                $found[] = $href;
                if (count($found) >= 2) {
                    break;
                }
            }
        }
        if ($found !== []) {
            $findings[] = finding('low', 'Sensitive data in page URLs', 'Links in the page carry sensitive query parameters: ' . implode(', ', array_slice($found, 0, 2)) . '.', 'Move tokens, keys and secrets out of URLs.');
        }
    }

    return $findings;
}

/* ------------------------------------------------------------------ *
 * Orchestrator
 * ------------------------------------------------------------------ */

function run_scan(string $rawUrl, array $opts = []): array
{
    $started = microtime(true);
    ht_activity_log('scan.run.start', ['kind' => 'live', 'url' => $rawUrl, 'ai' => !empty($opts['ai']), 'active' => !empty($opts['active']), 'browser_ua' => !empty($opts['browser_ua']), 'cookies_supplied' => trim((string) ($opts['cookies'] ?? '')) !== '']);
    $url = normalize_url($rawUrl);
    if ($url === '') {
        return scan_error('Enter a valid URL, for example https://example.com');
    }
    if (chars($url) > (int) cfg('max_url_length', 2048)) {
        return scan_error('That URL is too long.');
    }
    ht_activity_log('scan.normalized', ['kind' => 'live', 'input' => $rawUrl, 'normalized' => $url, 'host' => strtolower((string) parse_url($url, PHP_URL_HOST))]);

    // Optional: present as a normal browser so bot management serves the real page.
    $GLOBALS['http_browser_mode'] = !empty($opts['browser_ua']);
    if ($GLOBALS['http_browser_mode']) {
        $GLOBALS['app_config']['user_agent'] = (string) cfg('browser_user_agent', cfg('user_agent'));
    }
    http_cookie_reset();

    $host = (string) parse_url($url, PHP_URL_HOST);

    // Optional manual assist: cookies copied from a browser session, either a bare
    // Cookie header value or a pasted header block containing a Cookie: line.
    $extraCookies = trim((string) ($opts['cookies'] ?? ''));
    if (preg_match('~^\s*cookie\s*:\s*(.+)$~mi', $extraCookies, $m)) {
        $extraCookies = trim($m[1]);
    }
    $GLOBALS['http_extra_cookies'] = str_replace(["\r", "\n"], ' ', $extraCookies);
    $GLOBALS['http_cookie_host'] = strtolower($host);

    $hc = host_classification($host);
    ht_activity_log('scan.host_classification', ['kind' => 'live', 'host' => $host, 'ok' => !empty($hc['ok']), 'private' => !empty($hc['private']), 'ips' => $hc['ips'] ?? [], 'reason' => (string) ($hc['reason'] ?? '')]);
    if (!$hc['ok']) {
        return scan_error($hc['reason']);
    }
    if (!empty(cfg('block_private_ips', false)) && $hc['private']) {
        return scan_error('This server scans public sites only. Private or internal addresses are blocked.');
    }

    $primary = http_fetch($url, ['follow' => true]);
    ht_activity_log('scan.fetch_primary', ['kind' => 'live', 'url' => $url, 'status' => (int) ($primary['status'] ?? 0), 'final_url' => (string) ($primary['final_url'] ?? ''), 'errno' => (int) ($primary['errno'] ?? 0), 'error' => (string) ($primary['error'] ?? ''), 'time' => $primary['time'] ?? null, 'redirects' => (int) ($primary['redirects'] ?? 0), 'body_bytes' => strlen((string) ($primary['body'] ?? '')), 'headers' => count((array) ($primary['headers'] ?? [])), 'cert' => !empty($primary['cert'])]);
    if ($primary['errno'] !== 0 && $primary['status'] === 0) {
        if (is_ssl_error($primary['errno'])) {
            return [
                'ok' => false,
                'error' => '',
                'tls_error' => true,
                'message' => 'The site has an invalid or untrusted TLS certificate: ' . $primary['error'],
            ];
        }
        return scan_error('Could not reach ' . $url . ' - ' . friendly_curl_error($primary['errno'], $primary['error']));
    }

    $finalUrl = $primary['final_url'] ?: $url;
    $ctx = [
        'url' => $url,
        'final_url' => $finalUrl,
        'scheme' => strtolower((string) parse_url($finalUrl, PHP_URL_SCHEME)),
        'host' => strtolower((string) parse_url($finalUrl, PHP_URL_HOST)),
        'status' => $primary['status'],
        'headers' => $primary['headers'],
        'body' => $primary['body'],
        'cert' => $primary['cert'],
        'errno' => $primary['errno'],
        'error' => $primary['error'],
        'private' => $hc['private'],
        'ips' => $hc['ips'],
        'external_hosts' => [],
        'time' => $primary['time'] ?? null,
        'redirects' => $primary['redirects'] ?? 0,
    ];

    $groups = [];
    $groups['https'] = ['title' => 'HTTPS & TLS', 'findings' => array_merge(ht_logged_check('check_https', $ctx), ht_logged_check('check_tls_version', $ctx), ht_logged_check('check_old_tls', $ctx), ht_logged_check('check_response_stability', $ctx))];
    $groups['headers'] = ['title' => 'Security headers', 'findings' => array_merge(ht_logged_check('check_headers', $ctx), ht_logged_check('check_cors', $ctx), ht_logged_check('check_cache_control', $ctx))];
    $groups['cookies'] = ['title' => 'Cookies', 'findings' => array_merge(ht_logged_check('check_cookies', $ctx), ht_logged_check('check_session_without_login', $ctx))];
    $groups['disclosure'] = ['title' => 'Information disclosure', 'findings' => array_merge(ht_logged_check('check_disclosure', $ctx), ht_logged_check('check_exposed_email', $ctx), ht_logged_check('check_exposed_secrets', $ctx), ht_logged_check('check_waf', $ctx), ht_logged_check('check_verbose_errors', $ctx), ht_logged_check('check_cms', $ctx), ht_logged_check('check_sensitive_url_data', $ctx))];
    $groups['content'] = ['title' => 'Content & third-party', 'findings' => array_merge(
        ht_logged_check('check_mixed_content', $ctx),
        ht_logged_check('check_forms_https', $ctx),
        ht_logged_check('check_sri', $ctx),
        ht_logged_check('check_securitytxt', $ctx),
        ht_logged_check('check_privacy_policy', $ctx),
        ht_logged_check('check_canvas_fingerprinting', $ctx),
        ht_logged_check('check_admin_entry', $ctx),
        ht_logged_check('check_inline_csp', $ctx),
        ht_logged_check('check_form_csrf', $ctx),
        ht_logged_check('check_beta_cdn', $ctx),
        ht_logged_check('check_javascript_urls', $ctx),
        ht_logged_check('check_login_security', $ctx),
        ht_logged_check('check_file_upload', $ctx),
    )];
    $groups['privacy'] = ['title' => 'Privacy & tracking', 'findings' => array_merge(ht_logged_check('check_privacy', $ctx), ht_logged_check('check_third_party_resources', $ctx), ht_logged_check('check_tracking_scripts', $ctx), ht_logged_check('check_consent_platform', $ctx), ht_logged_check('check_google_translate', $ctx))];
    $groups['files'] = ['title' => 'Exposed files & directories', 'findings' => ht_logged_check('check_files', $ctx)];
    $groups['ports'] = ['title' => 'Open ports', 'findings' => ht_logged_check('check_ports', $ctx)];
    $groups['dns'] = ['title' => 'Email & DNS', 'findings' => ht_logged_check('check_dns', $ctx)];
    if (!empty($opts['active'])) {
        $groups['injection'] = ['title' => 'Injection detection', 'findings' => ht_logged_check('check_injection', $ctx)];
    }

    $blocked = bot_block_signature($ctx);
    if ($blocked !== null) {
        $groups = ['reliability' => ['title' => 'Scan reliability', 'findings' => ht_logged_check('check_bot_block', $ctx)]] + $groups;
    }

    $groups = add_finding_caveats($groups);

    $counts = ['high' => 0, 'medium' => 0, 'low' => 0, 'info' => 0, 'ok' => 0];
    foreach ($groups as $group) {
        foreach ($group['findings'] as $f) {
            $severity = (string) $f['severity'];
            if (isset($counts[$severity])) {
                $counts[$severity]++;
            }
        }
    }
    $score = 100 - ($counts['high'] * 15 + $counts['medium'] * 8 + $counts['low'] * 3 + $counts['info'] * 1);
    $score = max(0, min(100, $score));
    ht_activity_log('scan.scored', ['kind' => 'live', 'url' => $url, 'counts' => $counts, 'score' => $score, 'grade' => score_grade($score), 'blocked' => is_array($blocked) ? (string) ($blocked['provider'] ?? '') : '']);

    $quality = quality_report($ctx);
    ht_activity_log('scan.quality', ['kind' => 'live', 'url' => $url, 'score' => (int) ($quality['score'] ?? 0), 'grade' => (string) ($quality['grade'] ?? ''), 'counts' => $quality['counts'] ?? []]);

    $ai = ['enabled' => false, 'available' => false, 'ok' => false, 'error' => '', 'summary' => '', 'security' => [], 'privacy' => [], 'recommendations' => [], 'raw' => ''];
    if (!empty($opts['ai'])) {
        $ctx['external_hosts'] = html_extract($ctx)['external_hosts'] ?? [];
        ht_activity_log('ai.analysis.start', ['kind' => 'live', 'url' => $url]);
        $ai = analyze_with_deepseek($ctx, $groups, $counts);
        ht_activity_log('ai.analysis.result', ['kind' => 'live', 'url' => $url, 'ok' => !empty($ai['ok']), 'available' => !empty($ai['available']), 'error' => (string) ($ai['error'] ?? ''), 'summary' => (string) ($ai['summary'] ?? ''), 'security' => count((array) ($ai['security'] ?? [])), 'privacy' => count((array) ($ai['privacy'] ?? [])), 'recommendations' => count((array) ($ai['recommendations'] ?? []))]);
    }

    ht_activity_log('scan.complete', ['kind' => 'live', 'url' => $url, 'ok' => true, 'score' => $score, 'grade' => score_grade($score), 'counts' => $counts, 'groups' => count($groups), 'quality_score' => (int) ($quality['score'] ?? 0), 'ai_ok' => !empty($ai['ok']), 'ms' => (int) round((microtime(true) - $started) * 1000)]);
    return [
        'ok' => true,
        'target' => [
            'url' => $url,
            'final_url' => $finalUrl,
            'scheme' => $ctx['scheme'],
            'host' => $ctx['host'],
            'status' => $primary['status'],
            'private' => $hc['private'],
            'ips' => $hc['ips'],
        ],
        'score' => $score,
        'grade' => score_grade($score),
        'counts' => $counts,
        'groups' => array_values($groups),
        'quality' => $quality,
        'ai' => $ai,
        'blocked' => $blocked,
        'meta' => [
            'duration' => round(microtime(true) - $started, 2),
            'note' => $blocked !== null
                ? 'Bot protection (' . $blocked['provider'] . ') returned a ' . $blocked['kind'] . '. The findings below describe that page, not the real site.'
                : ($hc['private'] ? 'Target resolved to a private/local address - it was scanned over your network.' : ''),
        ],
    ];
}

/**
 * Analyse a browser snapshot (status, headers and HTML captured by the
 * manual-assist bookmarklet). Header/content/privacy checks use the captured
 * response; TLS/certificate, DNS, ports and (optionally) DeepSeek run live.
 */
function run_snapshot_scan(array $snap, array $opts = []): array
{
    $started = microtime(true);
    ht_activity_log('scan.run.start', ['kind' => 'snapshot', 'url' => (string) ($snap['url'] ?? ''), 'ai' => !empty($opts['ai']), 'status' => (int) ($snap['status'] ?? 0)]);

    $url = normalize_url((string) ($snap['url'] ?? ''));
    if ($url === '') {
        return scan_error('The snapshot has no valid URL.');
    }
    $finalUrl = normalize_url((string) ($snap['final_url'] ?? $url));
    if ($finalUrl === '') {
        $finalUrl = $url;
    }
    $status = (int) ($snap['status'] ?? 0);
    $body = is_string($snap['body'] ?? null) ? $snap['body'] : '';
    if (strlen($body) > 2000000) {
        return scan_error('The snapshot is too large (max 2 MB).');
    }

    $headers = [];
    $rawHeaders = is_array($snap['headers'] ?? null) ? $snap['headers'] : [];
    foreach ($rawHeaders as $name => $value) {
        $name = strtolower(trim((string) $name));
        if ($name === '' || $name === 'set-cookie') {
            continue;
        }
        if (is_array($value)) {
            foreach ($value as $v) {
                $headers[$name][] = trim((string) $v);
            }
        } elseif (is_scalar($value)) {
            $headers[$name][] = trim((string) $value);
        }
    }

    $host = strtolower((string) parse_url($finalUrl, PHP_URL_HOST));
    ht_activity_log('scan.normalized', ['kind' => 'snapshot', 'input' => (string) ($snap['url'] ?? ''), 'normalized' => $url, 'final_url' => $finalUrl, 'host' => $host, 'status' => $status, 'body_bytes' => strlen($body), 'headers' => count($headers)]);
    $ctx = [
        'url' => $url,
        'final_url' => $finalUrl,
        'scheme' => strtolower((string) parse_url($finalUrl, PHP_URL_SCHEME)),
        'host' => $host,
        'status' => $status,
        'headers' => $headers,
        'body' => $body,
        'cert' => null,
        'errno' => 0,
        'error' => '',
        'private' => false,
        'ips' => [],
        'external_hosts' => [],
    ];

    // The browser captured the page response, but the network is still reachable
    // for the non-HTTP checks: TLS/certificate, DNS and open ports.
    $certProbe = http_fetch($finalUrl, ['follow' => false]);
    ht_activity_log('scan.cert_probe', ['kind' => 'snapshot', 'url' => $finalUrl, 'status' => (int) ($certProbe['status'] ?? 0), 'errno' => (int) ($certProbe['errno'] ?? 0), 'error' => (string) ($certProbe['error'] ?? ''), 'cert' => !empty($certProbe['cert'])]);
    if (!empty($certProbe['cert'])) {
        $ctx['cert'] = $certProbe['cert'];
    }

    $groups = [];
    $groups['https'] = ['title' => 'HTTPS & TLS', 'findings' => array_merge(ht_logged_check('check_https', $ctx), ht_logged_check('check_tls_version', $ctx), ht_logged_check('check_old_tls', $ctx))];
    $groups['headers'] = ['title' => 'Security headers', 'findings' => array_merge(ht_logged_check('check_headers', $ctx), ht_logged_check('check_cache_control', $ctx))];
    $groups['disclosure'] = ['title' => 'Information disclosure', 'findings' => array_merge(ht_logged_check('check_disclosure', $ctx), ht_logged_check('check_exposed_email', $ctx), ht_logged_check('check_exposed_secrets', $ctx), ht_logged_check('check_waf', $ctx), ht_logged_check('check_verbose_errors', $ctx), ht_logged_check('check_cms', $ctx), ht_logged_check('check_sensitive_url_data', $ctx))];
    $groups['content'] = ['title' => 'Content & third-party', 'findings' => array_merge(
        ht_logged_check('check_mixed_content', $ctx),
        ht_logged_check('check_forms_https', $ctx),
        ht_logged_check('check_sri', $ctx),
        ht_logged_check('check_privacy_policy', $ctx),
        ht_logged_check('check_canvas_fingerprinting', $ctx),
        ht_logged_check('check_admin_entry', $ctx),
        ht_logged_check('check_inline_csp', $ctx),
        ht_logged_check('check_form_csrf', $ctx),
        ht_logged_check('check_beta_cdn', $ctx),
        ht_logged_check('check_javascript_urls', $ctx),
        ht_logged_check('check_login_security', $ctx),
        ht_logged_check('check_file_upload', $ctx),
    )];
    $groups['privacy'] = ['title' => 'Privacy & tracking', 'findings' => array_merge(ht_logged_check('check_privacy', $ctx), ht_logged_check('check_third_party_resources', $ctx), ht_logged_check('check_tracking_scripts', $ctx), ht_logged_check('check_consent_platform', $ctx), ht_logged_check('check_google_translate', $ctx))];
    $groups['ports'] = ['title' => 'Open ports', 'findings' => ht_logged_check('check_ports', $ctx)];
    $groups['dns'] = ['title' => 'Email & DNS', 'findings' => ht_logged_check('check_dns', $ctx)];

    $blocked = bot_block_signature($ctx);
    if ($blocked !== null) {
        $groups = ['reliability' => ['title' => 'Scan reliability', 'findings' => ht_logged_check('check_bot_block', $ctx)]] + $groups;
    }

    $groups = add_finding_caveats($groups);

    $counts = ['high' => 0, 'medium' => 0, 'low' => 0, 'info' => 0, 'ok' => 0];
    foreach ($groups as $group) {
        foreach ($group['findings'] as $f) {
            $severity = (string) $f['severity'];
            if (isset($counts[$severity])) {
                $counts[$severity]++;
            }
        }
    }
    $score = 100 - ($counts['high'] * 15 + $counts['medium'] * 8 + $counts['low'] * 3 + $counts['info'] * 1);
    $score = max(0, min(100, $score));
    ht_activity_log('scan.scored', ['kind' => 'snapshot', 'url' => $url, 'counts' => $counts, 'score' => $score, 'grade' => score_grade($score), 'blocked' => is_array($blocked) ? (string) ($blocked['provider'] ?? '') : '']);

    $quality = quality_report($ctx);
    ht_activity_log('scan.quality', ['kind' => 'snapshot', 'url' => $url, 'score' => (int) ($quality['score'] ?? 0), 'grade' => (string) ($quality['grade'] ?? ''), 'counts' => $quality['counts'] ?? []]);

    $ai = ['enabled' => false, 'available' => false, 'ok' => false, 'error' => '', 'summary' => '', 'security' => [], 'privacy' => [], 'recommendations' => [], 'raw' => ''];
    if (!empty($opts['ai'])) {
        $ctx['external_hosts'] = html_extract($ctx)['external_hosts'] ?? [];
        ht_activity_log('ai.analysis.start', ['kind' => 'snapshot', 'url' => $url]);
        $ai = analyze_with_deepseek($ctx, $groups, $counts);
        ht_activity_log('ai.analysis.result', ['kind' => 'snapshot', 'url' => $url, 'ok' => !empty($ai['ok']), 'available' => !empty($ai['available']), 'error' => (string) ($ai['error'] ?? ''), 'summary' => (string) ($ai['summary'] ?? ''), 'security' => count((array) ($ai['security'] ?? [])), 'privacy' => count((array) ($ai['privacy'] ?? [])), 'recommendations' => count((array) ($ai['recommendations'] ?? []))]);
    }

    ht_activity_log('scan.complete', ['kind' => 'snapshot', 'url' => $url, 'ok' => true, 'score' => $score, 'grade' => score_grade($score), 'counts' => $counts, 'groups' => count($groups), 'quality_score' => (int) ($quality['score'] ?? 0), 'ai_ok' => !empty($ai['ok']), 'ms' => (int) round((microtime(true) - $started) * 1000)]);
    return [
        'ok' => true,
        'snapshot' => true,
        'target' => [
            'url' => $url,
            'final_url' => $finalUrl,
            'scheme' => $ctx['scheme'],
            'host' => $host,
            'status' => $status,
            'private' => false,
            'ips' => [],
        ],
        'score' => $score,
        'grade' => score_grade($score),
        'counts' => $counts,
        'groups' => array_values($groups),
        'quality' => $quality,
        'ai' => $ai,
        'blocked' => $blocked,
        'meta' => [
            'duration' => round(microtime(true) - $started, 2),
            'note' => 'Browser snapshot (captured in your browser) + live TLS/certificate, DNS, open-port and AI checks. Not run: cookies (browser JS cannot read Set-Cookie), exposed files, security.txt, CORS, response stability, XML-RPC and active probes.',
        ],
    ];
}
