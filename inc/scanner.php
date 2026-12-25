<?php
declare(strict_types=1);

/**
 * The scan engine. Every check is read-only and non-destructive. The two
 * "active" checks (reflected-input and SQL-error detection) only use an inert
 * marker and a single quote — no exploit payloads, nothing is written back.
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
                'No HTTPS — traffic is unencrypted',
                'The site is only reachable over plain HTTP. Passwords, cookies and private content travel in clear text.',
                'Enable TLS (HTTPS) on the server and redirect http:// to https://.'
            );
        }
        $findings = array_merge($findings, check_hsts($ctx));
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
    } else {
        $findings[] = finding(
            'medium',
            'HTTP does not redirect to HTTPS',
            'A visitor (or attacker) can reach the site over unencrypted http://, allowing a downgrade or cookie theft if HSTS is absent.',
            'Redirect every http:// request to https://.'
        );
    }

    $findings = array_merge($findings, check_hsts($ctx));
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
 * Security headers
 * ------------------------------------------------------------------ */

function check_headers(array $ctx): array
{
    $findings = [];
    $h = $ctx['headers'];

    // Content-Security-Policy
    $csp = header_first($h, 'content-security-policy');
    if ($csp === '') {
        $findings[] = finding(
            'medium',
            'No Content-Security-Policy (CSP)',
            'CSP is your main defence against injected scripts (XSS). Without it, a single injection point can run arbitrary JavaScript.',
            "Add a CSP header, e.g. Content-Security-Policy: default-src 'self'"
        );
    } else {
        $weak = [];
        if (stripos($csp, 'unsafe-inline') !== false) {
            $weak[] = "allows 'unsafe-inline'";
        }
        if (stripos($csp, 'unsafe-eval') !== false) {
            $weak[] = "allows 'unsafe-eval'";
        }
        if (preg_match('~(?:^|;)\s*(?:default-src|script-src)\s+[^;]*\*~i', $csp)) {
            $weak[] = 'uses a wildcard (*) source';
        }
        if ($weak !== []) {
            $findings[] = finding('low', 'Content-Security-Policy is weak', 'CSP is present but ' . implode(', ', $weak) . ', which greatly reduces its protection.', "Tighten the policy and prefer nonces or hashes over 'unsafe-inline'.");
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
                continue; // homepage served for a missing path — not a real file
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
            // Protected — good. Only note the most sensitive ones.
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

/* ------------------------------------------------------------------ *
 * Orchestrator
 * ------------------------------------------------------------------ */

function run_scan(string $rawUrl, array $opts = []): array
{
    $started = microtime(true);
    $url = normalize_url($rawUrl);
    if ($url === '') {
        return scan_error('Enter a valid URL, for example https://example.com');
    }
    if (chars($url) > (int) cfg('max_url_length', 2048)) {
        return scan_error('That URL is too long.');
    }

    $host = (string) parse_url($url, PHP_URL_HOST);
    $hc = host_classification($host);
    if (!$hc['ok']) {
        return scan_error($hc['reason']);
    }
    if (!empty(cfg('block_private_ips', false)) && $hc['private']) {
        return scan_error('This server scans public sites only. Private or internal addresses are blocked.');
    }

    $primary = http_fetch($url, ['follow' => true]);
    if ($primary['errno'] !== 0 && $primary['status'] === 0) {
        if (is_ssl_error($primary['errno'])) {
            return [
                'ok' => false,
                'error' => '',
                'tls_error' => true,
                'message' => 'The site has an invalid or untrusted TLS certificate: ' . $primary['error'],
            ];
        }
        return scan_error('Could not reach ' . $url . ' — ' . friendly_curl_error($primary['errno'], $primary['error']));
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
    ];

    $groups = [];
    $groups['https'] = ['title' => 'HTTPS & TLS', 'findings' => check_https($ctx)];
    $groups['headers'] = ['title' => 'Security headers', 'findings' => check_headers($ctx)];
    $groups['cookies'] = ['title' => 'Cookies', 'findings' => check_cookies($ctx)];
    $groups['disclosure'] = ['title' => 'Information disclosure', 'findings' => check_disclosure($ctx)];
    $groups['privacy'] = ['title' => 'Privacy & tracking', 'findings' => check_privacy($ctx)];
    $groups['files'] = ['title' => 'Exposed files & directories', 'findings' => check_files($ctx)];
    if (!empty($opts['active'])) {
        $groups['injection'] = ['title' => 'Injection detection', 'findings' => check_injection($ctx)];
    }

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

    $ai = ['enabled' => false, 'available' => false, 'ok' => false, 'error' => '', 'summary' => '', 'security' => [], 'privacy' => [], 'recommendations' => [], 'raw' => ''];
    if (!empty($opts['ai'])) {
        $ctx['external_hosts'] = html_extract($ctx)['external_hosts'] ?? [];
        $ai = analyze_with_deepseek($ctx, $groups, $counts);
    }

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
        'ai' => $ai,
        'meta' => [
            'duration' => round(microtime(true) - $started, 2),
            'note' => $hc['private'] ? 'Target resolved to a private/local address — it was scanned over your network.' : '',
        ],
    ];
}
