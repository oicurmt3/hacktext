<?php
declare(strict_types=1);

/**
 * HTTP client for the target site, plus URL / host safety helpers.
 *
 * Everything here stays on the server. The client caps how much of a page it
 * reads, so probing a huge download (a backup file, a video) can't fill memory.
 */

/** Turn raw header lines into a lowercased name => list-of-values map. */
function header_map(array $lines): array
{
    $map = [];
    $last = null;
    foreach ($lines as $line) {
        $line = rtrim((string) $line, "\r\n");
        // Folded continuation line (deprecated but seen in the wild).
        if (($line !== '') && ($line[0] === ' ' || $line[0] === "\t") && $last !== null) {
            $map[$last][count($map[$last]) - 1] .= ' ' . trim($line);
            continue;
        }
        if (preg_match('~^([^:]+):\s*(.*)$~', $line, $m)) {
            $name = strtolower(trim($m[1]));
            $value = trim($m[2]);
            $map[$name][] = $value;
            $last = $name;
        } else {
            $last = null;
        }
    }
    return $map;
}

/** First value of a header, or ''. */
function header_first(array $map, string $name): string
{
    $list = $map[strtolower($name)] ?? [];
    return $list !== [] ? (string) $list[0] : '';
}

/** Every value of a header (Set-Cookie can repeat). */
function header_all(array $map, string $name): array
{
    return $map[strtolower($name)] ?? [];
}

/** Trim and normalise a URL. Returns '' when it is not a usable http(s) URL. */
function normalize_url(string $raw): string
{
    $raw = trim($raw);
    if ($raw === '') {
        return '';
    }
    if (!preg_match('~^[a-zA-Z][a-zA-Z0-9+.\-]*://~', $raw)) {
        $raw = 'https://' . $raw;
    }
    $parts = parse_url($raw);
    if (!is_array($parts) || empty($parts['host'])) {
        return '';
    }
    $scheme = strtolower((string) ($parts['scheme'] ?? ''));
    if (!in_array($scheme, ['http', 'https'], true)) {
        return '';
    }
    $host = strtolower((string) $parts['host']);
    // Never carry credentials or a fragment through.
    $port = isset($parts['port']) ? (':' . (int) $parts['port']) : '';
    $path = (string) ($parts['path'] ?? '/');
    if ($path === '') {
        $path = '/';
    }
    $query = isset($parts['query']) ? ('?' . $parts['query']) : '';
    return $scheme . '://' . $host . $port . $path . $query;
}

/** Resolve a host to its IPv4/IPv6 addresses (empty when it won't resolve). */
function resolve_host(string $host): array
{
    $ips = [];
    $literal = filter_var($host, FILTER_VALIDATE_IP);
    if ($literal !== false) {
        $ips[] = $literal;
    } else {
        $v4 = @gethostbyname($host);
        if ($v4 !== false && $v4 !== $host && filter_var($v4, FILTER_VALIDATE_IP, FILTER_FLAG_IPV4)) {
            $ips[] = $v4;
        }
        $records = @dns_get_record($host, DNS_A | DNS_AAAA);
        foreach (is_array($records) ? $records : [] as $record) {
            if (isset($record['ip']) && filter_var($record['ip'], FILTER_VALIDATE_IP, FILTER_FLAG_IPV4)) {
                $ips[] = $record['ip'];
            } elseif (isset($record['ipv6']) && filter_var($record['ipv6'], FILTER_VALIDATE_IP, FILTER_FLAG_IPV6)) {
                $ips[] = $record['ipv6'];
            }
        }
    }
    return array_values(array_unique($ips));
}

/** 'blocked' | 'private' | 'public' for one IP literal. */
function classify_ip(string $ip): string
{
    if (str_contains($ip, ':')) {
        $lower = strtolower($ip);
        if ($lower === '::1') {
            return 'private';
        }
        if ($lower === '::') {
            return 'blocked';
        }
        // Link-local (fe80::/10) and unique-local (fc00::/7).
        if (str_starts_with($lower, 'fe8') || str_starts_with($lower, 'fe9')
            || str_starts_with($lower, 'fea') || str_starts_with($lower, 'feb')
            || str_starts_with($lower, 'fc') || str_starts_with($lower, 'fd')) {
            return str_starts_with($lower, 'fe') ? 'blocked' : 'private';
        }
        return 'public';
    }
    $parts = explode('.', $ip);
    if (count($parts) !== 4) {
        return 'blocked';
    }
    $a = (int) $parts[0];
    $b = (int) $parts[1];
    if ($a === 0 || $a === 255) {
        return 'blocked';
    }
    if ($a === 127 || $a === 10) {
        return 'private';
    }
    if ($a === 169 && $b === 254) {
        return 'blocked'; // link-local, incl. cloud metadata 169.254.169.254
    }
    if ($a === 172 && $b >= 16 && $b <= 31) {
        return 'private';
    }
    if ($a === 192 && $b === 168) {
        return 'private';
    }
    if ($a === 100 && $b >= 64 && $b <= 127) {
        return 'blocked'; // shared/CGNAT space, metadata-adjacent
    }
    return 'public';
}

/**
 * Classify a hostname for the SSRF guard.
 *
 * @return array{ok:bool, reason:string, private:bool, ips:array<int,string>}
 */
function host_classification(string $host): array
{
    $ips = resolve_host($host);
    if ($ips === []) {
        // Could not resolve. Let curl try and report its own error.
        return ['ok' => true, 'reason' => '', 'private' => false, 'ips' => []];
    }
    $classes = array_map('classify_ip', $ips);
    $private = in_array('private', $classes, true);
    if (in_array('blocked', $classes, true)) {
        return [
            'ok' => false,
            'reason' => 'Refusing to scan a reserved/internal address (' . implode(', ', $ips) . ').',
            'private' => $private,
            'ips' => $ips,
        ];
    }
    $reason = $private
        ? 'Target resolves to a private/local address (' . implode(', ', $ips) . ').'
        : '';
    return ['ok' => true, 'reason' => $reason, 'private' => $private, 'ips' => $ips];
}

/** A per-scan cookie jar file (curl's cookie engine), kept in the temp dir. */
function http_cookie_file(): string
{
    if (empty($GLOBALS['http_cookie_file'])) {
        $GLOBALS['http_cookie_file'] = sys_get_temp_dir() . '/hacktext-cookies-' . bin2hex(random_bytes(8)) . '.txt';
        register_shutdown_function(static function (): void {
            if (!empty($GLOBALS['http_cookie_file']) && is_file($GLOBALS['http_cookie_file'])) {
                @unlink($GLOBALS['http_cookie_file']);
            }
        });
    }
    return (string) $GLOBALS['http_cookie_file'];
}

/** Start a fresh cookie jar (call at the beginning of a scan). */
function http_cookie_reset(): void
{
    if (!empty($GLOBALS['http_cookie_file']) && is_file($GLOBALS['http_cookie_file'])) {
        @unlink($GLOBALS['http_cookie_file']);
    }
    unset($GLOBALS['http_cookie_file']);
}

/** True when user-supplied cookies may be sent to this URL's host. */
function http_extra_cookie_applies(string $url): bool
{
    if (empty($GLOBALS['http_extra_cookies'])) {
        return false;
    }
    $host = strtolower((string) parse_url($url, PHP_URL_HOST));
    $target = strtolower((string) ($GLOBALS['http_cookie_host'] ?? ''));
    if ($host === '' || $target === '') {
        return false;
    }
    $host = preg_replace('~^www\.~', '', $host) ?? $host;
    $target = preg_replace('~^www\.~', '', $target) ?? $target;
    return $host === $target || str_ends_with($host, '.' . $target) || str_ends_with($target, '.' . $host);
}

/**
 * Fetch a URL and return status, headers, capped body, timing and TLS info.
 *
 * @return array{url:string,final_url:string,status:int,headers:array,body:string,errno:int,error:string,time:float,cert:?array,redirects:int}
 */
function http_fetch(string $url, array $opts = []): array
{
    $method = strtoupper((string) ($opts['method'] ?? 'GET'));
    $follow = (bool) ($opts['follow'] ?? true);
    $maxRedirects = (int) ($opts['max_redirects'] ?? cfg('max_redirects', 5));
    $connectTimeout = (int) ($opts['connect_timeout'] ?? cfg('connect_timeout', 8));
    $timeout = (int) ($opts['timeout'] ?? cfg('timeout', 20));
    $maxBytes = (int) ($opts['max_bytes'] ?? cfg('max_body_bytes', 262144));
    $caBundle = (string) ($opts['ca_bundle'] ?? cfg('ca_bundle', ''));
    $ua = (string) ($opts['user_agent'] ?? cfg('user_agent', 'HackText-Security-Scanner/1.0'));
    ht_activity_log('http_fetch.call', ['url' => $url, 'method' => $method, 'follow' => $follow]);

    $result = [
        'url' => $url,
        'final_url' => $url,
        'status' => 0,
        'headers' => [],
        'body' => '',
        'errno' => 0,
        'error' => '',
        'time' => 0.0,
        'cert' => null,
        'redirects' => 0,
    ];

    if (!function_exists('curl_init')) {
        return http_fetch_fallback($url, $opts, $result);
    }

    $started = microtime(true);
    $ch = curl_init($url);
    if ($ch === false) {
        $result['error'] = 'curl_init failed';
        return $result;
    }

    $headerLines = [];
    $headerFn = static function ($handle, $line) use (&$headerLines): int {
        $headerLines[] = $line;
        return strlen($line);
    };

    $body = '';
    $aborted = false;
    $bodyBytes = 0;
    $writeFn = static function ($handle, $chunk) use (&$body, &$bodyBytes, &$aborted, $maxBytes): int {
        $len = strlen($chunk);
        $remaining = $maxBytes - $bodyBytes;
        if ($remaining <= 0) {
            $aborted = true;
            return 0; // tell curl to stop the transfer
        }
        if ($len > $remaining) {
            $body .= substr($chunk, 0, $remaining);
            $bodyBytes += $remaining;
            $aborted = true;
            return 0;
        }
        $body .= $chunk;
        $bodyBytes += $len;
        return $len;
    };

    $defaultHeaders = [
        'Accept: text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8',
        'Accept-Language: en',
    ];
    if (!empty($GLOBALS['http_browser_mode'])) {
        // Browser-like navigation headers (used with the browser User-Agent option).
        $defaultHeaders = [
            'Accept: text/html,application/xhtml+xml,application/xml;q=0.9,image/avif,image/webp,*/*;q=0.8',
            'Accept-Language: en-AU,en;q=0.9',
            'Sec-Fetch-Dest: document',
            'Sec-Fetch-Mode: navigate',
            'Sec-Fetch-Site: none',
            'Sec-Fetch-User: ?1',
            'Upgrade-Insecure-Requests: 1',
        ];
    }
    $httpHeaders = array_merge(
        $defaultHeaders,
        is_array($opts['headers'] ?? null) ? $opts['headers'] : []
    );
    curl_setopt_array($ch, [
        CURLOPT_CUSTOMREQUEST => $method,
        CURLOPT_NOBODY => $method === 'HEAD',
        CURLOPT_RETURNTRANSFER => true,
        CURLOPT_FOLLOWLOCATION => $follow,
        CURLOPT_MAXREDIRS => $maxRedirects,
        CURLOPT_CONNECTTIMEOUT => $connectTimeout,
        CURLOPT_TIMEOUT => $timeout,
        CURLOPT_SSL_VERIFYPEER => true,
        CURLOPT_SSL_VERIFYHOST => 2,
        CURLOPT_CERTINFO => true,
        CURLOPT_USERAGENT => $ua,
        CURLOPT_HEADERFUNCTION => $headerFn,
        CURLOPT_WRITEFUNCTION => $writeFn,
        CURLOPT_HTTPHEADER => $httpHeaders,
        CURLOPT_ENCODING => '',              // accept and auto-decode gzip/deflate/br
        CURLOPT_COOKIEFILE => http_cookie_file(),
        CURLOPT_COOKIEJAR => http_cookie_file(),
    ]);
    if ($caBundle !== '' && is_file($caBundle)) {
        curl_setopt($ch, CURLOPT_CAINFO, $caBundle);
    }
    if (http_extra_cookie_applies($url)) {
        curl_setopt($ch, CURLOPT_COOKIE, (string) $GLOBALS['http_extra_cookies']);
    }

    $executed = curl_exec($ch);
    $errno = (int) curl_errno($ch);
    $error = (string) curl_error($ch);
    // Our own byte-cap abort shows up as a write error; that is a success.
    if ($aborted && $errno === CURLE_WRITE_ERROR) {
        $errno = 0;
        $error = '';
    }

    $result['status'] = (int) curl_getinfo($ch, CURLINFO_HTTP_CODE);
    $result['final_url'] = (string) curl_getinfo($ch, CURLINFO_EFFECTIVE_URL);
    $result['redirects'] = (int) curl_getinfo($ch, CURLINFO_REDIRECT_COUNT);
    $result['errno'] = $errno;
    $result['error'] = $error;
    // With CURLOPT_WRITEFUNCTION set, curl_exec() returns true/false and the
    // body arrives through the callback above (into $body), not via RETURNTRANSFER.
    $result['body'] = ($method === 'HEAD') ? '' : $body;

    // TLS certificate info for https targets.
    $scheme = strtolower((string) parse_url($result['final_url'] ?: $url, PHP_URL_SCHEME));
    if ($scheme === 'https' && $errno === 0) {
        $certs = curl_getinfo($ch, CURLINFO_CERTINFO);
        if (is_array($certs) && isset($certs[0])) {
            $c0 = $certs[0];
            $expireStr = (string) ($c0['Expire date'] ?? '');
            $expireTs = $expireStr !== '' ? strtotime($expireStr) : false;
            $result['cert'] = [
                'subject' => (string) ($c0['Subject'] ?? ''),
                'issuer'  => (string) ($c0['Issuer'] ?? ''),
                'expire_str' => $expireStr,
                'expire_ts' => $expireTs === false ? null : (int) $expireTs,
                'expiring_days' => $expireTs === false ? null : (int) floor(((int) $expireTs - time()) / 86400),
            ];
        }
    }

    curl_close($ch);
    $result['time'] = microtime(true) - $started;

    // Parse headers: keep only the final hop's block (the one before the body).
    $blocks = [];
    $current = null;
    foreach ($headerLines as $line) {
        if (preg_match('~^HTTP/\S+\s+(\d{3})~i', $line, $m)) {
            if ($current !== null) {
                $blocks[] = $current;
            }
            $current = ['status' => (int) $m[1], 'lines' => []];
        } elseif ($current !== null) {
            $current['lines'][] = $line;
        }
    }
    if ($current !== null) {
        $blocks[] = $current;
    }
    $finalBlock = $blocks !== [] ? end($blocks) : ['lines' => []];
    $result['headers'] = header_map($finalBlock['lines']);
    // A redirect can set the session cookie, so keep Set-Cookie from every hop.
    $allSetCookie = [];
    foreach ($blocks as $block) {
        $blockMap = header_map($block['lines']);
        foreach ($blockMap['set-cookie'] ?? [] as $cookieLine) {
            $allSetCookie[] = $cookieLine;
        }
    }
    if ($allSetCookie !== []) {
        $result['headers']['set-cookie'] = array_values(array_unique($allSetCookie));
    }
    if ($result['status'] === 0) {
        $result['status'] = (int) ($finalBlock['status'] ?? 0);
    }

    ht_activity_log('http_fetch.result', ['url' => $url, 'final_url' => (string) ($result['final_url'] ?? ''), 'status' => (int) ($result['status'] ?? 0), 'errno' => (int) ($result['errno'] ?? 0), 'error' => (string) ($result['error'] ?? ''), 'time' => $result['time'] ?? null, 'redirects' => (int) ($result['redirects'] ?? 0), 'body_bytes' => strlen((string) ($result['body'] ?? '')), 'headers' => count((array) ($result['headers'] ?? []))]);
    return $result;
}

/** Minimal non-curl fallback (used only when the curl extension is missing). */
function http_fetch_fallback(string $url, array $opts, array $result): array
{
    $started = microtime(true);
    $caBundle = (string) ($opts['ca_bundle'] ?? cfg('ca_bundle', ''));
    $ua = (string) ($opts['user_agent'] ?? cfg('user_agent', 'HackText-Security-Scanner/1.0'));
    $fallbackHeader = "User-Agent: {$ua}\r\nAccept: text/html,*/*\r\n";
    if (http_extra_cookie_applies($url)) {
        $fallbackHeader .= 'Cookie: ' . $GLOBALS['http_extra_cookies'] . "\r\n";
    }
    $context = stream_context_create([
        'http' => [
            'method' => strtoupper((string) ($opts['method'] ?? 'GET')),
            'header' => $fallbackHeader,
            'timeout' => (int) ($opts['timeout'] ?? cfg('timeout', 20)),
            'follow_location' => (bool) ($opts['follow'] ?? true),
            'max_redirects' => (int) ($opts['max_redirects'] ?? cfg('max_redirects', 5)),
            'ignore_errors' => true,
        ],
        'ssl' => [
            'verify_peer' => true,
            'verify_peer_name' => true,
            'cafile' => ($caBundle !== '' && is_file($caBundle)) ? $caBundle : null,
        ],
    ]);
    $body = @file_get_contents($url, false, $context);
    $result['body'] = is_string($body) ? $body : '';
    $headers = $http_response_header ?? [];
    $result['headers'] = header_map($headers);
    if (preg_match('~^HTTP/\S+\s+(\d{3})~', (string) ($headers[0] ?? ''), $m)) {
        $result['status'] = (int) $m[1];
    }
    $result['time'] = microtime(true) - $started;
    if ($result['body'] === '' && $result['status'] === 0) {
        $result['error'] = 'no response';
    }
    ht_activity_log('http_fetch.result', ['url' => $url, 'final_url' => (string) ($result['final_url'] ?? ''), 'status' => (int) ($result['status'] ?? 0), 'errno' => (int) ($result['errno'] ?? 0), 'error' => (string) ($result['error'] ?? ''), 'time' => $result['time'] ?? null, 'redirects' => 0, 'body_bytes' => strlen((string) ($result['body'] ?? '')), 'headers' => count((array) ($result['headers'] ?? [])), 'fallback' => true]);
    return $result;
}
