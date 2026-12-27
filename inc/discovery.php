<?php
declare(strict_types=1);

/**
 * Site discovery: public Certificate Transparency subdomains, a small DNS
 * probe list, and a capped same-site crawl. Discovery is informational and
 * does not change the security score.
 */

function discovery_base_domain(string $host): string
{
    $host = rtrim(strtolower(trim($host)), '.');
    if ($host === '' || filter_var($host, FILTER_VALIDATE_IP)) {
        return '';
    }
    $labels = explode('.', $host);
    if (count($labels) < 2) {
        return '';
    }
    $twoLevel = ['com.au', 'net.au', 'org.au', 'edu.au', 'gov.au', 'asn.au', 'id.au', 'co.uk', 'org.uk', 'me.uk', 'ac.uk', 'gov.uk', 'co.nz', 'net.nz', 'org.nz', 'co.za', 'org.za', 'com.br', 'com.mx', 'co.jp', 'ne.jp', 'or.jp', 'com.sg', 'com.hk', 'com.cn', 'com.tr', 'co.in', 'com.my', 'com.ph', 'com.vn'];
    $lastTwo = strtolower(implode('.', array_slice($labels, -2)));
    if (count($labels) >= 3 && in_array($lastTwo, $twoLevel, true)) {
        $base = implode('.', array_slice($labels, -3));
    } else {
        $base = implode('.', array_slice($labels, -2));
    }
    return preg_match('~^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$~', $base) ? $base : '';
}

function discovery_valid_host(string $host): bool
{
    return strlen($host) <= 253
        && preg_match('~^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$~', $host) === 1;
}

/** Public certificate-transparency subdomain lookup (crt.sh JSON). */
function discovery_ct_lookup(string $baseDomain): array
{
    $out = ['ok' => false, 'names' => [], 'truncated' => false, 'error' => ''];
    if (!discovery_valid_host($baseDomain)) {
        $out['error'] = 'No valid domain for certificate transparency lookup.';
        return $out;
    }
    if (!function_exists('http_fetch')) {
        $out['error'] = 'HTTP helper unavailable.';
        return $out;
    }
    $names = [];
    $addName = static function (string $raw) use (&$names, $baseDomain): void {
        foreach (preg_split('~\r?\n~', $raw) ?: [] as $name) {
            $name = rtrim(strtolower(trim((string) $name)), '.');
            if (str_starts_with($name, '*.')) {
                $name = substr($name, 2);
            }
            if ($name === $baseDomain || !str_ends_with($name, '.' . $baseDomain)) {
                continue;
            }
            if (discovery_valid_host($name)) {
                $names[$name] = true;
            }
        }
    };

    // Primary: Cert Spotter's public JSON API (fast).
    $cs = http_fetch('https://api.certspotter.com/v1/issuances?domain=' . rawurlencode($baseDomain) . '&include_subdomains=true&expand=dns_names', ['follow' => true, 'timeout' => 15, 'max_bytes' => 3000000]);
    $csStatus = (int) ($cs['status'] ?? 0);
    $csData = ($csStatus >= 200 && $csStatus < 300) ? json_decode((string) ($cs['body'] ?? ''), true) : null;
    $csOk = is_array($csData) && function_exists('array_is_list') && array_is_list($csData);
    if ($csOk) {
        foreach ($csData as $row) {
            if (is_array($row)) {
                foreach ((array) ($row['dns_names'] ?? []) as $name) {
                    $addName((string) $name);
                }
            }
        }
    }

    // Fallback: crt.sh, with one retry for its slow/502 responses.
    if (!$csOk) {
        $data = null;
        $err = '';
        $url = 'https://crt.sh/?q=' . rawurlencode('%.' . $baseDomain) . '&output=json';
        for ($attempt = 0; $attempt < 2; $attempt++) {
            $res = http_fetch($url, ['follow' => true, 'timeout' => 25, 'max_bytes' => 3000000]);
            $status = (int) ($res['status'] ?? 0);
            $errno = (int) ($res['errno'] ?? 0);
            if ($errno === 0 && $status >= 200 && $status < 300) {
                $data = json_decode((string) ($res['body'] ?? ''), true);
                if (is_array($data)) {
                    break;
                }
                $data = null;
                $err = 'unexpected response';
            } elseif ($errno !== 0 && $status === 0) {
                $err = 'connection failed: ' . (string) ($res['error'] ?? 'no response');
            } else {
                $err = 'HTTP ' . $status;
            }
            if ($attempt === 0) {
                sleep(1);
            }
        }
        if (is_array($data)) {
            foreach ($data as $row) {
                if (is_array($row)) {
                    $addName((string) ($row['name_value'] ?? ($row['common_name'] ?? '')));
                }
            }
        } else {
            $out['error'] = 'Subdomain lookup failed (' . $err . ').';
        }
    }

    $list = array_keys($names);
    sort($list, SORT_NATURAL | SORT_FLAG_CASE);
    if (count($list) > 150) {
        $list = array_slice($list, 0, 150);
        $out['truncated'] = true;
    }
    $out['ok'] = true;
    $out['names'] = $list;
    return $out;
}
/** Probe a short list of common subdomain prefixes via DNS. */
function discovery_dns_probe(string $baseDomain): array
{
    $words = ['www', 'mail', 'api', 'dev', 'test', 'staging', 'stage', 'beta', 'app', 'portal', 'admin', 'vpn', 'blog', 'shop', 'store', 'cdn', 'static', 'assets', 'media', 'docs', 'support', 'help', 'status', 'monitor', 'cpanel', 'webmail', 'sso', 'login', 'auth', 'dashboard', 'git', 'ci', 'qa', 'demo'];
    $found = [];
    foreach ($words as $word) {
        $name = $word . '.' . $baseDomain;
        if (!discovery_valid_host($name)) {
            continue;
        }
        $records = @dns_get_record($name, DNS_A | DNS_AAAA | DNS_CNAME);
        if (is_array($records) && $records !== []) {
            $found[] = $name;
        }
    }
    return $found;
}

function discovery_host_in_scope(string $host, string $baseDomain): bool
{
    $host = rtrim(strtolower($host), '.');
    return $host === $baseDomain || str_ends_with($host, '.' . $baseDomain);
}

/** Resolve an href against a page URL; returns '' for non-http(s) or useless links. */
function discovery_resolve_url(string $base, string $href): string
{
    $href = trim(html_entity_decode($href, ENT_QUOTES | ENT_HTML5, 'UTF-8'));
    if ($href === '' || $href[0] === '#' || preg_match('~^(?:javascript|mailto|tel|data|vbscript|blob):~i', $href)) {
        return '';
    }
    $b = parse_url($base);
    if (!is_array($b) || empty($b['scheme']) || empty($b['host'])) {
        return '';
    }
    if (str_starts_with($href, '//')) {
        $href = strtolower((string) $b['scheme']) . ':' . $href;
    }
    $h = parse_url($href);
    if ($h === false) {
        return '';
    }
    if (!empty($h['scheme'])) {
        $scheme = strtolower((string) $h['scheme']);
        if ($scheme !== 'http' && $scheme !== 'https') {
            return '';
        }
        $host = strtolower((string) ($h['host'] ?? ''));
        if ($host === '') {
            return '';
        }
        $port = isset($h['port']) ? ':' . (int) $h['port'] : '';
        $path = (string) ($h['path'] ?? '/');
        $query = isset($h['query']) ? '?' . $h['query'] : '';
    } else {
        $scheme = strtolower((string) $b['scheme']);
        $host = strtolower((string) $b['host']);
        $port = isset($b['port']) ? ':' . (int) $b['port'] : '';
        $basePath = (string) ($b['path'] ?? '/');
        $path = (string) ($h['path'] ?? '');
        $query = isset($h['query']) ? '?' . $h['query'] : '';
        if ($path === '') {
            $path = $basePath !== '' ? $basePath : '/';
            if (!isset($h['query']) && isset($b['query'])) {
                $query = '?' . $b['query'];
            }
        } elseif ($path[0] !== '/') {
            $slash = strrpos($basePath, '/');
            $dir = $slash === false ? '' : substr($basePath, 0, $slash);
            $path = $dir . '/' . $path;
        }
    }
    $segments = [];
    foreach (explode('/', $path) as $seg) {
        if ($seg === '' || $seg === '.') {
            continue;
        }
        if ($seg === '..') {
            array_pop($segments);
            continue;
        }
        $segments[] = $seg;
    }
    $path = '/' . implode('/', $segments);
    if (str_ends_with(explode('?', $href, 2)[0], '/') && $path !== '/') {
        $path .= '/';
    }
    return normalize_url($scheme . '://' . $host . $port . $path . $query);
}

/** Same-site links found in an HTML body, de-duplicated and capped. */
function discovery_extract_links(string $html, string $pageUrl): array
{
    if ($html === '' || !function_exists('html_doc')) {
        return [];
    }
    $doc = html_doc($html);
    if ($doc === null) {
        return [];
    }
    $out = [];
    foreach ($doc->getElementsByTagName('a') as $a) {
        $href = (string) $a->getAttribute('href');
        $url = discovery_resolve_url($pageUrl, $href);
        if ($url === '') {
            continue;
        }
        $path = strtolower((string) parse_url($url, PHP_URL_PATH));
        if (preg_match('~\.(?:jpg|jpeg|png|gif|svg|webp|ico|css|js|pdf|zip|rar|7z|gz|tar|mp3|mp4|mov|avi|webm|woff|woff2|ttf|eot|xlsx?|docx?|pptx?)$~', $path)) {
            continue;
        }
        if (preg_match('~(?:^|[/_-])(?:log-?out|sign-?out|signout|delete|remove)(?:[/_-]|$)~i', (string) parse_url($url, PHP_URL_PATH))) {
            continue;
        }
        $out[$url] = true;
        if (count($out) >= 60) {
            break;
        }
    }
    return array_keys($out);
}

function discovery_link_allowed(string $url, string $baseDomain): bool
{
    $host = strtolower((string) parse_url($url, PHP_URL_HOST));
    if ($host === '' || !discovery_host_in_scope($host, $baseDomain)) {
        return false;
    }
    if (!function_exists('host_classification')) {
        return false;
    }
    static $hostCache = [];
    if (!array_key_exists($host, $hostCache)) {
        $hc = host_classification($host);
        $blocked = !empty($hc['ok']) && !empty(cfg('block_private_ips', false)) && !empty($hc['private']);
        $hostCache[$host] = !empty($hc['ok']) && !$blocked;
    }
    return $hostCache[$host];
}

/** Bounded breadth-first crawl within the registrable domain. */
function discovery_crawl(array $ctx): array
{
    $out = ['pages' => [], 'truncated' => false, 'error' => '', 'blocked' => 0, 'blocked_provider' => ''];
    $startUrl = normalize_url((string) ($ctx['final_url'] ?? ($ctx['url'] ?? '')));
    if ($startUrl === '') {
        $out['error'] = 'No URL to crawl.';
        return $out;
    }
        $crawlHost = strtolower((string) parse_url($startUrl, PHP_URL_HOST));
        $baseDomain = discovery_base_domain($crawlHost);
        if ($baseDomain === '') {
            $baseDomain = $crawlHost;
        }
        if ($baseDomain === '') {
            $out['error'] = 'No registrable domain to crawl.';
        return $out;
    }
    $maxPages = max(1, (int) cfg('crawl_max_pages', 60));
    $maxDepth = max(0, (int) cfg('crawl_max_depth', 3));
    $maxQueue = max(1, (int) cfg('crawl_max_queue', 500));
    $deadline = microtime(true) + max(5, (int) cfg('crawl_timeout_seconds', 120));
    $titleOf = static function (string $html): string {
        $doc = html_doc($html);
        if ($doc === null) {
            return '';
        }
        $titles = $doc->getElementsByTagName('title');
        return $titles->length > 0 ? trim((string) $titles->item(0)->textContent) : '';
    };
    $pages = [];
    $seen = [$startUrl => true];
    $pages[] = ['url' => $startUrl, 'title' => $titleOf((string) ($ctx['body'] ?? '')), 'status' => (int) ($ctx['status'] ?? 0), 'depth' => 0];
    $queue = [];
    foreach (discovery_extract_links((string) ($ctx['body'] ?? ''), $startUrl) as $link) {
        if (count($queue) >= $maxQueue) {
            $out['truncated'] = true;
            break;
        }
        if (discovery_link_allowed($link, $baseDomain)) {
            $queue[] = ['url' => $link, 'depth' => 1];
        }
    }
    while ($queue !== [] && count($pages) < $maxPages) {
        if (microtime(true) > $deadline) {
            $out['truncated'] = true;
            break;
        }
        $item = array_shift($queue);
        $url = (string) $item['url'];
        $depth = (int) $item['depth'];
        if (isset($seen[$url]) || !discovery_link_allowed($url, $baseDomain)) {
            continue;
        }
        $seen[$url] = true;
        $res = http_fetch($url, ['follow' => true, 'timeout' => 12, 'max_bytes' => 262144]);
        $status = (int) ($res['status'] ?? 0);
        if ((int) ($res['errno'] ?? 0) !== 0 && $status === 0) {
            continue;
        }
        $final = normalize_url((string) ($res['final_url'] ?? $url));
        if ($final === '') {
            continue;
        }
        $finalHost = strtolower((string) parse_url($final, PHP_URL_HOST));
        if (!discovery_host_in_scope($finalHost, $baseDomain)) {
            continue;
        }
        $headers = is_array($res['headers'] ?? null) ? $res['headers'] : [];
        $ctype = strtolower(header_first($headers, 'content-type'));
        $body = (string) ($res['body'] ?? '');
        if ($ctype !== '' && !str_contains($ctype, 'html') && !str_contains($ctype, 'xhtml')) {
            continue;
        }
        $blockedSig = function_exists('bot_block_signature')
            ? bot_block_signature(['status' => $status, 'body' => $body, 'headers' => $headers])
            : null;
        if ($blockedSig !== null) {
            $out['blocked']++;
            if ($out['blocked_provider'] === '') {
                $out['blocked_provider'] = (string) ($blockedSig['provider'] ?? 'Bot protection');
            }
            continue;
        }
        $pages[] = ['url' => $final, 'title' => $titleOf($body), 'status' => $status, 'depth' => $depth];
        if ($depth < $maxDepth) {
            foreach (discovery_extract_links($body, $final) as $link) {
                if (isset($seen[$link]) || !discovery_link_allowed($link, $baseDomain)) {
                    continue;
                }
                if (count($queue) >= $maxQueue) {
                    $out['truncated'] = true;
                    break;
                }
                $queue[] = ['url' => $link, 'depth' => $depth + 1];
            }
        }
        if (count($pages) >= $maxPages && $queue !== []) {
            $out['truncated'] = true;
        }
    }
    $out['pages'] = $pages;
    return $out;
}

/**
 * Normalise same-site page metadata captured by the browser bookmarklet.
 * Only URL/title/status/depth are accepted; any additional fields are ignored.
 */
function discovery_browser_pages(array $ctx, array $raw, bool $truncated = false): array
{
    $maxPages = max(1, (int) cfg('crawl_max_pages', 60));
    $start = normalize_url((string) ($ctx['final_url'] ?? ($ctx['url'] ?? '')));
    $host = strtolower((string) parse_url($start, PHP_URL_HOST));
    $baseDomain = discovery_base_domain($host);
    if ($baseDomain === '') {
        $baseDomain = $host;
    }
    $pages = [];
    $seen = [];
    $rootTitle = '';
    $doc = html_doc((string) ($ctx['body'] ?? ''));
    if ($doc !== null) {
        $titles = $doc->getElementsByTagName('title');
        if ($titles->length > 0) {
            $rootTitle = trim((string) $titles->item(0)->textContent);
        }
    }
    if ($start !== '') {
        $pages[] = [
            'url' => $start,
            'title' => $rootTitle,
            'status' => (int) ($ctx['status'] ?? 0),
            'depth' => 0,
        ];
        $seen[$start] = true;
    }
    foreach ($raw as $p) {
        if (count($pages) >= $maxPages) {
            $truncated = true;
            break;
        }
        if (!is_array($p)) {
            continue;
        }
        $url = normalize_url((string) ($p['url'] ?? ''));
        if ($url === '') {
            continue;
        }
        $urlHost = strtolower((string) parse_url($url, PHP_URL_HOST));
        if ($urlHost === '' || !discovery_host_in_scope($urlHost, $baseDomain)) {
            continue;
        }
        $scheme = strtolower((string) parse_url($url, PHP_URL_SCHEME));
        if ($scheme !== 'http' && $scheme !== 'https') {
            continue;
        }
        if (isset($seen[$url])) {
            continue;
        }
        $seen[$url] = true;
        $title = trim((string) ($p['title'] ?? ''));
        $title = function_exists('mb_substr') ? mb_substr($title, 0, 200, 'UTF-8') : substr($title, 0, 200);
        $status = (int) ($p['status'] ?? 0);
        if ($status < 0 || $status > 599) {
            $status = 0;
        }
        $depth = max(0, min(50, (int) ($p['depth'] ?? 1)));
        $pages[] = ['url' => $url, 'title' => $title, 'status' => $status, 'depth' => $depth];
    }
    return ['pages' => $pages, 'truncated' => $truncated];
}

/** Full discovery block for a live scan result (informational only). */
function discovery_run(array $ctx, ?array $browserPages = null, bool $browserTruncated = false): array
{
    $host = strtolower((string) ($ctx['host'] ?? parse_url((string) ($ctx['final_url'] ?? ''), PHP_URL_HOST)));
    $baseDomain = discovery_base_domain($host);
    $out = [
        'domain' => $baseDomain,
        'subdomains' => [],
        'subdomains_truncated' => false,
        'subdomains_error' => '',
        'pages' => [],
        'pages_truncated' => false,
        'pages_error' => '',
        'pages_blocked' => 0,
        'pages_blocked_provider' => '',
        'pages_source' => $browserPages === null ? 'live' : 'browser',
    ];
    if ($baseDomain === '') {
        $out['subdomains_error'] = 'No registrable domain to look up.';
    } else {
        try {
            $ct = discovery_ct_lookup($baseDomain);
            $names = $ct['names'];
            $out['subdomains_truncated'] = !empty($ct['truncated']);
            $out['subdomains_error'] = (string) $ct['error'];
            foreach (discovery_dns_probe($baseDomain) as $name) {
                if (!in_array($name, $names, true)) {
                    $names[] = $name;
                }
            }
            sort($names, SORT_NATURAL | SORT_FLAG_CASE);
            $out['subdomains'] = $names;
        } catch (Throwable $e) {
            $out['subdomains_error'] = 'Discovery lookup failed.';
        }
    }
    if ($browserPages !== null) {
        try {
            $captured = discovery_browser_pages($ctx, $browserPages, $browserTruncated);
            $out['pages'] = $captured['pages'];
            $out['pages_truncated'] = !empty($captured['truncated']);
        } catch (Throwable $e) {
            $out['pages_error'] = 'Browser capture could not be read.';
        }
    } else {
        try {
            $crawl = discovery_crawl($ctx);
            $out['pages'] = $crawl['pages'];
            $out['pages_truncated'] = !empty($crawl['truncated']);
            $out['pages_error'] = (string) ($crawl['error'] ?? '');
            $out['pages_blocked'] = (int) ($crawl['blocked'] ?? 0);
            $out['pages_blocked_provider'] = (string) ($crawl['blocked_provider'] ?? '');
        } catch (Throwable $e) {
            $out['pages_error'] = 'Crawl failed.';
        }
    }
    return $out;
}
