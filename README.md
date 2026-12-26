# HackText - security & privacy scanner

A plain-PHP web app that scans a website you own (or may test) and reports
security and privacy issues, then asks the **DeepSeek AI** for a second opinion.
Results can be copied to the clipboard, and every scan is kept in a local
history log.

No database, no account, no tracking. The only thing stored is your own scan
history, in a protected `data/` directory.

## Only scan sites you own

HackText sends read-only requests and safe *detection* probes. It never runs
exploits, never writes to the target, and never downloads or extracts data.
Pointing it at a site you don't own is unauthorised access and is illegal in
most places - the UI makes you confirm you have permission before every scan.

## What it checks

- **HTTPS & TLS** - HTTPS, `http://`→`https://` redirect, HSTS, certificate
  expiry, the negotiated TLS version/cipher, and whether TLS 1.0/1.1 are still
  accepted.
- **Security headers** - CSP, X-Content-Type-Options, X-Frame-Options,
  Permissions-Policy, COOP/CORP, and CORS (wildcard and reflected-origin checks).
- **Cookies** - `Secure`, `HttpOnly` and `SameSite` flags.
- **Information disclosure** - server/technology version headers.
- **Content & third-party** - mixed content, forms over HTTPS, Subresource
  Integrity, security.txt, privacy-policy link, and canvas/font-fingerprinting
  heuristics.
- **Privacy & tracking** - Referrer-Policy and 20 common third-party trackers.
- **Exposed files & directories** - `.env`, `.git`, backups, configs, debug logs,
  and directory listings.
- **Open ports** - a TCP connect check of common ports (FTP, SSH, HTTP, MySQL,
  PostgreSQL, and alt web ports).
- **Email & DNS** - SPF, DMARC and CAA records.
- **Injection detection (safe)** - reflected input (possible XSS) using an inert
  marker, and SQL-injection using only a single quote and error observation.

## Copy report & history

Every scan shows a **Copy report** button that puts a plain-text version of the
full report (findings + AI analysis) on your clipboard. Past scans are listed
under **Scan history** - click one to reopen its report, or clear the log.
History is stored server-side in `data/history.json` (blocked by `data/.htaccess`
and git-ignored).

## Site quality

A separate **Site quality** section reports accessibility basics (alt text, labels, lang,
heading, viewport…), SEO/metadata (title, description, canonical, Open Graph, JSON-LD…) and
performance (compression, response time, HTML size, render-blocking scripts, image dimensions…).
It has its own score and is not counted in the security score. Most of it also works for
browser snapshots.

## Errors & notices

Failures are tracked server-side in a protected `data/errors.log` (last 500
entries): failed scans, invalid snapshots, PHP warnings/exceptions and browser
(JavaScript) errors reported by the page. The scanner page shows a notice when
errors were recorded in the last 24 hours; the admin **Errors** page (footer
link) lists them newest-first and can clear the log.

## The DeepSeek AI analyst

With the AI option on, HackText sends the sanitised page data (headers, cookies,
forms, scripts, a capped slice of HTML) plus the mechanical findings to DeepSeek
and asks for a structured report: extra security risks, privacy risks, and
prioritised fixes. The target's content is treated as *untrusted data* by the
model, so a page can't prompt-inject it.

## Manual assist (when bot protection blocks the scanner)

The "Manual assist — browser capture" card has one draggable bookmarklet. On the
target page it fetches the page in your own browser (your cookies and TLS) and
copies a capture: status, headers, HTML and readable cookies. Paste it into the
capture box and press **Scan** to run the header, content and privacy
checks on that response. Snapshot mode also runs live TLS/certificate, DNS,
open-port and (if enabled) AI checks; cookies, exposed files, security.txt, CORS
and active probes are not run.

The same box accepts a plain `Cookie` header (e.g. DevTools → Network, which
includes HttpOnly cookies) and runs a full live scan with those cookies. The
browser extension (`extension/`, Chrome/Edge) reads all cookies including
HttpOnly via the `cookies` API and copies them in that format. See
`extension/README.md`.

## Run it

Double-click `run.cmd` (starts PHP's built-in server on `http://127.0.0.1:8090`),
or run:

```bat
php -S 127.0.0.1:8090 -t .
```

## Configuration

Secrets are read server-side from `~/.dsh/.env` and are never printed or sent
to the browser:

```
DEEPSEEK_API_KEY=...
ADMIN_PASSWORD=...
```

- `DEEPSEEK_API_KEY` enables the AI analysis.
- `ADMIN_PASSWORD` enables the login gate. When it is set the scanner requires
  a login; when it is empty the app is open (handy for local dev).

Per-server overrides go in `inc/config.local.php` (git-ignored and blocked by
`.htaccess`). On the live server that file also sets `block_private_ips => true`,
so the scanner can only reach public sites and cannot be used to probe the
server's own network. HTTPS works because a portable Mozilla CA bundle is
bundled at `inc/cacert.pem`.

## Structure

- `index.php` - the UI.
- `scan.php` - JSON endpoint that runs a scan.
- `history.php` - JSON endpoint that lists, clears and deletes history.
- `inc/config.php` - settings and the `.env` reader.
- `inc/bootstrap.php` - helpers.
- `inc/http.php` - curl client with an SSRF guard, byte cap and TLS info.
- `inc/scanner.php` - all the checks.
- `inc/deepseek.php` - the DeepSeek analyst.
- `inc/history.php` - scan-history storage.
- `data/` - history file (denied by `.htaccess`).
- `assets/` - styles and the safe (textContent-only) renderer.
- `extension/` - Chrome/Edge cookie helper (load unpacked; see its README).
