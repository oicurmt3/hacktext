# HackText — security & privacy scanner

A plain-PHP web app that scans a website you own (or may test) and reports
security and privacy issues, then asks the **DeepSeek AI** for a second opinion.

Nothing is stored. No database, no account, no tracking.

## Only scan sites you own

HackText sends read-only requests and safe *detection* probes. It never runs
exploits, never writes to the target, and never downloads or extracts data.
Pointing it at a site you don't own is unauthorised access and is illegal in
most places — the UI makes you confirm you have permission before every scan.

## What it checks

- **HTTPS & TLS** — is the site HTTPS, does `http://` redirect, HSTS, and TLS
  certificate expiry.
- **Security headers** — CSP, X-Content-Type-Options, X-Frame-Options,
  Permissions-Policy, COOP/CORP.
- **Cookies** — `Secure`, `HttpOnly` and `SameSite` flags.
- **Information disclosure** — server/technology version headers.
- **Privacy & tracking** — Referrer-Policy and 20 common third-party trackers.
- **Exposed files & directories** — `.env`, `.git`, backups, configs, debug logs,
  and directory listings.
- **Injection detection (safe)** — reflected input (possible XSS) using an inert
  marker, and SQL-injection using only a single quote and error observation.

## The DeepSeek AI analyst

With the AI option on, HackText sends the sanitised page data (headers, cookies,
forms, scripts, a capped slice of HTML) plus the mechanical findings to DeepSeek
and asks for a structured report: extra security risks, privacy risks, and
prioritised fixes. The target's content is treated as *untrusted data* by the
model, so a page can't prompt-inject it.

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

- `index.php` — the UI.
- `scan.php` — JSON endpoint that runs a scan.
- `inc/config.php` — settings and the `.env` reader.
- `inc/bootstrap.php` — helpers.
- `inc/http.php` — curl client with an SSRF guard, byte cap and TLS info.
- `inc/scanner.php` — all the checks.
- `inc/deepseek.php` — the DeepSeek analyst.
- `assets/` — styles and the safe (textContent-only) renderer.
