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
- **Site discovery (informational)** - subdomains from public Certificate
  Transparency logs plus a short DNS probe list, and a same-site crawl of up to
  60 pages (depth 3). Shown in its own Site discovery section, not scored, and
  included in the normal scan at no extra credit cost.
  Crawled pages that hit a bot-protection block (for example a Cloudflare 403)
  are excluded from Pages crawled and shown as a blocked-page count instead.
  The browser-capture bookmarklet also follows same-site links inside the
  visitor's browser and supplies their URL/title/status/depth; those are shown
  as Pages captured in your browser and skip the live server crawl. An older
  snapshot with no linked-page metadata still falls back to the live crawl.

## Copy report & history

Every scan shows a **Copy report** button that puts a plain-text version of the
full report (findings + AI analysis) on your clipboard, **Export PDF** downloads
it as a PDF, and **Share** opens the browser share sheet with the report prefixed
by a question asking the reader to verify the findings and give their own. Tick
history entries and use **Export selected (PDF)** to get several reports in one
file (each starts on a new page). Past scans are
listed under **Scan history** - click one to reopen its report, or clear the log.
History is stored **only in this browser** (localStorage). The server keeps an
admin-only archive of all scans in `data/history.json` (blocked by
`data/.htaccess` and git-ignored) for review and rule-learning (`insights.php`).

## Charts

Each report opens with a **Visual overview** drawn with Chart.js (bundled
locally in `assets/vendor/`, so no CDN request): a score doughnut showing where
points were lost by severity, a radar chart of points lost per findings group,
and site-quality bars by area. With two or more scans in this browser's history
a score-history line chart appears too. The admin scan view shows the same charts.
A **View in 3D** button lazy-loads a Three.js "pentagonal bipyramid" (bundled in
`assets/vendor/three/`): two five-sided pyramids sharing a pentagonal equator —
10 opaque, powder-coated metal triangular faces, one per findings group (adapts
if a scan has fewer groups). Each face is painted its group's score colour on a
green → amber → red ramp by points lost (the score weight); a solid painted ball
sits on every face that lost points (a clean 0-pt face has no ball), with
matching colour and size plus a name/points label badge. Everything is opaque
(no glow, no transparency). Drag to orbit, scroll or pinch to zoom, hover for
details.
Nothing 3D is loaded until clicked. The 3D view is **hidden for now** via
`'show_3d' => false` in `inc/config.php` (the code and assets stay in place).

## Site quality

A separate **Site quality** section reports accessibility basics (alt text, labels, lang,
heading, viewport…), SEO/metadata (title, description, canonical, Open Graph, JSON-LD…) and
performance (compression, response time, HTML size, render-blocking scripts, image dimensions…).
It has its own score and is not counted in the security score. Most of it also works for
browser snapshots.

## Errors & notices

Failures are tracked server-side in a protected `data/errors.log` (last 500
entries): failed scans, invalid snapshots, PHP warnings/exceptions and browser
(JavaScript) errors reported by the page. Admins see a notice when errors were
recorded in the last 24 hours; the admin **Errors** page (linked from `admin.php`)
lists them newest-first and can clear the log.

## The DeepSeek AI analyst

With the AI option on, HackText sends the sanitised page data (headers, cookies,
forms, scripts, a capped slice of HTML) plus the mechanical findings to DeepSeek
and asks for a structured report: extra security risks, privacy risks, and
prioritised fixes. The target's content is treated as *untrusted data* by the
model, so a page can't prompt-inject it.

## Manual assist (when bot protection blocks the scanner)

The "Manual assist — browser capture" card has one draggable bookmarklet. On the
target page it fetches the page in your own browser (your cookies and TLS), then
follows same-site links in that browser tab (up to 60 pages, depth 3). It copies
a capture: status, headers, HTML and readable cookies for the page, plus
URL/title/status/depth for each linked page (no linked-page HTML). Paste it into
the capture box and press **Scan** to run the header, content and privacy
checks on that response. Snapshot mode also runs live TLS/certificate, DNS,
open-port and (if enabled) AI checks; cookies, exposed files, security.txt, CORS
and active probes are not run. When the capture includes linked-page metadata,
Site discovery uses those browser-fetched pages instead of crawling from the
server. Otherwise it falls back to the live same-site crawl.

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

## Access, credits and the admin page

The scanner is public. Each visitor (a long-lived `ht_visitor` cookie) gets
**one free scan** (including Site discovery). After that a **Stripe Checkout
payment** (default $10 AUD for 10 scans) adds credits — paid via `pay.php`;
credits are stored per visitor in `data/visitors.json`. History is per-visitor.

Free-scan abuse prevention: a claimed free scan is remembered server-side in
`data/free_claims.json` against a hashed exact IP and a long-lived `ht_device`
token (mirrored in localStorage). Clearing cookies — or cookies plus localStorage
— doesn’t reset the free scan. Paid credits are unaffected. Set `free_scan_lock`
to false in config to disable the ledger.

The hidden admin page is `admin.php` (not linked anywhere; `noindex`). Log in
with `ADMIN_PASSWORD` and scans from that browser are unlimited. `login.php`
now just redirects to the scanner.

Admin → **Payments** (`payments.php`) holds all the Stripe settings: secret key,
optional publishable key, price, scans per purchase, currency and a dummy-test
toggle. They are saved to the protected `data/settings.json` and override the
config defaults.

If no Stripe secret key is saved (or the dummy-test toggle is on), `pay.php`
uses a **dummy checkout** (`pay-test.php`) that simulates a successful payment —
no money is charged. Save a real key with the toggle off to switch to live Checkout.

### Stripe webhook and go-live checklist

Stripe requires webhook fulfilment so a buyer who closes the browser after
paying still gets their credits. In Stripe Dashboard → Developers → Webhooks,
add `https://<your-domain>/hacktext/stripe-webhook.php`, select
`checkout.session.completed` and `checkout.session.async_payment_succeeded`,
then paste the endpoint's signing secret into the **Webhook signing secret**
field in Admin → Payments.

The webhook verifies the `Stripe-Signature` HMAC and timestamp before trusting
the event, and credits are idempotent per Checkout Session id. Before taking
live payments: use a restricted secret key (Checkout Sessions read + write),
turn on automatic receipt emails (Settings → Business → Customer emails →
Successful payments), set a statement descriptor and public business details
in Stripe, and publish contact details, a refund policy and terms on the site.

Each Checkout Session pins its price, currency and credit count in Stripe
metadata, so changing the price later doesn’t invalidate a session a buyer
already opened. Older sessions without that metadata fall back to current settings.

### Buy Now (manual confirmation)

Admin → Payments has a **Buy Now** setting: tick “Show the Buy Now button on the
Buy page” and paste any hosted `https://` checkout link (for example a PayPal
Buy Now link or a Stripe Payment Link). The Buy page shows one **Buy Now**
button: clicking it records a pending claim and sends the buyer straight to that
link. The claim waits in **Pending Buy Now payments** in admin — after checking
the money arrived, click **Approve — add scans** and the configured number of
scans is added to that visitor. No API keys are needed.

### Activity log

Admin → **Activity log** (`activity-log.php`) is scoped to **payment processing
and paid scan credits only**: payment page views and clicks, Stripe API calls
and results, Buy Now claims and approvals, credits granted, and — for visitors
spending **paid** credits — each credit spent/refunded plus the resulting scan
summary (URL, score, grade, counts, issues, history ID). Free scans and other
site activity are not logged.

Paid credits are tracked as purchase lots. Each paid scan event (`spent`,
`started`, `result`, `failed`, `refunded`) carries the `purchase_id` that funded
it — the Stripe Checkout Session id, or the Buy Now claim id for manual
purchases. Search the Activity log for a Checkout Session id to see all scans
that came from that one payment.

The last 10,000 events are kept in the protected `data/activity.log`
(JSON lines). The page has a filter and **Download JSON** / **Download CSV**
buttons (downloads are logged too). Every event carries a visitor id and a
per-request trace id. Secrets, cookies and keys are stripped before writing;
scan page bodies are not logged.

## Configuration

Secrets are read server-side from `~/.dsh/.env` and are never printed or sent
to the browser:

```
DEEPSEEK_API_KEY=...
ADMIN_PASSWORD=...
STRIPE_SECRET_KEY=sk_live_...
```

- `DEEPSEEK_API_KEY` enables the AI analysis.
- `ADMIN_PASSWORD` is the password for the hidden admin page (`admin.php`).
- `STRIPE_SECRET_KEY` is an optional fallback default for the Stripe key — the
  admin Payments page is the recommended place to set it (and overrides this).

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
- `inc/credits.php` - visitor cookie, free scan + paid credits.
- `inc/stripe.php` - Stripe Checkout helper.
- `inc/activity.php` - payment + paid-credit activity log.
- `activity-log.php` - admin viewer/downloader for the activity log.
- `pay.php` - buy 10 scans for $10 (Stripe Checkout) and verify the payment.
- `admin.php` - hidden password-protected admin page (unlimited scans + stats).
- `data/` - history file (denied by `.htaccess`).
- `assets/` - styles and the safe (textContent-only) renderer.
- `extension/` - Chrome/Edge cookie helper (load unpacked; see its README).
