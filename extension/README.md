# HackText cookie helper (browser extension)

A tiny Chrome / Edge (Manifest V3) extension. Unlike a bookmarklet, it can read
**HttpOnly** cookies — such as Cloudflare's `cf_clearance` — for the current
site, because it uses the `chrome.cookies` API.

## Install (Chrome or Edge)

1. Open `chrome://extensions` (Edge: `edge://extensions`).
2. Turn on **Developer mode**.
3. Click **Load unpacked** and choose this `extension` folder.
4. Pin **HackText cookie helper** to your toolbar.

## Use

1. Open the site you are testing (in the tab where you passed any challenge).
2. Click the extension icon → **Copy cookies for this site**.
3. In HackText, enter the Website URL and tick the permission box.
4. Paste (`Ctrl+V`) into **Manual assist — browser capture** and press
   **Analyse capture** — a Cookie header there runs a full live scan with it.

The popup shows how many cookies were copied and how many were HttpOnly.

## Permissions

- `cookies` — read the cookies that apply to the tab's URL.
- `host_permissions` (`<all_urls>`) — needed because the cookie API requires
  host access for whichever site you happen to be visiting.
- The extension makes **no network requests**. It only reads cookies for the
  active tab and writes them to your clipboard.

## Caveats

- Cloudflare's `cf_clearance` is tied to your IP address and user-agent, so it
  often will not validate when sent from the scanner's server. The **browser
  snapshot** bookmarklet avoids that (it fetches the page from your own browser).
- A bookmarklet cannot do this — `document.cookie` can't see HttpOnly cookies.
