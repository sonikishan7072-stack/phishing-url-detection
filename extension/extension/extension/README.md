# PhishGuard Chrome Extension (Manifest V3)

Vanilla JS + HTML/CSS companion to the PhishGuard web app — no build tooling.

It calls the **same shared REST endpoint** as the web app (`POST /api/scan`),
so verdicts always match. The fetch happens in the background service worker,
so there are no CORS issues and `host_permissions` cover the API host.

## Features

- **Popup scanner** — pin the icon, paste any URL, get an instant verdict with
  threat score, confidence, and the signals that fired.
- **Right-click menu** — "Scan this link with PhishGuard" and "Scan this page
  with PhishGuard"; results arrive as a system notification.
- **Auto-warn on page load** — risky pages get a red/amber banner at the top
  (with a re-scan and dismiss action).

## Install (load unpacked)

1. Open `chrome://extensions`.
2. Enable **Developer mode** (toggle, top right).
3. Click **Load unpacked** and select this `extension/` folder.

## Configure

1. Open `config.js` and set `PHISHGUARD_API_URL` to your Convex deployment's
   **site** URL — the `VITE_CONVEX_URL` from the web app with `.cloud` replaced
   by `.site` (e.g. `https://your-project.convex.site`). The `/api/scan` route
   must be deployed (it lives in `src/convex/http.ts`).
2. Optionally set `PHISHGUARD_WEB_URL` to the hosted web app for "Open in
   PhishGuard" deep links.
3. Reload the extension (`chrome://extensions` → the reload icon).

You can also override the API URL at runtime from the popup's ⚙ settings
(saved to `chrome.storage.sync`).

## Files

| File           | Purpose                                                     |
| -------------- | ----------------------------------------------------------- |
| `manifest.json`| MV3 manifest (permissions, worker, content script, popup).  |
| `config.js`    | API / web-app URLs — the only thing you must edit.          |
| `background.js`| Service worker: context menus, API calls, notifications.    |
| `content.js`   | Auto-scan on page load + injected warning banner.           |
| `popup.*`      | Popup UI (paste-and-scan + settings).                       |
| `icons/`       | Generated radar-style icons (regenerate with `scripts/make-icons.mjs`). |

## Regenerating icons

```sh
node scripts/make-icons.mjs
```

## Notes

- `host_permissions` cover all http(s) hosts so the extension can reach any
  API URL you configure; tighten it to your Convex site domain in production.
- Sessions from the extension appear in the web app's analytics under the
  `chrome-extension` session id.

## Credits

**Heads:** **Kishan Soni** & **Nitin Pathak** — **Team:** **Parth Singh**,
**Priya Singh**, **Shivam Yadav**. Part of the PhishGuard phishing URL
detection project. MIT licensed (see the repository `LICENSE`).

