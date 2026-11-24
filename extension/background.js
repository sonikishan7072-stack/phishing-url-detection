// PhishGuard service worker (Manifest V3).
// Owns the right-click context menus, calls the shared POST /api/scan
// endpoint, shows result notifications, and answers scan requests from the
// popup and content script.

importScripts("config.js");

const DEFAULT_API_URL =
  typeof PHISHGUARD_API_URL === "string" && PHISHGUARD_API_URL
    ? PHISHGUARD_API_URL
    : "https://REPLACE-WITH-YOUR-CONVEX-SITE.convex.site";
const DEFAULT_WEB_URL =
  typeof PHISHGUARD_WEB_URL === "string" ? PHISHGUARD_WEB_URL : "";

const VERDICT_META = {
  safe: { title: "PhishGuard: Looks safe", color: "#00e676", icon: "🟢" },
  suspicious: { title: "PhishGuard: Suspicious", color: "#ffb74d", icon: "🟠" },
  malicious: { title: "PhishGuard: MALICIOUS", color: "#ff3b3b", icon: "🔴" },
};

async function getApiUrl() {
  const stored = await chrome.storage.sync.get({ apiUrl: DEFAULT_API_URL });
  return typeof stored.apiUrl === "string" && stored.apiUrl ? stored.apiUrl : DEFAULT_API_URL;
}

/** Scan a URL through the same shared endpoint the web app uses. */
async function scanUrl(url) {
  const apiUrl = await getApiUrl();
  const res = await fetch(`${apiUrl}/api/scan`, {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify({ url, sessionId: "chrome-extension" }),
  });
  if (!res.ok) {
    let detail = "";
    try {
      const err = await res.json();
      detail = err && err.error ? ` — ${err.error}` : "";
    } catch {
      /* ignore */
    }
    throw new Error(`API responded ${res.status}${detail}`);
  }
  return res.json();
}

function ensureMenus() {
  chrome.contextMenus.removeAll(() => {
    chrome.contextMenus.create({
      id: "pg-scan-link",
      title: "Scan this link with PhishGuard",
      contexts: ["link"],
    });
    chrome.contextMenus.create({
      id: "pg-scan-page",
      title: "Scan this page with PhishGuard",
      contexts: ["page"],
    });
  });
}

chrome.runtime.onInstalled.addListener(ensureMenus);
chrome.runtime.onStartup.addListener(ensureMenus);

function notifyResult(scan) {
  const meta = VERDICT_META[scan.verdict] || VERDICT_META.suspicious;
  chrome.notifications.create({
    type: "basic",
    iconUrl: chrome.runtime.getURL("icons/icon128.png"),
    title: meta.title,
    message:
      `${meta.icon} ${scan.hostname}\n` +
      `Threat score ${scan.threatScore}/100 · confidence ${scan.confidence}%\n` +
      `${scan.flagged} suspicious signal${scan.flagged === 1 ? "" : "s"} flagged`,
    priority: scan.verdict === "malicious" ? 2 : 1,
  });
}

function notifyError(target, error) {
  chrome.notifications.create({
    type: "basic",
    iconUrl: chrome.runtime.getURL("icons/icon128.png"),
    title: "PhishGuard: Scan failed",
    message: `Could not scan ${target}\n${String(error && error.message ? error.message : error)}`,
    priority: 2,
  });
}

chrome.contextMenus.onClicked.addListener(async (info) => {
  const target = info.linkUrl || info.pageUrl;
  if (!target) return;
  try {
    const data = await scanUrl(target);
    if (data && data.ok && data.scan) notifyResult(data.scan);
    else notifyError(target, data && data.error ? data.error : "No verdict returned.");
  } catch (e) {
    notifyError(target, e);
  }
});

// Content scripts (auto-scan) and the popup ask the background worker to
// perform the fetch, so host permissions apply and CORS never matters.
chrome.runtime.onMessage.addListener((msg, _sender, sendResponse) => {
  if (msg && msg.type === "pg-scan") {
    scanUrl(msg.url)
      .then((data) => sendResponse({ ok: true, data }))
      .catch((err) =>
        sendResponse({ ok: false, error: String(err && err.message ? err.message : err) }),
      );
    return true; // keep the message channel open for the async reply
  }
  if (msg && msg.type === "pg-config") {
    getApiUrl().then((apiUrl) =>
      sendResponse({ apiUrl, webUrl: DEFAULT_WEB_URL }),
    );
    return true;
  }
});
