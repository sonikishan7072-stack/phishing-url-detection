// PhishGuard extension configuration.
//
// 1. PHISHGUARD_API_URL — your Convex deployment's *site* URL (the value of
//    VITE_CONVEX_URL in the web app, with `.cloud` replaced by `.site`).
//    The extension calls POST {PHISHGUARD_API_URL}/api/scan — the same
//    shared endpoint the web app uses.
// 2. PHISHGUARD_WEB_URL — where the PhishGuard web app is hosted, so the
//    popup can offer "Open in PhishGuard" deep links. Optional.
//
// You can also override PHISHGUARD_API_URL later from the popup's settings
// (it is stored in chrome.storage.sync).

const PHISHGUARD_API_URL = "https://coordinated-gopher-124.convex.site";
const PHISHGUARD_WEB_URL = "https://phishing-url-detection-theta.vercel.app";