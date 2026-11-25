// PhishGuard content script.
// Auto-scans the current page on load. If the verdict is risky, it injects a
// themed banner at the top of the page. The fetch itself runs in the
// background service worker (message round-trip), so no CORS issues.

(() => {
  "use strict";

  const BANNER_ID = "phishguard-warning-banner";
  const STYLES_ID = "phishguard-warning-styles";

  function injectStyles() {
    if (document.getElementById(STYLES_ID)) return;
    const style = document.createElement("style");
    style.id = STYLES_ID;
    style.textContent = `
      #${BANNER_ID} {
        all: initial;
        position: fixed;
        top: 0; left: 0; right: 0;
        z-index: 2147483647;
        display: flex;
        align-items: center;
        gap: 12px;
        padding: 12px 16px;
        font-family: 'Segoe UI', system-ui, -apple-system, sans-serif;
        font-size: 13px;
        line-height: 1.4;
        box-sizing: border-box;
        box-shadow: 0 6px 24px rgba(0, 0, 0, 0.35);
      }
      #${BANNER_ID}[data-verdict="malicious"] {
        background: #2b0a0a;
        border-bottom: 2px solid #ff3b3b;
        color: #ffe8e8;
      }
      #${BANNER_ID}[data-verdict="suspicious"] {
        background: #2b1f0a;
        border-bottom: 2px solid #ffb74d;
        color: #fff3e0;
      }
      #${BANNER_ID} .pg-badge {
        flex-shrink: 0;
        font-weight: 700;
        letter-spacing: 0.08em;
        font-size: 11px;
        padding: 3px 8px;
        border-radius: 999px;
        border: 1px solid currentColor;
      }
      #${BANNER_ID} .pg-msg {
        min-width: 0;
        overflow: hidden;
        text-overflow: ellipsis;
        white-space: nowrap;
      }
      #${BANNER_ID} .pg-msg b { font-family: 'Consolas', 'Courier New', monospace; }
      #${BANNER_ID} .pg-actions {
        margin-left: auto;
        display: flex;
        gap: 8px;
        flex-shrink: 0;
      }
      #${BANNER_ID} button {
        all: initial;
        cursor: pointer;
        font-family: inherit;
        font-size: 12px;
        padding: 5px 10px;
        border-radius: 6px;
        border: 1px solid currentColor;
        opacity: 0.9;
      }
      #${BANNER_ID} button:hover { opacity: 1; }
    `;
    (document.head || document.documentElement).appendChild(style);
  }

  function showBanner(scan) {
    if (document.getElementById(BANNER_ID)) return;
    injectStyles();

    const risky = scan.verdict === "malicious";
    const banner = document.createElement("div");
    banner.id = BANNER_ID;
    banner.setAttribute("data-verdict", scan.verdict);

    const badge = document.createElement("span");
    badge.className = "pg-badge";
    badge.textContent = risky ? "⚠ PHISHING RISK" : "⚠ SUSPICIOUS";

    const msg = document.createElement("span");
    msg.className = "pg-msg";
    msg.title = scan.url;
    msg.innerHTML =
      `<b>PhishGuard</b> flagged this page — ` +
      `threat score ${scan.threatScore}/100, confidence ${scan.confidence}%. ` +
      `Do not enter credentials.`;

    const actions = document.createElement("span");
    actions.className = "pg-actions";

    const rescan = document.createElement("button");
    rescan.textContent = "Re-scan";
    rescan.addEventListener("click", () => {
      banner.remove();
      checkPage();
    });

    const dismiss = document.createElement("button");
    dismiss.textContent = "Dismiss";
    dismiss.addEventListener("click", () => banner.remove());

    actions.append(rescan, dismiss);
    banner.append(badge, msg, actions);
    (document.body || document.documentElement).prepend(banner);
  }

  function checkPage() {
    try {
      chrome.runtime.sendMessage({ type: "pg-scan", url: location.href }, (resp) => {
        if (chrome.runtime.lastError) return;
        const scan = resp && resp.ok && resp.data && resp.data.ok ? resp.data.scan : null;
        if (scan && scan.verdict !== "safe") showBanner(scan);
      });
    } catch (e) {
      /* the extension may be reloading — ignore */
    }
  }

  // Run shortly after load (a delay helps SPA boot times); skip nothing on
  // error — fail silent.
  const run = () => setTimeout(checkPage, 500);
  if (document.readyState === "complete" || document.readyState === "interactive") {
    run();
  } else {
    window.addEventListener("load", run);
  }
})();
