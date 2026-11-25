// PhishGuard popup — paste-and-scan any URL. Scans run through the
// background service worker, which calls the shared POST /api/scan endpoint.

(() => {
  "use strict";

  const DEFAULT_API_URL =
    typeof PHISHGUARD_API_URL === "string" && PHISHGUARD_API_URL
      ? PHISHGUARD_API_URL
      : "https://REPLACE-WITH-YOUR-CONVEX-SITE.convex.site";
  const DEFAULT_WEB_URL =
    typeof PHISHGUARD_WEB_URL === "string" ? PHISHGUARD_WEB_URL : "";

  const $ = (id) => document.getElementById(id);
  const input = $("url-input");
  const scanBtn = $("scan-btn");
  const status = $("status");
  const resultEl = $("result");
  const scanView = $("scan-view");
  const settingsView = $("settings-view");
  const settingsToggle = $("settings-toggle");
  const apiUrlInput = $("api-url");
  const saveSettings = $("save-settings");
  const settingsNote = $("settings-note");
  const openWeb = $("open-web");

  const VERDICT_META = {
    safe: { label: "Safe", color: "#00e676" },
    suspicious: { label: "Suspicious", color: "#ffb74d" },
    malicious: { label: "Malicious", color: "#ff3b3b" },
  };

  function normalizeUrl(raw) {
    let s = String(raw || "").trim();
    if (!s) return { ok: false, error: "Enter a URL to scan." };
    if (!/^[a-zA-Z][a-zA-Z0-9+.-]*:\/\//.test(s)) s = "https://" + s;
    try {
      const u = new URL(s);
      if (u.protocol !== "http:" && u.protocol !== "https:") {
        return { ok: false, error: "Only http(s) URLs can be scanned." };
      }
      if (!u.hostname) return { ok: false, error: "No hostname in that URL." };
      return { ok: true, url: u.href };
    } catch {
      return { ok: false, error: "That doesn't look like a valid URL." };
    }
  }

  function setStatus(text, isError) {
    if (text) {
      status.textContent = text;
      status.classList.toggle("pg-error", Boolean(isError));
      status.classList.remove("hidden");
      if (!isError) {
        status.innerHTML = '<span class="pg-spinner"></span>' + text;
      }
    } else {
      status.classList.add("hidden");
    }
  }

  function renderResult(scan) {
    const meta = VERDICT_META[scan.verdict] || VERDICT_META.suspicious;
    const flags = (scan.features || []).filter((f) => f.value < 0);

    const card = document.createElement("div");
    card.className = "pg-verdict";
    card.dataset.verdict = scan.verdict;

    const top = document.createElement("div");
    top.className = "pg-verdict-top";
    const label = document.createElement("span");
    label.className = "pg-verdict-label";
    label.textContent = meta.label;
    const conf = document.createElement("span");
    conf.className = "pg-verdict-conf";
    conf.textContent = `confidence ${scan.confidence}%`;
    top.append(label, conf);

    const url = document.createElement("div");
    url.className = "pg-url";
    url.textContent = scan.url;

    const scoreRow = document.createElement("div");
    scoreRow.className = "pg-score-row";
    const track = document.createElement("div");
    track.className = "pg-score-track";
    const fill = document.createElement("div");
    fill.className = "pg-score-fill";
    fill.style.width = `${scan.threatScore}%`;
    fill.style.background = meta.color;
    track.appendChild(fill);
    const num = document.createElement("span");
    num.className = "pg-score-num";
    num.textContent = `${scan.threatScore}/100`;
    num.style.color = meta.color;
    scoreRow.append(track, num);

    const flagsBox = document.createElement("div");
    flagsBox.className = "pg-flags";
    const flagsTitle = document.createElement("p");
    flagsTitle.className = "pg-flags-title";
    flagsTitle.textContent = `Signals flagged (${flags.length})`;
    flagsBox.appendChild(flagsTitle);
    if (flags.length === 0) {
      const none = document.createElement("p");
      none.className = "pg-none";
      none.textContent = "No suspicious signals fired.";
      flagsBox.appendChild(none);
    } else {
      const ul = document.createElement("ul");
      flags.slice(0, 6).forEach((f) => {
        const li = document.createElement("li");
        li.textContent = f.name;
        li.title = f.detail || "";
        ul.appendChild(li);
      });
      flagsBox.appendChild(ul);
    }

    const actions = document.createElement("div");
    actions.className = "pg-actions";
    const again = document.createElement("button");
    again.textContent = "Scan another";
    again.addEventListener("click", () => {
      resultEl.classList.add("hidden");
      resultEl.innerHTML = "";
      input.value = "";
      input.focus();
    });
    actions.appendChild(again);
    if (DEFAULT_WEB_URL) {
      const open = document.createElement("button");
      open.textContent = "Full report";
      open.addEventListener("click", () => {
        window.open(`${DEFAULT_WEB_URL}/scan?url=${encodeURIComponent(scan.url)}`, "_blank");
      });
      actions.appendChild(open);
    }

    card.append(top, url, scoreRow, flagsBox, actions);
    resultEl.innerHTML = "";
    resultEl.appendChild(card);
    resultEl.classList.remove("hidden");
  }

  async function runScan(raw) {
    const v = normalizeUrl(raw);
    if (!v.ok) {
      setStatus(v.error, true);
      return;
    }
    scanBtn.disabled = true;
    setStatus("Contacting the PhishGuard engine…");
    resultEl.classList.add("hidden");
    resultEl.innerHTML = "";

    try {
      const resp = await chrome.runtime.sendMessage({ type: "pg-scan", url: v.url });
      if (!resp || !resp.ok) {
        setStatus(`Scan failed — ${(resp && resp.error) || "unknown error"}. Check API settings.`, true);
        return;
      }
      const data = resp.data;
      if (!data.ok || !data.scan) {
        setStatus(`Scan failed — ${data.error || "no verdict"}.`, true);
        return;
      }
      setStatus("");
      renderResult(data.scan);
    } catch (e) {
      setStatus(
        "Could not reach the API. Open settings and check the API base URL.",
        true,
      );
    } finally {
      scanBtn.disabled = false;
    }
  }

  scanBtn.addEventListener("click", () => runScan(input.value));
  input.addEventListener("keydown", (e) => {
    if (e.key === "Enter") runScan(input.value);
  });
  document.querySelectorAll("[data-example]").forEach((btn) => {
    btn.addEventListener("click", () => {
      input.value = btn.dataset.example || "";
      runScan(input.value);
    });
  });

  // Settings
  settingsToggle.addEventListener("click", async () => {
    const showingSettings = !settingsView.classList.contains("hidden");
    settingsView.classList.toggle("hidden", showingSettings);
    scanView.classList.toggle("hidden", !showingSettings);
    if (!showingSettings) {
      const stored = await chrome.storage.sync.get({ apiUrl: DEFAULT_API_URL });
      apiUrlInput.value = stored.apiUrl || DEFAULT_API_URL;
      settingsNote.textContent = "";
    }
  });

  saveSettings.addEventListener("click", async () => {
    const value = apiUrlInput.value.trim().replace(/\/+$/, "");
    if (!/^https?:\/\//.test(value)) {
      settingsNote.textContent = "Enter a full URL starting with http(s)://";
      return;
    }
    await chrome.storage.sync.set({ apiUrl: value });
    settingsNote.textContent = "Saved. New scans will use this API URL.";
  });

  // "Open in PhishGuard" footer link + current API hint
  (async () => {
    const stored = await chrome.storage.sync.get({ apiUrl: DEFAULT_API_URL });
    apiUrlInput.value = stored.apiUrl || DEFAULT_API_URL;
    if (DEFAULT_WEB_URL) {
      openWeb.href = DEFAULT_WEB_URL;
      openWeb.classList.remove("hidden");
    }
  })();
})();
