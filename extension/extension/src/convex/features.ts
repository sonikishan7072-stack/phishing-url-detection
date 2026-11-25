/**
 * PhishGuard feature extraction engine.
 *
 * Computes 30+ engineered signals across three categories:
 *   address — address-bar / lexical features (mirrors the UCI Phishing
 *             Websites dataset feature schema)
 *   domain  — WHOIS age (via RDAP), DNS resolution (via DNS-over-HTTPS),
 *             TLS connection validity
 *   content — lightweight HTML/JS inspection of the live page
 *
 * The engine is intentionally transparent and rule-based so a pre-trained
 * XGBoost / Random Forest artifact can later be swapped in behind the same
 * `infer()` interface.
 */

export const CATEGORY_LABELS = {
  address: "Address bar & lexical",
  domain: "Domain & network",
  content: "Page content (HTML/JS)",
} as const;
export type FeatureCategory = keyof typeof CATEGORY_LABELS;

export type FeatureLevel = "suspicious" | "neutral" | "legitimate";

export const TOTAL_FEATURES = 30;

export interface Feature {
  key: string;
  name: string;
  category: FeatureCategory;
  /** -1 suspicious, 0 neutral, 1 legitimate */
  value: number;
  level: FeatureLevel;
  detail: string;
  weight: number;
}

export class ScanError extends Error {}

export interface ParsedTarget {
  url: string; // normalized, always http(s)://
  original: string;
  scheme: string;
  hostname: string;
  hostnameLower: string;
  labels: string[];
  domain: string | null; // best-effort registrable domain
  path: string;
  search: string;
  port: string;
  isIp: boolean;
}

export interface DomainInfo {
  rdapAgeDays: number | null; // null when unknown/unavailable
  rdapRegisteredDate: string | null;
  dnsExists: boolean | null; // null when lookup unavailable
  httpsOk: boolean | null; // page reachable over TLS
  isHttps: boolean;
}

export interface HtmlInfo {
  html: string | null;
}

/** Parse + normalize a raw user-supplied URL. Throws ScanError on invalid input. */
export function parseTarget(raw: string): ParsedTarget {
  let s = (raw ?? "").trim().replace(/^["']|["']$/g, "");
  if (!s) throw new ScanError("Enter a URL to scan.");
  if (!/^[a-zA-Z][a-zA-Z0-9+.-]*:\/\//.test(s)) s = `https://${s}`;

  let u: URL;
  try {
    u = new URL(s);
  } catch {
    throw new ScanError("That doesn't look like a valid URL.");
  }
  if (u.protocol !== "http:" && u.protocol !== "https:") {
    throw new ScanError("Only http:// and https:// URLs can be scanned.");
  }
  const hostname = u.hostname.toLowerCase().replace(/\.$/, "");
  if (!hostname) throw new ScanError("The URL has no recognizable hostname.");
  if (!hostname.includes(".") && hostname !== "localhost") {
    throw new ScanError("The URL has no recognizable domain.");
  }

  const isIp = isIpLiteral(hostname);
  const labels = hostname.split(".");

  return {
    url: u.href,
    original: raw.trim(),
    scheme: u.protocol.replace(":", ""),
    hostname,
    hostnameLower: hostname,
    labels,
    domain: registrableDomain(hostname),
    path: u.pathname,
    search: u.search,
    port: u.port,
    isIp,
  };
}

export function isIpLiteral(hostname: string): boolean {
  if (hostname.includes(":")) return true; // IPv6
  const m = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/.exec(hostname);
  if (!m) return false;
  return m.slice(1).every((octet) => Number(octet) <= 255);
}

/** Best-effort registrable domain: last 2 labels, 3 for common ccSLDs. */
export function registrableDomain(hostname: string): string | null {
  const bare = hostname.startsWith("www.") ? hostname.slice(4) : hostname;
  const labels = bare.split(".");
  if (labels.length <= 2) return hostname;
  const tld = labels[labels.length - 1];
  const sld = labels[labels.length - 2];
  const multiLabel = new Set([
    "uk", "au", "jp", "br", "cn", "in", "nz", "za", "kr", "sg",
    "my", "ph", "id", "th", "vn", "hk", "tw", "co", "com", "net",
    "org", "gov", "edu", "mil", "ac",
  ]);
  if (multiLabel.has(tld) && labels.length >= 3) {
    const candidate = labels.slice(-3).join(".");
    return candidate.includes(".") ? candidate : null;
  }
  return labels.slice(-2).join(".");
}

function levelOf(value: number): FeatureLevel {
  return value < 0 ? "suspicious" : value > 0 ? "legitimate" : "neutral";
}

function feat(
  key: string,
  name: string,
  category: FeatureCategory,
  value: number,
  detail: string,
  weight: number,
): Feature {
  return { key, name, category, value, level: levelOf(value), detail, weight };
}

const SHORTENERS = new Set([
  "bit.ly", "tinyurl.com", "t.co", "goo.gl", "is.gd", "buff.ly", "ow.ly",
  "rebrand.ly", "cutt.ly", "shorturl.at", "rb.gy", "tiny.cc", "soo.gd",
  "t2m.io", "v.gd", "snipurl.com", "u.to", "qr.ae", "tiny.pl", "clck.ru",
  "mcaf.ee", "youtu.be", "wa.me", "bit.do", "lnkd.in", "db.tt", "shorte.st",
]);

const SUSPICIOUS_KEYWORDS = [
  "login", "signin", "sign-in", "verify", "verification", "secure",
  "account", "update", "confirm", "banking", "paypal", "webscr", "wallet",
  "password", "credential", "authenticate", "ebayisapi", "unlock",
  "suspend", "billing", "invoice", "courier", "shipment", "recover",
  "myaccount", "security", "alert", "limited",
];

const BRANDS: { brand: string; keyword: string; official: string[] }[] = [
  { brand: "PayPal", keyword: "paypal", official: ["paypal.com"] },
  { brand: "Apple", keyword: "appleid", official: ["apple.com", "icloud.com"] },
  { brand: "Microsoft", keyword: "microsoft", official: ["microsoft.com", "microsoftonline.com"] },
  { brand: "Google", keyword: "google", official: ["google.com", "googleusercontent.com", "gmail.com"] },
  { brand: "Amazon", keyword: "amazon", official: ["amazon.com", "amazon.co.uk", "amazon.de", "amazon.in"] },
  { brand: "Netflix", keyword: "netflix", official: ["netflix.com"] },
  { brand: "Facebook", keyword: "facebook", official: ["facebook.com", "fb.com"] },
  { brand: "Instagram", keyword: "instagram", official: ["instagram.com"] },
  { brand: "WhatsApp", keyword: "whatsapp", official: ["whatsapp.com", "wa.me"] },
  { brand: "Chase", keyword: "chase", official: ["chase.com"] },
  { brand: "Bank of America", keyword: "bankofamerica", official: ["bankofamerica.com"] },
  { brand: "Citibank", keyword: "citi", official: ["citi.com", "citibank.com"] },
  { brand: "eBay", keyword: "ebay", official: ["ebay.com"] },
  { brand: "Dropbox", keyword: "dropbox", official: ["dropbox.com"] },
  { brand: "Steam", keyword: "steam", official: ["steampowered.com", "steam.com"] },
  { brand: "Binance", keyword: "binance", official: ["binance.com"] },
  { brand: "Coinbase", keyword: "coinbase", official: ["coinbase.com"] },
  { brand: "LinkedIn", keyword: "linkedin", official: ["linkedin.com"] },
  { brand: "Adobe", keyword: "adobe", official: ["adobe.com"] },
  { brand: "GitHub", keyword: "github", official: ["github.com"] },
  { brand: "Outlook", keyword: "outlook", official: ["outlook.com", "office.com", "office365.com"] },
  { brand: "DHL", keyword: "dhl", official: ["dhl.com", "dhl.de"] },
  { brand: "FedEx", keyword: "fedex", official: ["fedex.com"] },
  { brand: "UPS", keyword: "ups", official: ["ups.com"] },
  { brand: "Wells Fargo", keyword: "wellsfargo", official: ["wellsfargo.com"] },
  { brand: "TikTok", keyword: "tiktok", official: ["tiktok.com"] },
  { brand: "Twitch", keyword: "twitch", official: ["twitch.tv"] },
  { brand: "Yahoo", keyword: "yahoo", official: ["yahoo.com"] },
];

const OBSCURE_TLDS = new Set([
  "tk", "ml", "ga", "cf", "gq", "xyz", "top", "work", "click", "link",
  "zip", "mov", "icu", "buzz", "bid", "win", "loan", "racing",
  "accountant", "science", "date", "faith", "party", "review", "trade",
  "country", "kim", "gdn", "stream", "gq", "cf", "ml", "ga",
]);

const PHISHY_TITLE_PHRASES = [
  "verify your", "confirm your", "unusual activity", "security alert",
  "update your", "your account has been", "account suspended",
  "limited", "unlock your", "sign in to continue", "secure your",
];

/* ------------------------------------------------------------------ */
/* Address bar & lexical features                                      */
/* ------------------------------------------------------------------ */

export function extractLexicalFeatures(p: ParsedTarget): Feature[] {
  const out: Feature[] = [];
  const lower = p.hostnameLower;
  const labels = p.labels;
  const tld = labels[labels.length - 1] ?? "";
  const wwwStripped = lower.startsWith("www.") ? lower.slice(4) : lower;
  const wwwLabels = wwwStripped.split(".");
  const withoutWww = wwwStripped;

  // 1. IP address instead of a domain name
  out.push(
    feat(
      "having_ip_address", "Raw IP address as host",
      "address",
      p.isIp ? -1 : 1,
      p.isIp
        ? `Host is a raw IP literal (${p.hostname}) — never a legitimate pattern.`
        : "Hostname is a domain name, not an IP literal.",
      3,
    ),
  );

  // 2. '@' symbol redirects the browser to a different location
  out.push(
    feat(
      "having_at_symbol", "'@' symbol in URL",
      "address",
      p.url.includes("@") ? -1 : 1,
      p.url.includes("@")
        ? "The @ symbol makes browsers ignore everything before it — a classic deception trick."
        : "No '@' symbol present.",
      3,
    ),
  );

  // 3. URL length (long URLs often hide the true destination)
  const len = p.url.length;
  out.push(
    feat(
      "url_length", "URL length",
      "address",
      len >= 75 ? -1 : len >= 54 ? 0 : 1,
      `${len} characters — ${len >= 75 ? "unusually long, a common phishing trait" : len >= 54 ? "moderate length" : "concise"}.`,
      2,
    ),
  );

  // 4. URL depth (deep paths bury the real intent)
  const depth = p.path.split("/").filter(Boolean).length;
  out.push(
    feat(
      "url_depth", "URL depth (path segments)",
      "address",
      depth >= 5 ? -1 : depth >= 2 ? 0 : 1,
      `${depth} path segment${depth === 1 ? "" : "s"}${depth >= 5 ? " — deep paths are used to hide the destination" : ""}.`,
      2,
    ),
  );

  // 5. Double slash redirection (// in path after the protocol)
  const afterScheme = p.url.slice(p.url.indexOf("://") + 3);
  const hasDoubleSlash = afterScheme.includes("//");
  out.push(
    feat(
      "redirection", "Double-slash redirection",
      "address",
      hasDoubleSlash ? -1 : 1,
      hasDoubleSlash
        ? "'//' appears inside the URL path — browsers treat it as a protocol-relative redirect."
        : "No internal '//' redirect.",
      1,
    ),
  );

  // 6. "https" token embedded inside the hostname (spoofed trust)
  const httpsToken = /\bhttps\b/i.test(lower);
  out.push(
    feat(
      "https_token", "'https' token in hostname",
      "address",
      httpsToken ? -1 : 1,
      httpsToken
        ? "The hostname itself contains 'https' — attackers use it to fake a secure padlock."
        : "No 'https' token inside the hostname.",
      2,
    ),
  );

  // 7. URL shortener
  const shortener = SHORTENERS.has(lower);
  out.push(
    feat(
      "tiny_url", "URL shortener service",
      "address",
      shortener ? -1 : 1,
      shortener
        ? `${p.hostname} is a link-shortening service — a frequent disguise for phishing links.`
        : "Not a known shortener service.",
      3,
    ),
  );

  // 8. Hyphen in the domain (prefix/suffix trick)
  const hasHyphen = wwwStripped.slice(0, wwwStripped.lastIndexOf(".")).includes("-");
  out.push(
    feat(
      "prefix_suffix", "Hyphenated domain",
      "address",
      hasHyphen ? -1 : 1,
      hasHyphen
        ? "Hyphens in the domain are a hallmark of look-alike domains (e.g. paypal-secure-login)."
        : "No hyphen in the domain.",
      2,
    ),
  );

  // 9. Subdomain count
  const subdomains = wwwLabels.length;
  out.push(
    feat(
      "subdomain_count", "Subdomain count",
      "address",
      subdomains > 3 ? -1 : subdomains === 3 ? 0 : 1,
      `${wwwLabels.length} label${wwwLabels.length === 1 ? "" : "s"} in hostname${subdomains > 3 ? " — excessive subdomains obscure the real domain" : ""}.`,
      2,
    ),
  );

  // 10. HTTPS in the scheme
  out.push(
    feat(
      "ssl_final_state", "HTTPS transport",
      "address",
      p.scheme === "https" ? 1 : 0,
      p.scheme === "https"
        ? "URL is served over HTTPS."
        : "Plain HTTP — no transport encryption (phishing sites often skip HTTPS).",
      1,
    ),
  );

  // 11. Unusual port
  const port = p.port;
  out.push(
    feat(
      "unusual_port", "Port in URL",
      "address",
      port && port !== "80" && port !== "443" ? -1 : 1,
      port && port !== "80" && port !== "443"
        ? `Non-standard port :${port} specified explicitly.`
        : port
          ? `Standard port :${port}.`
          : "No explicit port.",
      1,
    ),
  );

  // 12. Abnormal URL (hostname repeated inside the path)
  const hostToken = withoutWww.replace(/\W/g, "");
  const abnormal = hostToken.length > 4 && p.path.toLowerCase().includes(hostToken);
  out.push(
    feat(
      "abnormal_url", "Hostname embedded in path",
      "address",
      abnormal ? -1 : 1,
      abnormal
        ? "The hostname appears inside the path — a strong sign of URL tampering."
        : "No abnormal hostname repetition.",
      1,
    ),
  );

  // 13. Suspicious keywords
  const haystack = `${lower} ${p.path.toLowerCase()} ${p.search.toLowerCase()}`;
  const keywordHits = SUSPICIOUS_KEYWORDS.filter((k) => haystack.includes(k));
  out.push(
    feat(
      "suspicious_keywords", "Suspicious keywords",
      "address",
      keywordHits.length > 0 ? -1 : 1,
      keywordHits.length > 0
        ? `Found: ${keywordHits.slice(0, 4).join(", ")}${keywordHits.length > 4 ? ` +${keywordHits.length - 4} more` : ""}.`
        : "No phishing bait keywords (verify, secure, login…) found.",
      3,
    ),
  );

  // 14. Digit-heavy domain
  const digitCount = (wwwStripped.match(/\d/g) ?? []).length;
  out.push(
    feat(
      "digits_in_domain", "Digits in domain",
      "address",
      digitCount > 3 ? -1 : digitCount > 0 ? 0 : 1,
      digitCount > 3
        ? `${digitCount} digits in the hostname — digit-heavy names are typical of generated phishing domains.`
        : digitCount > 0
          ? `${digitCount} digit${digitCount === 1 ? "" : "s"} in the hostname.`
          : "No digits in the hostname.",
      2,
    ),
  );

  // 15. Brand impersonation
  let impersonated: string | null = null;
  for (const b of BRANDS) {
    if (lower.includes(b.keyword)) {
      const isOfficial = b.official.some(
        (d) => p.domain === d || lower === d || lower.endsWith(`.${d}`),
      );
      if (!isOfficial) {
        impersonated = `${b.brand} (official domain: ${b.official[0]})`;
        break;
      }
    }
  }
  out.push(
    feat(
      "brand_impersonation", "Brand impersonation",
      "address",
      impersonated ? -1 : 1,
      impersonated
        ? `The URL tries to imitate ${impersonated}.`
        : "No known brand being impersonated.",
      2,
    ),
  );

  // 16. Punycode / hex-encoded characters
  const encoded = /xn--|%[0-9a-f]{2}|0x/i.test(lower);
  out.push(
    feat(
      "punycode_hex", "Encoded / punycode characters",
      "address",
      encoded ? -1 : 1,
      encoded
        ? "Hostname contains punycode or hex-encoded characters — often used to spoof familiar domains."
        : "No punycode or hex-encoded characters.",
      1,
    ),
  );

  // 17. Obscure top-level domain
  const obscure = OBSCURE_TLDS.has(tld);
  out.push(
    feat(
      "obscure_tld", "Top-level domain",
      "address",
      obscure ? -1 : 1,
      obscure
        ? `'.${tld}' is a free/abuse-prone TLD heavily used by phishing campaigns.`
        : `Standard '${tld}' TLD.`,
      2,
    ),
  );

  return out;
}

/* ------------------------------------------------------------------ */
/* Domain & network features                                           */
/* ------------------------------------------------------------------ */

export function extractDomainFeatures(info: DomainInfo): Feature[] {
  const out: Feature[] = [];

  // 18. Domain age (WHOIS via RDAP)
  if (info.rdapAgeDays !== null) {
    const young = info.rdapAgeDays < 365;
    out.push(
      feat(
        "age_of_domain", "Domain age (WHOIS)",
        "domain",
        young ? -1 : 1,
        young
          ? `Registered ${info.rdapRegisteredDate} — only ${info.rdapAgeDays} day${info.rdapAgeDays === 1 ? "" : "s"} old. Young domains are a top phishing signal.`
          : `Domain is ${info.rdapAgeDays} days old (registered ${info.rdapRegisteredDate}).`,
        3,
      ),
    );
  } else {
    out.push(
      feat(
        "age_of_domain", "Domain age (WHOIS)",
        "domain",
        0,
        "WHOIS lookup unavailable or timed out — treated as neutral.",
        3,
      ),
    );
  }

  // 19. DNS resolution
  if (info.dnsExists !== null) {
    out.push(
      feat(
        "dns_record", "DNS resolution",
        "domain",
        info.dnsExists ? 1 : -1,
        info.dnsExists
          ? "Domain resolves to at least one A record."
          : "Domain does not resolve — dead or burner domains often host single-use phish.",
        2,
      ),
    );
  } else {
    out.push(
      feat(
        "dns_record", "DNS resolution",
        "domain",
        0,
        "DNS lookup unavailable — treated as neutral.",
        2,
      ),
    );
  }

  // 20. TLS connection to the origin
  if (info.httpsOk !== null) {
    out.push(
      feat(
        "tls_connection", "Live TLS connection",
        "domain",
        info.httpsOk && info.isHttps ? 1 : 0,
        info.httpsOk
          ? info.isHttps
            ? "Successfully opened a trusted HTTPS connection to the host."
            : "Host responded over plain HTTP."
          : "Could not open a TLS connection to the host.",
        1,
      ),
    );
  }

  return out;
}

/* ------------------------------------------------------------------ */
/* Page content features (HTML/JS)                                     */
/* ------------------------------------------------------------------ */

export interface HtmlAnalysis {
  hasIframe: boolean;
  mailtoForm: boolean;
  hasPasswordField: boolean;
  metaRefresh: boolean;
  rightClickDisabled: boolean;
  popupScript: boolean;
  javascriptLinks: number;
  totalLinks: number;
  externalLinks: number;
  externalFormAction: boolean;
  emptyFormAction: boolean;
  hasForms: boolean;
  faviconExternal: boolean;
  title: string | null;
}

const TAG_RE = {
  iframe: /<iframe[\s>]/i,
  mailtoForm: /<form[\s>][^>]*action\s*=\s*["']\s*mailto:/i,
  password: /<input[^>]*type\s*=\s*["']password["']/i,
  metaRefresh: /<meta[^>]*http-equiv\s*=\s*["']?refresh["']?/i,
  rightClick: /oncontextmenu\s*=\s*["'][^"']*return\s+false/i,
  popup: /window\.open\s*\(/i,
};

function resolveHref(href: string, base: string): string | null {
  try {
    return new URL(href, base).href;
  } catch {
    return null;
  }
}

/** Minimal regex-based HTML scanner (no DOM parser needed server-side). */
export function analyzeHtml(html: string, pageUrl: string): HtmlAnalysis {
  // Strip scripts/styles/comments so their content can't create false hits.
  const clean = html
    .replace(/<script[\s\S]*?<\/script>/gi, " ")
    .replace(/<style[\s\S]*?<\/style>/gi, " ")
    .replace(/<!--[\s\S]*?-->/g, " ");

  let pageHost: string | null = null;
  try {
    pageHost = new URL(pageUrl).hostname.toLowerCase();
  } catch {
    /* keep null */
  }

  // Anchors
  let totalLinks = 0;
  let externalLinks = 0;
  let javascriptLinks = 0;
  const anchorRe = /<a[\s>][^>]*href\s*=\s*["']([^"']*)["']/gi;
  let m: RegExpExecArray | null;
  while ((m = anchorRe.exec(clean)) !== null) {
    const href = m[1].trim();
    if (!href || href.startsWith("#")) continue;
    totalLinks += 1;
    if (/^javascript:/i.test(href)) {
      javascriptLinks += 1;
      continue;
    }
    if (/^mailto:/i.test(href)) continue;
    const resolved = resolveHref(href, pageUrl);
    if (resolved) {
      try {
        const host = new URL(resolved).hostname.toLowerCase();
        if (pageHost && host !== pageHost) externalLinks += 1;
      } catch {
        /* skip */
      }
    }
  }

  // Forms
  let externalFormAction = false;
  let emptyFormAction = false;
  let hasForms = false;
  const formRe = /<form[\s>][^>]*>/gi;
  while ((m = formRe.exec(clean)) !== null) {
    hasForms = true;
    const actionMatch = /action\s*=\s*["']([^"']*)["']/i.exec(m[0]);
    if (!actionMatch) {
      emptyFormAction = true;
      continue;
    }
    const action = actionMatch[1].trim();
    if (!action || action === "about:blank") {
      emptyFormAction = true;
      continue;
    }
    if (/^mailto:/i.test(action)) continue;
    const resolved = resolveHref(action, pageUrl);
    if (resolved) {
      try {
        const host = new URL(resolved).hostname.toLowerCase();
        if (pageHost && host !== pageHost) externalFormAction = true;
      } catch {
        /* skip */
      }
    }
  }

  // Favicon
  const faviconRe = /<link[^>]*rel\s*=\s*["'](?:shortcut\s+)?icon["'][^>]*>/i;
  let faviconExternal = false;
  const favMatch = faviconRe.exec(clean);
  if (favMatch) {
    const hrefMatch = /href\s*=\s*["']([^"']*)["']/i.exec(favMatch[0]);
    if (hrefMatch) {
      const resolved = resolveHref(hrefMatch[1].trim(), pageUrl);
      if (resolved) {
        try {
          const host = new URL(resolved).hostname.toLowerCase();
          if (pageHost && host !== pageHost) faviconExternal = true;
        } catch {
          /* skip */
        }
      }
    }
  }

  // Title
  const titleMatch = /<title[^>]*>([\s\S]*?)<\/title>/i.exec(clean);
  const title = titleMatch ? titleMatch[1].trim().slice(0, 200) : null;

  return {
    hasIframe: TAG_RE.iframe.test(clean),
    mailtoForm: TAG_RE.mailtoForm.test(clean),
    hasPasswordField: TAG_RE.password.test(clean),
    metaRefresh: TAG_RE.metaRefresh.test(clean),
    rightClickDisabled: TAG_RE.rightClick.test(clean),
    popupScript: TAG_RE.popup.test(clean),
    javascriptLinks,
    totalLinks,
    externalLinks,
    externalFormAction,
    emptyFormAction,
    hasForms,
    faviconExternal,
    title,
  };
}

export function extractContentFeatures(
  html: string,
  pageUrl: string,
  titleKeywordHits: string[],
): Feature[] {
  const a = analyzeHtml(html, pageUrl);
  const out: Feature[] = [];
  const extRatio = a.totalLinks > 0 ? a.externalLinks / a.totalLinks : 0;

  // 21. Hidden iframes
  out.push(
    feat(
      "iframe", "Hidden iframe",
      "content",
      a.hasIframe ? -1 : 1,
      a.hasIframe
        ? "Page contains iframe tags — used to overlay invisible phishing forms."
        : "No iframes detected.",
      2,
    ),
  );

  // 22. Forms submitting to email
  out.push(
    feat(
      "form_submitting_to_email", "Form posts to email",
      "content",
      a.mailtoForm ? -1 : 1,
      a.mailtoForm
        ? "A form submits credentials directly via mailto: — the classic phish exfiltration."
        : "No mailto: form handlers.",
      3,
    ),
  );

  // 23. Password field
  out.push(
    feat(
      "password_field", "Password input field",
      "content",
      a.hasPasswordField ? -1 : 1,
      a.hasPasswordField
        ? "Page asks for a password — phishing bait when combined with other signals."
        : "No password input field.",
      1,
    ),
  );

  // 24. Meta refresh redirect
  out.push(
    feat(
      "meta_refresh", "Meta-refresh redirect",
      "content",
      a.metaRefresh ? -1 : 1,
      a.metaRefresh
        ? "Page auto-redirects via <meta http-equiv=refresh> — often to a credential harvester."
        : "No meta-refresh redirect.",
      2,
    ),
  );

  // 25. Disabled right-click
  out.push(
    feat(
      "disabled_right_click", "Right-click disabled",
      "content",
      a.rightClickDisabled ? -1 : 1,
      a.rightClickDisabled
        ? "Page disables right-click — a common trick to stop inspection of fake pages."
        : "Right-click not disabled.",
      1,
    ),
  );

  // 26. Popup scripts
  out.push(
    feat(
      "popup_scripts", "Popup window scripts",
      "content",
      a.popupScript ? -1 : 1,
      a.popupScript
        ? "Page calls window.open() — popups are used to hide phishing overlays."
        : "No window.open() popup scripts.",
      2,
    ),
  );

  // 27. javascript: links
  out.push(
    feat(
      "javascript_links", "javascript: links",
      "content",
      a.javascriptLinks > 0 ? -1 : 1,
      a.javascriptLinks > 0
        ? `${a.javascriptLinks} link${a.javascriptLinks === 1 ? "" : "s"} use javascript: hrefs — they hide the real destination.`
        : "No javascript: links.",
      2,
    ),
  );

  // 28. External form handler
  out.push(
    feat(
      "sfh_external", "Form handler on another host",
      "content",
      a.externalFormAction ? -1 : a.emptyFormAction && a.hasForms ? -1 : 1,
      a.externalFormAction
        ? "A form submits data to a different host than the page — stolen data leaves the site."
        : a.emptyFormAction && a.hasForms
          ? "Form has an empty action — data may be sent anywhere."
          : "Form handlers stay on the same host.",
      1,
    ),
  );

  // 29. External favicon
  out.push(
    feat(
      "favicon_external", "Favicon from another host",
      "content",
      a.faviconExternal ? -1 : 1,
      a.faviconExternal
        ? "Favicon is loaded from a different domain — used to fake a brand's identity."
        : "Favicon hosted on the same domain.",
      1,
    ),
  );

  // 30. Title bait phrases
  out.push(
    feat(
      "title_keywords", "Title bait phrases",
      "content",
      titleKeywordHits.length > 0 ? -1 : 0,
      titleKeywordHits.length > 0
        ? `Page title uses alarm-bait language (${titleKeywordHits.slice(0, 3).join(", ")}).`
        : "No alarm-bait phrases in the page title.",
      2,
    ),
  );

  void pageUrl;
  return out;
}

export function titleBaitPhrases(title: string | null): string[] {
  if (!title) return [];
  const t = title.toLowerCase();
  return PHISHY_TITLE_PHRASES.filter((p) => t.includes(p));
}

/* ------------------------------------------------------------------ */
/* Inference                                                           */
/* ------------------------------------------------------------------ */

export interface InferenceResult {
  verdict: "safe" | "suspicious" | "malicious";
  threatScore: number; // 0 (safe) .. 100 (malicious)
  confidence: number; // 0..100
  model: string;
  evaluated: number;
  total: number;
  flagged: number;
}

/**
 * Weighted ensemble scoring. Each evaluated feature votes -1 / 0 / +1 with a
 * per-signal weight; the score is the normalized vote mapped onto 0..100.
 * Confidence reflects both the margin from the decision boundary and the
 * fraction of the feature schema that could actually be evaluated.
 */
export function infer(features: Feature[]): InferenceResult {
  const evaluated = features.length;
  const flagged = features.filter((f) => f.value < 0).length;

  const sum = features.reduce((acc, f) => acc + f.weight * f.value, 0);
  const maxAbs = features.reduce((acc, f) => acc + f.weight, 0) || 1;
  const signal = Math.abs(sum) / maxAbs; // 0..1

  const raw = 50 - 50 * (sum / maxAbs);
  const threatScore = Math.max(0, Math.min(100, Math.round(raw)));

  let verdict: InferenceResult["verdict"];
  if (threatScore >= 58) verdict = "malicious";
  else if (threatScore >= 40) verdict = "suspicious";
  else verdict = "safe";

  const coverage = evaluated / TOTAL_FEATURES;
  let confidence = 50 + 50 * signal;
  confidence *= 0.8 + 0.2 * Math.min(1, coverage);
  confidence = Math.max(50, Math.min(99, Math.round(confidence)));

  return {
    verdict,
    threatScore,
    confidence,
    model: "phishguard-ensemble-v1",
    evaluated,
    total: TOTAL_FEATURES,
    flagged,
  };
}
