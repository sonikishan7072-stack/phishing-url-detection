/** @jsx h */ import { h } from "preact";
// PhishGuard feature extraction engine - FIXED VERSION
// Bug fix: Changed "no suspicious signal detected = +1 (legitimate)" 
//          to "no suspicious signal detected = 0 (neutral)"
// This fixes the issue where phishing URLs were scoring as SAFE

const TOTAL_FEATURES = 30;

export const CATEGORY_LABELS = {
  address: "Address bar & lexical",
  domain: "Domain & network",
  content: "Page content (HTML/JS)",
};

export type FeatureCategory = keyof typeof CATEGORY_LABELS;
export type FeatureLevel = "suspicious" | "neutral" | "legitimate";

export interface Feature {
  key: string;
  name: string;
  category: FeatureCategory;
  value: number;
  level: FeatureLevel;
  detail: string;
  weight: number;
}

export class ScanError extends Error {}

export interface ParsedTarget {
  url: string;
  original: string;
  scheme: string;
  hostname: string;
  hostnameLower: string;
  labels: string[];
  domain: string | null;
  path: string;
  search: string;
  port: string;
  isIp: boolean;
}

export interface DomainInfo {
  rdapAgeDays: number | null;
  rdapRegisteredDate: string | null;
  dnsExists: boolean | null;
  httpsOk: boolean | null;
  isHttps: boolean;
}

export interface HtmlInfo {
  html: string | null;
}

export interface InferenceResult {
  verdict: "safe" | "suspicious" | "malicious";
  threatScore: number;
  confidence: number;
  model: string;
  evaluated: number;
  total: number;
  flagged: number;
}

const SHORTENERS = new Set([
  "bit.ly", "tinyurl.com", "t.co", "goo.gl", "is.gd", "buff.ly", "ow.ly",
  "rebrand.ly", "cutt.ly", "shorturl.at", "rb.gy", "tiny.cc", "soo.gd",
  "t2m.io", "v.gd", "snipurl.com", "u.to", "qr.ae", "tiny.pl", "clck.ru",
  "mcaf.ee", "youtu.be", "wa.me", "bit.do", "lnkd.in", "db.tt", "shorte.st",
]);

const SUSPICIOUS_KEYWORDS = [
  "login", "signin", "sign-in", "verify", "verification", "secure", "account",
  "update", "confirm", "banking", "paypal", "webscr", "wallet", "password",
  "credential", "authenticate", "ebayisapi", "unlock", "suspend", "billing",
  "invoice", "courier", "shipment", "recover", "myaccount", "security",
  "alert", "limited",
];

const OBSCURE_TLDS = new Set([
  "tk", "ml", "ga", "cf", "gq", "xyz", "top", "work", "click", "link", "zip",
  "mov", "icu", "buzz", "bid", "win", "loan", "racing", "accountant",
  "science", "date", "faith", "party", "review", "trade", "country", "kim",
  "gdn", "stream",
]);

const BRANDS = [
  { brand: "PayPal", keyword: "paypal", official: ["paypal.com"] },
  { brand: "Apple", keyword: "appleid", official: ["apple.com", "icloud.com"] },
  { brand: "Microsoft", keyword: "microsoft", official: ["microsoft.com", "microsoftonline.com"] },
  { brand: "Google", keyword: "google", official: ["google.com", "google.co.in", "googleusercontent.com", "gmail.com"] },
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

function isIpLiteral(hostname: string): boolean {
  if (hostname.includes(":")) return true;
  const m = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/.exec(hostname);
  if (!m) return false;
  return m.slice(1).every((octet) => Number(octet) <= 255);
}

function registrableDomain(hostname: string): string | null {
  const bare = hostname.startsWith("www.") ? hostname.slice(4) : hostname;
  const labels = bare.split(".");
  if (labels.length <= 2) return hostname;
  const tld = labels[labels.length - 1];
  const second = new Set(["co", "com", "net", "org", "gov", "edu", "ac"]);
  const n = tld.length === 2 && second.has(labels[labels.length - 2]) ? 3 : 2;
  return labels.slice(-n).join(".");
}

function parseTarget(raw: string): ParsedTarget {
  let s = (raw ?? "").trim().replace(/^["']|["']$/g, "");
  if (!s) throw new ScanError("Enter a URL to scan.");
  if (!/^[a-zA-Z][a-zA-Z0-9+.-]*:\/\//.test(s)) s = `https://${s}`;
  let u: URL;
  try { u = new URL(s); } catch { throw new ScanError("That doesn't look like a valid URL."); }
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

function extractLexicalFeatures(p: ParsedTarget): Feature[] {
  const out: Feature[] = [];
  const lower = p.hostnameLower;
  const labels = p.labels;
  const tld = labels[labels.length - 1] ?? "";
  const wwwStripped = lower.startsWith("www.") ? lower.slice(4) : lower;
  const wwwLabels = wwwStripped.split(".");
  const withoutWww = wwwStripped;

  // 1. IP address - FIXED: no IP = 0 (neutral), not 1 (legitimate)
  out.push(feat(
    "having_ip_address", "Raw IP address as host", "address",
    p.isIp ? -1 : 0,
    p.isIp ? `Host is a raw IP literal (${p.hostname}) — never a legitimate pattern.` : "Hostname is a domain name, not an IP literal.",
    3,
  ));

  // 2. @ symbol - FIXED: no @ = 0
  out.push(feat(
    "having_at_symbol", "'@' symbol in URL", "address",
    p.url.includes("@") ? -1 : 0,
    p.url.includes("@") ? "The @ symbol makes browsers ignore everything before it — a classic deception trick." : "No '@' symbol present.",
    3,
  ));

  // 3. URL length
  const len = p.url.length;
  out.push(feat(
    "url_length", "URL length", "address",
    len >= 75 ? -1 : len >= 54 ? 0 : 1,
    `${len} characters — ${len >= 75 ? "unusually long, a common phishing trait" : len >= 54 ? "moderate length" : "concise"}.`,
    2,
  ));

  // 4. URL depth
  const depth = p.path.split("/").filter(Boolean).length;
  out.push(feat(
    "url_depth", "URL depth (path segments)", "address",
    depth >= 5 ? -1 : depth >= 2 ? 0 : 1,
    `${depth} path segment${depth === 1 ? "" : "s"}${depth >= 5 ? " — deep paths are used to hide the destination" : ""}.`,
    2,
  ));

  // 5. Double slash redirection - FIXED: no // = 0
  const afterScheme = p.url.slice(p.url.indexOf("://") + 3);
  const hasDoubleSlash = afterScheme.includes("//");
  out.push(feat(
    "redirection", "Double-slash redirection", "address",
    hasDoubleSlash ? -1 : 0,
    hasDoubleSlash ? "'//' appears inside the URL path — browsers treat it as a protocol-relative redirect." : "No internal '//' redirect.",
    1,
  ));

  // 6. https token in hostname - FIXED: no token = 0
  const httpsToken = /\bhttps\b/i.test(lower);
  out.push(feat(
    "https_token", "'https' token in hostname", "address",
    httpsToken ? -1 : 0,
    httpsToken ? "The hostname itself contains 'https' — attackers use it to fake a secure padlock." : "No 'https' token inside the hostname.",
    2,
  ));

  // 7. URL shortener - FIXED: not shortener = 0
  const shortener = SHORTENERS.has(lower);
  out.push(feat(
    "tiny_url", "URL shortener service", "address",
    shortener ? -1 : 0,
    shortener ? `${p.hostname} is a link-shortening service — a frequent disguise for phishing links.` : "Not a known shortener service.",
    3,
  ));

  // 8. Hyphen in domain - FIXED: no hyphen = 0
  const hasHyphen = wwwStripped.slice(0, wwwStripped.lastIndexOf(".")).includes("-");
  out.push(feat(
    "prefix_suffix", "Hyphenated domain", "address",
    hasHyphen ? -1 : 0,
    hasHyphen ? "Hyphens in the domain are a hallmark of look-alike domains (e.g. paypal-secure-login)." : "No hyphen in the domain.",
    2,
  ));

  // 9. Subdomain count
  const subdomains = wwwLabels.length;
  out.push(feat(
    "subdomain_count", "Subdomain count", "address",
    subdomains > 3 ? -1 : subdomains === 3 ? 0 : 1,
    `${wwwLabels.length} label${wwwLabels.length === 1 ? "" : "s"} in hostname${subdomains > 3 ? " — excessive subdomains obscure the real domain" : ""}.`,
    2,
  ));

  // 10. HTTPS in scheme - FIXED: HTTP = -1 (suspicious), not 0
  out.push(feat(
    "ssl_final_state", "HTTPS transport", "address",
    p.scheme === "https" ? 1 : -1,
    p.scheme === "https" ? "URL is served over HTTPS." : "Plain HTTP — no transport encryption (phishing sites often skip HTTPS).",
    1,
  ));

  // 11. Unusual port - FIXED: no port = 0
  const port = p.port;
  out.push(feat(
    "unusual_port", "Port in URL", "address",
    port && port !== "80" && port !== "443" ? -1 : 0,
    port && port !== "80" && port !== "443" ? `Non-standard port :${port} specified explicitly.` : port ? `Standard port :${port}.` : "No explicit port.",
    1,
  ));

  // 12. Abnormal URL - FIXED: no abnormal = 0
  const hostToken = withoutWww.replace(/\W/g, "");
  const abnormal = hostToken.length > 4 && p.path.toLowerCase().includes(hostToken);
  out.push(feat(
    "abnormal_url", "Hostname embedded in path", "address",
    abnormal ? -1 : 0,
    abnormal ? "The hostname appears inside the path — a strong sign of URL tampering." : "No abnormal hostname repetition.",
    1,
  ));

  // 13. Suspicious keywords - FIXED: no keywords = 0, AND exclude brand keywords on official domains
  const haystack = `${lower} ${p.path.toLowerCase()} ${p.search.toLowerCase()}`;
  const matchedBrand = BRANDS.find(
    (b) => b.official.includes(p.domain!) || p.domain === b.official[0],
  );
  const excludeKeywords = new Set<string>();
  if (matchedBrand) {
    excludeKeywords.add(matchedBrand.keyword);
    const kw = matchedBrand.keyword;
    if (kw === "paypal") {
      ["login", "signin", "sign-in", "verify", "verification", "secure", "account", "update", "confirm", "password", "credential", "webscr", "wallet"].forEach(e => excludeKeywords.add(e));
    } else if (kw === "google") {
      ["login", "signin", "secure", "account", "verify", "update", "confirm", "password"].forEach(e => excludeKeywords.add(e));
    } else if (kw === "microsoft") {
      ["login", "signin", "secure", "account", "verify", "update", "confirm", "password", "credential", "authenticate"].forEach(e => excludeKeywords.add(e));
    } else if (kw === "amazon") {
      ["login", "signin", "secure", "account", "verify", "update", "confirm", "password", "billing", "invoice"].forEach(e => excludeKeywords.add(e));
    } else if (kw === "facebook") {
      ["login", "signin", "sign-in", "secure", "account", "verify", "update", "confirm", "password", "credential"].forEach(e => excludeKeywords.add(e));
    } else if (kw === "github") {
      ["login", "signin", "secure", "account", "verify", "update", "confirm", "password"].forEach(e => excludeKeywords.add(e));
    } else if (kw === "netflix") {
      ["login", "signin", "secure", "account", "verify", "update", "confirm", "password"].forEach(e => excludeKeywords.add(e));
    } else if (kw === "apple" || kw === "appleid") {
      ["login", "signin", "secure", "account", "verify", "update", "confirm", "password"].forEach(e => excludeKeywords.add(e));
    } else if (kw === "chase" || kw === "citi" || kw === "wellsfargo") {
      ["login", "signin", "secure", "account", "verify", "update", "confirm", "password", "banking", "credential"].forEach(e => excludeKeywords.add(e));
    } else if (kw === "ebay") {
      ["login", "signin", "secure", "account", "verify", "update", "confirm", "password"].forEach(e => excludeKeywords.add(e));
    }
  }
  const keywordHits = SUSPICIOUS_KEYWORDS.filter(
    (k) => haystack.includes(k) && !excludeKeywords.has(k),
  );
  out.push(feat(
    "suspicious_keywords", "Suspicious keywords", "address",
    keywordHits.length > 0 ? -1 : 0,
    keywordHits.length > 0
      ? `Found: ${keywordHits.slice(0, 4).join(", ")}${keywordHits.length > 4 ? ` +${keywordHits.length - 4} more` : ""}.`
      : "No phishing bait keywords (verify, secure, login…) found.",
    3,
  ));

  // 14. Digits in domain
  const digitCount = (wwwStripped.match(/\d/g) ?? []).length;
  out.push(feat(
    "digits_in_domain", "Digits in domain", "address",
    digitCount > 3 ? -1 : digitCount > 0 ? 0 : 1,
    digitCount > 3 ? `${digitCount} digits in the hostname — digit-heavy names are typical of generated phishing domains.` : digitCount > 0 ? `${digitCount} digit${digitCount === 1 ? "" : "s"} in the hostname.` : "No digits in the hostname.",
    2,
  ));

  // 15. Brand impersonation - FIXED: no impersonation = 0
  let impersonated: string | null = null;
  let lookalike = false;
  // Catch digit-for-letter spoofs such as paypa1 or g00gle.
  const normalized = lower.replace(/1/g, "l").replace(/0/g, "o");
  // Short keywords ("ups", "citi") must be a whole word, not part of "startups".
  const mentions = (host: string, k: string) =>
    k.length <= 4 ? host.split(/[.-]/).includes(k) : host.includes(k);
  for (const b of BRANDS) {
    const exact = mentions(lower, b.keyword);
    if (!exact && !mentions(normalized, b.keyword)) continue;
    const isOfficial = b.official.some((d) => lower === d || lower.endsWith(`.${d}`));
    if (!isOfficial) {
      impersonated = `${b.brand} (official domain: ${b.official[0]})`;
      lookalike = !exact;
      break;
    }
  }
  out.push(feat(
    "brand_impersonation", "Brand impersonation", "address",
    impersonated ? -1 : 0,
    impersonated ? `The URL tries to imitate ${impersonated}.` : "No known brand being impersonated.",
    lookalike ? 4 : 2,
  ));

  // 16. Punycode/hex - FIXED: no encoding = 0
  const encoded = /xn--|%[0-9a-f]{2}|0x/i.test(lower);
  out.push(feat(
    "punycode_hex", "Encoded / punycode characters", "address",
    encoded ? -1 : 0,
    encoded ? "Hostname contains punycode or hex-encoded characters — often used to spoof familiar domains." : "No punycode or hex-encoded characters.",
    1,
  ));

  // 17. Obscure TLD - FIXED: not obscure = 0
  const obscure = OBSCURE_TLDS.has(tld);
  out.push(feat(
    "obscure_tld", "Top-level domain", "address",
    obscure ? -1 : 0,
    obscure ? `'.${tld}' is a free/abuse-prone TLD heavily used by phishing campaigns.` : `Standard '${tld}' TLD.`,
    2,
  ));

  return out;
}

function infer(features: Feature[]): InferenceResult {
  const evaluated = features.length;
  const flagged = features.filter((f) => f.value < 0).length;
  const risk = features.reduce((acc, f) => acc + (f.value < 0 ? f.weight : 0), 0);
  const threatScore = Math.round(100 * (1 - Math.exp(-risk / 8)));
  let verdict: InferenceResult["verdict"];
  if (threatScore >= 60) verdict = "malicious";
  else if (threatScore >= 30) verdict = "suspicious";
  else verdict = "safe";
  const signal = Math.abs(threatScore - 50) / 50;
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

// Domain feature extraction (simplified for clarity)
function extractDomainFeatures(info: DomainInfo): Feature[] {
  const out: Feature[] = [];
  // age_of_domain - FIXED: old domain = 0, young = -1
  if (info.rdapAgeDays !== null) {
    const young = info.rdapAgeDays < 365;
    out.push(feat(
      "age_of_domain", "Domain age (WHOIS)", "domain",
      young ? -1 : 0,
      young
        ? `Registered ${info.rdapRegisteredDate} — only ${info.rdapAgeDays} day${info.rdapAgeDays === 1 ? "" : "s"} old. Young domains are often used for phishing.`
        : `Domain registered ${info.rdapRegisteredDate} — ${info.rdapAgeDays} days old.`,
      3,
    ));
  } else {
    out.push(feat(
      "age_of_domain", "Domain age (WHOIS)", "domain",
      0,
      "Domain age unavailable (RDAP lookup failed or not exposed).",
      3,
    ));
  }
  // dns_record
  if (info.dnsExists !== null) {
    out.push(feat(
      "dns_record", "DNS resolution", "domain",
      info.dnsExists ? 1 : -1,
      info.dnsExists
        ? "Domain resolves to at least one A record."
        : "Domain does not resolve — dead or burner domains often host single-use phishing pages.",
      2,
    ));
  } else {
    out.push(feat(
      "dns_record", "DNS resolution", "domain",
      0,
      "DNS resolution unavailable.",
      2,
    ));
  }
  // tls_connection - FIXED: no TLS = -1
  out.push(feat(
    "tls_connection", "TLS connection", "domain",
    info.httpsOk && info.isHttps ? 1 : -1,
    info.httpsOk && info.isHttps
      ? "Live page fetched successfully over HTTPS with a valid TLS connection."
      : !info.isHttps
        ? "Page not reachable over HTTPS."
        : "TLS connection failed or page not reachable.",
    1,
  ));
  return out;
}

// Content feature extraction (regex checks on the fetched HTML)
function extractContentFeatures(
  html: string,
  url: string,
  bait: string | null,
): Feature[] {
  const out: Feature[] = [];
  const page = new URL(url);
  const siteOf = (host: string) => registrableDomain(host.toLowerCase());
  const isExternal = (link: string) => {
    try {
      const u = new URL(link, url);
      return u.protocol.startsWith("http") && siteOf(u.hostname) !== siteOf(page.hostname);
    } catch {
      return false;
    }
  };
  const tags = (name: string) => html.match(new RegExp(`<${name}\\b[^>]*>`, "gi")) ?? [];
  const attr = (tag: string, name: string) =>
    new RegExp(`\\s${name}\\s*=\\s*["']?([^"'\\s>]*)`, "i").exec(tag)?.[1] ?? "";
  const check = (key: string, name: string, bad: boolean, found: string, clean: string, weight: number) =>
    out.push(feat(key, name, "content", bad ? -1 : 0, bad ? found : clean, weight));

  const forms = tags("form");
  const actions = forms.map((t) => attr(t, "action"));
  const externalAction = actions.some((a) => a !== "" && isExternal(a));
  const hasPassword = tags("input").some((t) => attr(t, "type").toLowerCase() === "password");

  check("iframe", "Hidden iframes",
    tags("iframe").some((t) => /display\s*:\s*none|visibility\s*:\s*hidden|(width|height)\s*=\s*["']?0\b/i.test(t)),
    "Page contains a hidden iframe.", "No hidden iframes found.", 2);
  check("form_submitting_to_email", "Forms to email",
    actions.some((a) => a.toLowerCase().startsWith("mailto:")),
    "A form sends data to an email address.", "No forms submitting to email.", 3);
  check("password_field", "Password fields",
    hasPassword && (page.protocol === "http:" || externalAction),
    "Password is collected over HTTP or on a page that posts to another domain.", "No risky password field found.", 3);
  check("meta_refresh", "Meta refresh redirects",
    tags("meta").some((t) => attr(t, "http-equiv").toLowerCase() === "refresh" && /url\s*=/i.test(t)),
    "Page redirects using meta refresh.", "No meta refresh redirect found.", 2);
  check("disabled_right_click", "Right-click disabled",
    /oncontextmenu\s*=\s*["']?\s*return\s+false|event\.button\s*===?\s*2/i.test(html),
    "Page tries to disable right-click.", "No right-click blocking found.", 1);
  check("popup_scripts", "Popup scripts",
    /\b(window\.open|prompt)\s*\(/i.test(html),
    "Page script can open popups or prompts.", "No popup calls found.", 1);
  check("javascript_links", "JavaScript links",
    (html.match(/href\s*=\s*["']\s*javascript:/gi) ?? []).length >= 3,
    "Several links run JavaScript instead of opening a page.", "Few or no javascript: links.", 1);
  check("sfh_external", "External form actions",
    externalAction,
    "A form submits to a different domain.", "No form submits to another domain.", 2);
  check("favicon_external", "External favicon",
    tags("link").some((t) => /rel\s*=\s*["']?(shortcut )?icon/i.test(t) && isExternal(attr(t, "href"))),
    "Favicon is loaded from another domain.", "No external favicon found.", 1);

  if (bait) {
    const hits = SUSPICIOUS_KEYWORDS.filter((k) => bait.toLowerCase().includes(k));
    check("title_keywords", "Title bait phrases", hits.length > 0,
      `Title contains: ${hits.slice(0, 3).join(", ")}`, "No phishing bait phrases in page title.", 2);
  }
  return out;
}

export function titleBaitPhrases(title: string | null): string | null {
  return title;
}

export { parseTarget, extractLexicalFeatures, extractDomainFeatures, extractContentFeatures, infer, isIpLiteral, levelOf };