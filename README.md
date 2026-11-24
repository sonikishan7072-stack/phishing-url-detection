# 🛡️ PhishGuard — Real-Time Phishing URL Detection

The live demo companion to the **"Phishing URL Detection Using Machine Learning"**
academic project. Paste any URL and get an instant **Safe / Suspicious /
Malicious** verdict with a confidence score, an animated threat gauge, and a
full breakdown of the 30+ signals that influenced the decision.

> **Heads:** **Kishan Soni** & **Nitin Pathak** · **Team:** **Parth Singh**,
> **Priya Singh**, **Shivam Yadav** — a student project.
>
> **Scope:** single-URL scanning, shareable result links, session history,
> bulk CSV scanning, the analytics dashboard, the public REST API and the
> Chrome extension (Manifest V3).

---

## ✨ Features

- **One-URL scan** — paste any link, with or without the protocol
- **Verdict + confidence** — Safe / Suspicious / Malicious with a 0–100 threat
  score and confidence percentage
- **Animated threat gauge** — color-coded severity arc with spring-animated needle
- **Feature breakdown panel** — every evaluated signal, grouped into
  *Address bar & lexical*, *Domain & network* and *Page content (HTML/JS)*
- **Shareable result links** — copy a link to any scan (`/scan?id=…`)
- **Session history** — the last 20 scans for your browser session, clickable
  to revisit any result
- **JSON report download** — per-scan machine-readable report
- **Bulk scanner** — CSV upload or pasted list (up to 100 URLs), live progress,
  downloadable CSV + JSON reports (`/bulk`)
- **Analytics dashboard** — totals, safe/suspicious/malicious ratios, top
  flagged domains, confidence distribution and a 14-day timeline (`/analytics`)
- **Public REST API** — `POST /api/scan`, `POST /api/scan/bulk`, `GET /api/health`
- **Chrome extension (MV3)** — popup scanner, right-click context menu, and
  auto-warn banner on risky pages, all using the same API
- **Dark navy/cyan cybersecurity UI** — glassmorphism cards, binary-particle
  canvas background, radar-sweep loading animation, responsive to 375px

## 🔬 How the detection works

Every scan runs a 30-signal feature extractor modeled on the
[UCI Phishing Websites dataset](https://archive.ics.uci.edu/ml/datasets/phishing+websites)
(11,055 labeled URLs — the dataset used by the academic project):

| Category | Signals (examples) |
| --- | --- |
| **Address bar & lexical** (17) | raw IP host, `@` symbol, URL length/depth, hyphenated domain, subdomain count, `https` token in hostname, URL shorteners, digit-heavy names, brand impersonation, obscure TLDs, suspicious keywords |
| **Domain & network** (3) | WHOIS domain age (live via RDAP), DNS resolution (live via DNS-over-HTTPS), TLS connection validity |
| **Page content (HTML/JS)** (10) | hidden iframes, forms submitting to `mailto:`, meta-refresh redirects, disabled right-click, popup scripts, `javascript:` links, external form handlers, title bait phrases |

Signals vote with per-feature weights; the weighted ensemble maps onto a
**0–100 threat score** (0 = clean, 100 = malicious). **Confidence** reflects
both the margin from the decision boundary and how many of the 30 signals
could actually be evaluated (live lookups are fail-soft — the scan completes
even when RDAP/DNS/page fetch time out, capped at ~2s each).

> **Model honesty:** v1 ships a transparent, rule-based ensemble calibrated to
> the same 30-feature schema the academic project uses for XGBoost (~97.6%
> accuracy) with a Random Forest fallback. The inference function
> (`src/convex/features.ts` → `infer()`) is the single swap point where a
> trained `joblib`-exported model can be dropped in via a Convex action.

## 🏗️ Tech stack

- **Frontend:** React 19 + TypeScript + Vite, Tailwind CSS v4, shadcn/ui,
  Framer Motion
- **Backend / database:** Convex (actions run the extraction + live lookups;
  scan records persist in the `scans` table)
- **Live data sources (keyless):** RDAP bootstrap (`rdap.org`) for WHOIS age,
  Cloudflare DNS-over-HTTPS for resolution, direct page fetch for HTML signals
- **Typography:** Montserrat (headings) · Inter (body) · JetBrains Mono (URLs)

## 🚀 Getting started

```bash
bun install
bun convex dev --once      # codegen + push backend functions
bun run dev                # start the Vite dev server
```

Open the printed URL → paste a URL → **Scan URL**.

## 🗺️ Routing

| Route | Description |
| --- | --- |
| `/` | Landing page (hero scanner, how-it-works, signals, model, extension, team) |
| `/scan` | The scanner — input, radar loader, result + feature breakdown, session history |
| `/scan?url=...` | Pre-fills and auto-scans (used by the landing hero) |
| `/scan?id=...` | Shared-scan view opened from a copied share link |
| `/bulk` | Bulk scanner — CSV upload / pasted list, progress, CSV + JSON reports |
| `/analytics` | Analytics dashboard — totals, verdict ratios, top domains, confidence |
| `/auth` | Template sign-in (kept for later versions; not required) |

## 📦 Convex API surface

- **`scan.scanUrl`** *(action)* — `{ url, sessionId }` → verdict, threat score,
  confidence, latency, full feature array (persists the record)
- **`scan.getRecentScans`** *(query)* — `{ sessionId }` → last 20 scans
- **`scan.getScanById`** *(query)* — `{ id }` → a single scan (shareable links)
- **`scan.getAnalytics`** *(query)* — aggregated totals, verdicts, top flagged
  domains, confidence buckets and a 14-day timeline
- **`scan.saveScan`** *(mutation)* — internal persistence used by the action

### Public REST API (`src/convex/http.ts`, CORS enabled)

Shared by the web app and the Chrome extension:

- **`POST /api/scan`** — `{ url, sessionId? }` → `{ ok, scan }`
- **`POST /api/scan/bulk`** — `{ urls: string[], sessionId? }` → `{ ok, scanned, results }`
- **`GET /api/health`** — service probe

## 🎓 Viva / demo walkthrough

1. **Landing → scan:** on the hero, paste `https://www.google.com` → *Scan URL*.
   You land on `/scan` with the scan already running (radar sweep).
2. **Safe verdict:** expect a green **Safe** result, threat score near 0, high
   confidence. Open **Feature breakdown** → note most signals read
   *Legitimate*.
3. **Malicious example:** click the `paypal.com.verify-login.support-account.xyz`
   chip. Expect a red **Malicious** verdict — the breakdown shows *Brand
   impersonation*, *Hyphenated domain*, *Subdomain count*, *Suspicious
   keywords*, and (live) a *young domain age* if the registrar exposes it.
4. **Shortener example:** scan `bit.ly/3xPh1sh` → flagged for the shortener
   signal.
5. **History:** both results appear under **Recent scans**; click either to
   reopen its full report. Reload the page — history persists (localStorage
   session key).
6. **Download:** on any result, *Download JSON report* → open the file and
   point out the `threatScore`, `confidence`, and per-feature array.
7. **Explainability talking point:** *“The score is 58 because the domain was
   registered 40 days ago, uses an abuse-prone TLD, and impersonates a brand —
   you can see each vote in the panel.”*
8. **Fail-soft demo:** scan an offline/internal URL (`http://localhost:3000`)
   → the scan still returns a verdict, and the panel notes that page-content
   signals were skipped.

## 🗂️ Repository layout

```
src/
  convex/
    schema.ts      # scans table (+ auth tables)
    features.ts    # 30-signal extractor + inference engine
    scan.ts        # performScan pipeline, scanUrl, getRecentScans,
                   # getScanById (share links), getAnalytics
    http.ts        # public REST API (CORS) used by the Chrome extension
  pages/
    Landing.tsx    # marketing page + team credits
    Scan.tsx       # scanner, shared-scan view, session history
    BulkScan.tsx   # CSV / paste bulk scanner with reports
    Analytics.tsx  # Recharts analytics dashboard
  components/scan/
    BinaryField.tsx   # floating 0/1 canvas background
    RadarLoader.tsx   # radar-sweep loading state
    ThreatGauge.tsx   # animated 0–100 severity gauge
    FeatureBreakdown.tsx
    ScanResult.tsx    # verdict card, share link, JSON report
    HistoryList.tsx
  lib/             # session id, URL validation, CSV helpers, formatting
extension/         # Manifest V3 Chrome extension (vanilla JS)
scripts/           # make-icons.mjs (extension icon generator)
```

## 🧭 Roadmap

- **Trained model swap:** XGBoost / Random Forest artifact behind `infer()`
  (the single inference seam in `src/convex/features.ts`)
- Optional per-user accounts and private scan history
- Bulk result export to PDF for reports/viva submissions

## 👥 Team & credits

PhishGuard is built by a student team, led by two project heads:

**Heads of the project**

| | Name | Role |
| --- | --- | --- |
| **KS** | **Kishan Soni** | Project Head — ML pipeline, feature engineering, web app |
| **NP** | **Nitin Pathak** | Project Head — scanning experience, analytics, Chrome extension |

**Team members**

| | Name | Role |
| --- | --- | --- |
| **PS** | **Parth Singh** | Team member |
| **PS** | **Priya Singh** | Team member |
| **SY** | **Shivam Yadav** | Team member |

Built as the live demo companion to the **"Phishing URL Detection Using Machine
Learning"** academic project. All code, design and documentation by the team
above.

## ⚠️ Disclaimer

PhishGuard is an educational demo, not a substitute for enterprise-grade
threat protection. Scan history is anonymous and session-scoped.
