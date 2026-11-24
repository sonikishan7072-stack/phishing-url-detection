import { BinaryField } from "@/components/scan/BinaryField";
import { Logo } from "@/components/Logo";
import { validateUrlInput } from "@/lib/format";
import { motion } from "framer-motion";
import {
  ArrowRight,
  BrainCircuit,
  Bug,
  Globe,
  Fingerprint,
  Gauge,
  Layers,
  Link2,
  Loader2,
  Lock,
  MousePointerClick,
  Network,
  PanelsTopLeft,
  Radar,
  ScanLine,
  ShieldCheck,
  Sparkles,
  Terminal,
} from "lucide-react";
import { useState } from "react";
import { Link, useNavigate } from "react-router";

const STATS = [
  { value: "30+", label: "engineered signals" },
  { value: "3", label: "signal categories" },
  { value: "~2s", label: "per scan" },
  { value: "0", label: "sign-ups required" },
];

const STEPS = [
  {
    icon: Link2,
    title: "Paste a URL",
    text: "Drop any link — with or without the protocol. PhishGuard normalizes and validates it instantly.",
  },
  {
    icon: Layers,
    title: "Extract 30+ signals",
    text: "Address-bar traits, live WHOIS age via RDAP, DNS resolution, TLS checks, and a scan of the page markup.",
  },
  {
    icon: BrainCircuit,
    title: "Run inference",
    text: "A weighted ensemble calibrated on the UCI Phishing Websites feature schema turns every signal into a threat vote.",
  },
  {
    icon: Gauge,
    title: "Get the verdict",
    text: "A 0–100 threat score, confidence percentage, and a full feature breakdown explaining exactly why.",
  },
];

const HEADS = [
  {
    name: "Kishan Soni",
    initials: "KS",
    role: "Project Head",
    blurb: "Leads the project — ML pipeline, feature engineering and the PhishGuard web app.",
  },
  {
    name: "Nitin Pathak",
    initials: "NP",
    role: "Project Head",
    blurb: "Co-leads the project — scanning experience, analytics dashboard and the Chrome extension.",
  },
];

const TEAM_MEMBERS = [
  { name: "Parth Singh", initials: "PS" },
  { name: "Priya Singh", initials: "PS" },
  { name: "Shivam Yadav", initials: "SY" },
];

const SIGNALS = [
  {
    icon: Fingerprint,
    title: "Address bar & lexical",
    accent: "#00e5ff",
    text: "Raw IP hosts, '@' tricks, hyphens, subdomain floods, digit-heavy names, brand impersonation, obscure TLDs and more.",
    tags: ["IP host", "'@' redirect", "Hyphenated", "Brand spoof", "Shorteners"],
  },
  {
    icon: Network,
    title: "Domain & network",
    accent: "#00e676",
    text: "Live WHOIS domain age via the keyless RDAP bootstrap service, DNS resolution via DNS-over-HTTPS, and a real TLS connection.",
    tags: ["WHOIS age", "DNS", "TLS handshake"],
  },
  {
    icon: Bug,
    title: "Page content (HTML/JS)",
    accent: "#ffb74d",
    text: "Hidden iframes, forms that exfiltrate to email, meta-refresh redirects, disabled right-click, popup scripts and login bait.",
    tags: ["iframes", "mailto: forms", "meta refresh", "popups"],
  },
];

export default function Landing() {
  const navigate = useNavigate();
  const [url, setUrl] = useState("");
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  const goScan = (raw: string) => {
    const v = validateUrlInput(raw);
    if (!v.ok) {
      setError(v.error);
      return;
    }
    setBusy(true);
    navigate(`/scan?url=${encodeURIComponent(v.url)}`);
  };

  return (
    <div className="relative min-h-screen overflow-x-clip">
      <BinaryField className="pointer-events-none fixed inset-0 -z-10 h-full w-full opacity-40" />
      <div className="pointer-events-none fixed inset-0 -z-10 bg-[radial-gradient(80%_50%_at_50%_-10%,rgba(0,229,255,0.10),transparent_70%)]" />

      {/* Navbar */}
      <header className="sticky top-0 z-40 border-b border-white/5 bg-[#0a192f]/75 backdrop-blur-xl">
        <div className="mx-auto flex h-16 w-full max-w-6xl items-center justify-between px-4 sm:px-6">
          <div className="flex items-center gap-2.5">
            <Logo size={32} />
            <span className="font-heading text-lg font-bold tracking-tight text-foreground">
              PhishGuard
            </span>
          </div>
          <nav className="hidden items-center gap-1 md:flex">
            {[
              ["How it works", "#how"],
              ["Signals", "#signals"],
              ["Model", "#model"],
              ["Team", "#team"],
            ].map(([label, href]) => (
              <a
                key={href}
                href={href}
                className="rounded-lg px-3 py-1.5 text-sm text-muted-foreground transition-colors hover:bg-accent hover:text-foreground"
              >
                {label}
              </a>
            ))}
          </nav>
          <Link
            to="/scan"
            className="inline-flex items-center gap-2 rounded-lg border border-neon/40 bg-neon/10 px-4 py-1.5 text-sm font-semibold text-neon transition-all hover:bg-neon/20 hover:shadow-[0_0_20px_-6px_rgba(0,229,255,0.7)]"
          >
            <Radar className="size-4" />
            Launch scanner
          </Link>
        </div>
      </header>

      <main>
        {/* Hero */}
        <section className="relative mx-auto w-full max-w-6xl px-4 pb-20 pt-20 sm:px-6 sm:pt-28">
          <div className="mx-auto max-w-3xl text-center">
            <motion.div
              initial={{ opacity: 0, y: 14 }}
              animate={{ opacity: 1, y: 0 }}
              transition={{ duration: 0.5 }}
              className="mb-6 inline-flex items-center gap-2 rounded-full border border-neon/25 bg-neon/8 px-3.5 py-1.5 text-xs text-neon"
            >
              <Sparkles className="size-3.5" />
              Academic companion · UCI Phishing Websites dataset
            </motion.div>

            <motion.h1
              initial={{ opacity: 0, y: 18 }}
              animate={{ opacity: 1, y: 0 }}
              transition={{ duration: 0.55, delay: 0.08 }}
              className="font-heading text-4xl font-extrabold leading-[1.08] tracking-tight text-foreground sm:text-6xl"
            >
              Know before you{" "}
              <span className="text-gradient">click.</span>
            </motion.h1>

            <motion.p
              initial={{ opacity: 0, y: 18 }}
              animate={{ opacity: 1, y: 0 }}
              transition={{ duration: 0.55, delay: 0.16 }}
              className="mx-auto mt-5 max-w-xl text-base leading-relaxed text-muted-foreground sm:text-lg"
            >
              Paste any suspicious link and PhishGuard returns a Safe /
              Malicious verdict with a confidence score — backed by 30+
              engineered signals across the address bar, domain records, and
              live page content.
            </motion.p>

            {/* Scan bar */}
            <motion.form
              initial={{ opacity: 0, y: 18 }}
              animate={{ opacity: 1, y: 0 }}
              transition={{ duration: 0.55, delay: 0.24 }}
              onSubmit={(e) => {
                e.preventDefault();
                goScan(url);
              }}
              className="glass-card glow-cyan mx-auto mt-9 flex max-w-xl flex-col gap-2 rounded-2xl p-2.5 sm:flex-row"
            >
              <div className="relative min-w-0 flex-1">
                <Link2 className="pointer-events-none absolute left-3.5 top-1/2 size-4 -translate-y-1/2 text-muted-foreground" />
                <input
                  type="text"
                  value={url}
                  onChange={(e) => {
                    setUrl(e.target.value);
                    if (error) setError(null);
                  }}
                  placeholder="https://suspicious-link.example/login"
                  autoComplete="off"
                  spellCheck={false}
                  className="h-12 w-full rounded-xl border border-transparent bg-transparent pl-10 pr-3 font-mono text-sm text-foreground placeholder:text-muted-foreground/60 focus:outline-none focus-visible:border-neon/50"
                />
              </div>
              <button
                type="submit"
                disabled={busy}
                className="inline-flex h-12 shrink-0 items-center justify-center gap-2 rounded-xl bg-neon px-5 font-semibold text-[#052229] transition-all hover:bg-neon/85 disabled:opacity-60"
              >
                {busy ? (
                  <Loader2 className="size-4 animate-spin" />
                ) : (
                  <ScanLine className="size-4" />
                )}
                Scan URL
              </button>
            </motion.form>
            {error && (
              <p className="mt-2 text-xs text-red-400" role="alert">
                {error}
              </p>
            )}

            <motion.div
              initial={{ opacity: 0 }}
              animate={{ opacity: 1 }}
              transition={{ duration: 0.6, delay: 0.35 }}
              className="mt-4 flex flex-wrap items-center justify-center gap-1.5 text-[11px] text-muted-foreground"
            >
              <span className="mr-1">Try:</span>
              {[
                "google.com",
                "paypal.com.verify-login.support-account.xyz",
                "bit.ly/3xPh1sh",
              ].map((s) => (
                <button
                  key={s}
                  type="button"
                  onClick={() => {
                    setUrl(s);
                    setError(null);
                  }}
                  className="rounded-full border border-border bg-background/50 px-2.5 py-1 font-mono transition-colors hover:border-neon/40 hover:text-neon"
                >
                  {s}
                </button>
              ))}
            </motion.div>
          </div>

          {/* Stats */}
          <motion.div
            initial={{ opacity: 0, y: 20 }}
            animate={{ opacity: 1, y: 0 }}
            transition={{ duration: 0.6, delay: 0.45 }}
            className="mx-auto mt-16 grid max-w-3xl grid-cols-2 gap-3 sm:grid-cols-4"
          >
            {STATS.map((s) => (
              <div
                key={s.label}
                className="glass-card rounded-xl px-4 py-5 text-center"
              >
                <p className="font-heading text-2xl font-bold text-neon">
                  {s.value}
                </p>
                <p className="mt-1 text-[11px] uppercase tracking-wider text-muted-foreground">
                  {s.label}
                </p>
              </div>
            ))}
          </motion.div>
        </section>

        {/* How it works */}
        <section id="how" className="mx-auto w-full max-w-6xl scroll-mt-24 px-4 py-16 sm:px-6 sm:py-20">
          <div className="mx-auto max-w-2xl text-center">
            <p className="font-mono text-xs uppercase tracking-[0.25em] text-neon">
              How it works
            </p>
            <h2 className="mt-3 font-heading text-3xl font-bold tracking-tight text-foreground sm:text-4xl">
              From suspicious link to verdict in seconds
            </h2>
          </div>
          <div className="mt-12 grid gap-4 sm:grid-cols-2 lg:grid-cols-4">
            {STEPS.map((step, i) => (
              <motion.div
                key={step.title}
                initial={{ opacity: 0, y: 20 }}
                whileInView={{ opacity: 1, y: 0 }}
                viewport={{ once: true, margin: "-60px" }}
                transition={{ duration: 0.45, delay: i * 0.08 }}
                className="glass-card group relative rounded-2xl p-5 transition-colors hover:border-neon/30"
              >
                <span className="absolute right-4 top-4 font-mono text-xs text-muted-foreground/40">
                  0{i + 1}
                </span>
                <span className="flex size-10 items-center justify-center rounded-lg border border-neon/25 bg-neon/10 text-neon transition-transform group-hover:scale-110">
                  <step.icon className="size-5" />
                </span>
                <h3 className="mt-4 font-heading text-base font-semibold text-foreground">
                  {step.title}
                </h3>
                <p className="mt-2 text-[13px] leading-relaxed text-muted-foreground">
                  {step.text}
                </p>
              </motion.div>
            ))}
          </div>
        </section>

        {/* Signals */}
        <section id="signals" className="mx-auto w-full max-w-6xl scroll-mt-24 px-4 py-16 sm:px-6 sm:py-20">
          <div className="mx-auto max-w-2xl text-center">
            <p className="font-mono text-xs uppercase tracking-[0.25em] text-neon">
              The intelligence
            </p>
            <h2 className="mt-3 font-heading text-3xl font-bold tracking-tight text-foreground sm:text-4xl">
              30+ signals, three categories
            </h2>
            <p className="mt-4 text-sm leading-relaxed text-muted-foreground">
              Every URL is decomposed into engineered features modeled on the
              UCI Phishing Websites dataset — the same schema the academic
              project used to train its classifiers.
            </p>
          </div>
          <div className="mt-12 grid gap-4 md:grid-cols-3">
            {SIGNALS.map((s, i) => (
              <motion.div
                key={s.title}
                initial={{ opacity: 0, y: 20 }}
                whileInView={{ opacity: 1, y: 0 }}
                viewport={{ once: true, margin: "-60px" }}
                transition={{ duration: 0.45, delay: i * 0.08 }}
                className="glass-card rounded-2xl p-6"
                style={{
                  borderColor: `${s.accent}2e`,
                  boxShadow: `0 24px 60px -30px ${s.accent}30`,
                }}
              >
                <span
                  className="flex size-11 items-center justify-center rounded-xl border"
                  style={{
                    color: s.accent,
                    borderColor: `${s.accent}40`,
                    background: `${s.accent}10`,
                  }}
                >
                  <s.icon className="size-5" />
                </span>
                <h3 className="mt-4 font-heading text-lg font-semibold text-foreground">
                  {s.title}
                </h3>
                <p className="mt-2 text-[13px] leading-relaxed text-muted-foreground">
                  {s.text}
                </p>
                <div className="mt-4 flex flex-wrap gap-1.5">
                  {s.tags.map((t) => (
                    <span
                      key={t}
                      className="rounded-full border border-border bg-background/50 px-2 py-0.5 font-mono text-[10px] text-muted-foreground"
                    >
                      {t}
                    </span>
                  ))}
                </div>
              </motion.div>
            ))}
          </div>
        </section>

        {/* Model band */}
        <section id="model" className="mx-auto w-full max-w-6xl scroll-mt-24 px-4 py-16 sm:px-6 sm:py-20">
          <div className="glass-card grid-lines overflow-hidden rounded-3xl">
            <div className="grid gap-10 p-6 sm:p-10 lg:grid-cols-[1.2fr_1fr] lg:items-center">
              <div>
                <p className="font-mono text-xs uppercase tracking-[0.25em] text-neon">
                  The model
                </p>
                <h2 className="mt-3 font-heading text-3xl font-bold tracking-tight text-foreground">
                  Trained on the UCI dataset, engineered for the live web
                </h2>
                <p className="mt-4 text-sm leading-relaxed text-muted-foreground">
                  The academic project trains XGBoost (with a Random Forest
                  fallback) on 11,055 labeled URLs — reaching{" "}
                  <span className="text-foreground">≈97.6% accuracy</span>.
                  PhishGuard v1 ships a transparent, rule-based ensemble
                  calibrated to that exact 30-feature schema, so every verdict
                  can be explained signal-by-signal. A trained model artifact
                  plugs into the same inference interface.
                </p>
                <div className="mt-6 flex flex-wrap gap-2">
                  {[
                    ["97.6%", "target class accuracy"],
                    ["11,055", "labeled URLs"],
                    ["XGBoost", "primary classifier"],
                    ["RF fallback", "resilience"],
                  ].map(([v, l]) => (
                    <div
                      key={l}
                      className="rounded-xl border border-white/8 bg-background/50 px-3.5 py-2.5"
                    >
                      <p className="font-heading text-base font-bold text-neon">
                        {v}
                      </p>
                      <p className="text-[10px] uppercase tracking-wider text-muted-foreground">
                        {l}
                      </p>
                    </div>
                  ))}
                </div>
              </div>

              <div className="space-y-3">
                {[
                  {
                    icon: Terminal,
                    title: "Live lookups, fail-soft",
                    text: "WHOIS age (RDAP), DNS (DoH) and page inspection run with strict timeouts — the scan still completes if a lookup fails.",
                  },
                  {
                    icon: ShieldCheck,
                    title: "Explainable verdicts",
                    text: "Every scan ships with the full signal breakdown, so you can see exactly which features flagged a URL.",
                  },
                  {
                    icon: Lock,
                    title: "Private by default",
                    text: "No sign-up. Scan history is scoped to your browser session and never shared.",
                  },
                ].map((item) => (
                  <div
                    key={item.title}
                    className="flex items-start gap-3 rounded-xl border border-white/8 bg-background/50 p-4"
                  >
                    <span className="flex size-9 shrink-0 items-center justify-center rounded-lg border border-neon/25 bg-neon/10 text-neon">
                      <item.icon className="size-4" />
                    </span>
                    <div>
                      <p className="text-sm font-semibold text-foreground">
                        {item.title}
                      </p>
                      <p className="mt-1 text-xs leading-relaxed text-muted-foreground">
                        {item.text}
                      </p>
                    </div>
                  </div>
                ))}
              </div>
            </div>
          </div>
        </section>

        {/* Chrome extension */}
        <section
          id="extension"
          className="mx-auto w-full max-w-6xl scroll-mt-24 px-4 py-16 sm:px-6 sm:py-20"
        >
          <div className="glass-card grid-lines overflow-hidden rounded-3xl">
            <div className="grid gap-10 p-6 sm:p-10 lg:grid-cols-[1fr_1.2fr] lg:items-center">
              <div>
                <p className="font-mono text-xs uppercase tracking-[0.25em] text-neon">
                  Chrome extension · Manifest V3
                </p>
                <h2 className="mt-3 font-heading text-3xl font-bold tracking-tight text-foreground">
                  Take PhishGuard with you
                </h2>
                <p className="mt-4 text-sm leading-relaxed text-muted-foreground">
                  A lightweight, zero-dependency extension ships in the{" "}
                  <span className="font-mono text-[13px] text-neon">extension/</span>{" "}
                  folder of this repo — vanilla JS, no build step. It calls the
                  same <span className="font-mono text-[13px]">POST /api/scan</span>{" "}
                  endpoint as the web app, so the verdicts match exactly.
                </p>
                <div className="mt-6 flex flex-wrap items-center gap-2">
                  {[
                    "chrome://extensions",
                    "Enable Developer mode",
                    "Load unpacked → extension/",
                  ].map((s) => (
                    <span
                      key={s}
                      className="rounded-full border border-neon/25 bg-neon/8 px-3 py-1.5 font-mono text-[11px] text-neon"
                    >
                      {s}
                    </span>
                  ))}
                </div>
              </div>

              <div className="grid gap-3 sm:grid-cols-3">
                {[
                  {
                    icon: PanelsTopLeft,
                    title: "Popup scanner",
                    text: "Pin the icon, paste any link, get an instant verdict with score and confidence.",
                  },
                  {
                    icon: MousePointerClick,
                    title: "Right-click any link",
                    text: "“Scan this link with PhishGuard” on the context menu — notifications show the result.",
                  },
                  {
                    icon: Globe,
                    title: "Auto-warn on risky pages",
                    text: "Pages you open get scanned automatically; a red banner appears if it looks like a phish.",
                  },
                ].map((item) => (
                  <div
                    key={item.title}
                    className="rounded-xl border border-white/8 bg-background/50 p-4 transition-colors hover:border-neon/30"
                  >
                    <span className="flex size-9 items-center justify-center rounded-lg border border-neon/25 bg-neon/10 text-neon">
                      <item.icon className="size-4" />
                    </span>
                    <p className="mt-3 text-sm font-semibold text-foreground">
                      {item.title}
                    </p>
                    <p className="mt-1.5 text-xs leading-relaxed text-muted-foreground">
                      {item.text}
                    </p>
                  </div>
                ))}
              </div>
            </div>
          </div>
        </section>

        {/* Team / credits */}
        <section
          id="team"
          className="mx-auto w-full max-w-6xl scroll-mt-24 px-4 py-16 sm:px-6 sm:py-20"
        >
          <div className="mx-auto max-w-2xl text-center">
            <p className="font-mono text-xs uppercase tracking-[0.25em] text-neon">
              The team
            </p>
            <h2 className="mt-3 font-heading text-3xl font-bold tracking-tight text-foreground sm:text-4xl">
              Built by students, for the web
            </h2>
            <p className="mt-4 text-sm leading-relaxed text-muted-foreground">
              PhishGuard is a student-built project — every signal, every scan,
              and every pixel was designed and developed by this team as the
              live demo companion to our academic project on phishing URL
              detection with machine learning.
            </p>
          </div>

          <p className="mt-12 text-center font-mono text-[10px] uppercase tracking-[0.25em] text-muted-foreground">
            Heads of the project
          </p>

          <div className="mx-auto mt-4 grid max-w-3xl gap-4 sm:grid-cols-2">
            {HEADS.map((member, i) => (
              <motion.div
                key={member.name}
                initial={{ opacity: 0, y: 20 }}
                whileInView={{ opacity: 1, y: 0 }}
                viewport={{ once: true, margin: "-60px" }}
                transition={{ duration: 0.45, delay: i * 0.1 }}
                className="glass-card flex items-start gap-4 rounded-2xl p-6 transition-colors hover:border-neon/30"
              >
                <span className="flex size-14 shrink-0 items-center justify-center rounded-xl border border-neon/30 bg-gradient-to-br from-[#12304f] to-[#0a192f] font-heading text-lg font-bold text-neon shadow-[0_0_20px_-6px_rgba(0,229,255,0.6)]">
                  {member.initials}
                </span>
                <div className="min-w-0">
                  <p className="font-heading text-base font-semibold text-foreground">
                    {member.name}
                  </p>
                  <p className="mt-0.5 text-[11px] uppercase tracking-wider text-neon">
                    {member.role}
                  </p>
                  <p className="mt-2 text-xs leading-relaxed text-muted-foreground">
                    {member.blurb}
                  </p>
                </div>
              </motion.div>
            ))}
          </div>

          <div className="mx-auto mt-10 max-w-3xl">
            <p className="text-center font-mono text-[10px] uppercase tracking-[0.25em] text-muted-foreground">
              Team members
            </p>
            <div className="mt-4 grid gap-3 sm:grid-cols-3">
              {TEAM_MEMBERS.map((member, i) => (
                <motion.div
                  key={member.name}
                  initial={{ opacity: 0, y: 16 }}
                  whileInView={{ opacity: 1, y: 0 }}
                  viewport={{ once: true, margin: "-40px" }}
                  transition={{ duration: 0.4, delay: i * 0.08 }}
                  className="glass-card flex items-center gap-3 rounded-xl px-4 py-4 transition-colors hover:border-neon/30"
                >
                  <span className="flex size-10 shrink-0 items-center justify-center rounded-lg border border-white/10 bg-background/60 font-heading text-sm font-bold text-foreground/90">
                    {member.initials}
                  </span>
                  <div className="min-w-0">
                    <p className="truncate font-heading text-sm font-semibold text-foreground">
                      {member.name}
                    </p>
                    <p className="text-[10px] uppercase tracking-wider text-muted-foreground">
                      Team member
                    </p>
                  </div>
                </motion.div>
              ))}
            </div>
          </div>

          <p className="mx-auto mt-8 max-w-2xl text-center font-mono text-[11px] leading-relaxed text-muted-foreground">
            Heads · Kishan Soni &amp; Nitin Pathak · Team · Parth Singh,
            Priya Singh &amp; Shivam Yadav · academic project on phishing URL
            detection using machine learning
          </p>
        </section>

        {/* CTA */}
        <section className="mx-auto w-full max-w-6xl px-4 pb-24 pt-4 sm:px-6">
          <div className="glass-card glow-cyan relative overflow-hidden rounded-3xl px-6 py-14 text-center sm:px-12">
            <div className="pointer-events-none absolute inset-0 bg-[radial-gradient(60%_80%_at_50%_0%,rgba(0,229,255,0.12),transparent_70%)]" />
            <ShieldCheck className="mx-auto size-10 text-neon" />
            <h2 className="mt-4 font-heading text-3xl font-bold tracking-tight text-foreground sm:text-4xl">
              Verify a link before you open it
            </h2>
            <p className="mx-auto mt-3 max-w-md text-sm leading-relaxed text-muted-foreground">
              Free, instant, and explainable. No account, no install — just
              paste and scan.
            </p>
            <Link
              to="/scan"
              className="mt-7 inline-flex items-center gap-2 rounded-xl bg-neon px-6 py-3 font-semibold text-[#052229] transition-all hover:bg-neon/85 hover:shadow-[0_0_30px_-6px_rgba(0,229,255,0.8)]"
            >
              Open the scanner
              <ArrowRight className="size-4" />
            </Link>
          </div>
        </section>
      </main>

      {/* Footer */}
      <footer className="border-t border-white/5">
        <div className="mx-auto flex w-full max-w-6xl flex-col items-center justify-between gap-4 px-4 py-8 sm:flex-row sm:px-6">
          <div className="flex items-center gap-2.5">
            <Logo size={26} />
            <div>
              <p className="font-heading text-sm font-bold text-foreground">
                PhishGuard
              </p>
              <p className="font-mono text-[10px] text-muted-foreground">
                phishing URL detection · academic demo
              </p>
              <p className="mt-1 font-mono text-[10px] text-neon/90">
                Heads: Kishan Soni &amp; Nitin Pathak
              </p>
              <p className="font-mono text-[10px] text-muted-foreground">
                Team: Parth Singh, Priya Singh, Shivam Yadav
              </p>
            </div>
          </div>
          <div className="flex flex-wrap items-center justify-center gap-4 text-xs text-muted-foreground">
            <a href="#how" className="transition-colors hover:text-neon">
              How it works
            </a>
            <a href="#signals" className="transition-colors hover:text-neon">
              Signals
            </a>
            <a href="#model" className="transition-colors hover:text-neon">
              Model
            </a>
            <a href="#extension" className="transition-colors hover:text-neon">
              Extension
            </a>
            <a href="#team" className="transition-colors hover:text-neon">
              Team
            </a>
            <Link to="/bulk" className="transition-colors hover:text-neon">
              Bulk scan
            </Link>
            <Link to="/analytics" className="transition-colors hover:text-neon">
              Analytics
            </Link>
          </div>
          <p className="max-w-xs text-center font-mono text-[10px] leading-relaxed text-muted-foreground/70 sm:text-right">
            Educational tool — not a substitute for enterprise-grade threat
            protection. Built as the live companion to the Phishing URL
            Detection ML project.
          </p>
        </div>
      </footer>
    </div>
  );
}
