import { api } from "@/convex/_generated/api";
import type { ScanRecord } from "@/convex/scan";
import { BinaryField } from "@/components/scan/BinaryField";
import { VerdictBadge } from "@/components/scan/verdict";
import { Logo } from "@/components/Logo";
import { buildCsv, downloadText, parseCsv } from "@/lib/csv";
import { downloadJson, validateUrlInput } from "@/lib/format";
import { getSessionId } from "@/lib/session";
import { useAction } from "convex/react";
import { motion } from "framer-motion";
import {
  BarChart3,
  CheckCircle2,
  ClipboardList,
  ClipboardPaste,
  Download,
  FileSpreadsheet,
  Layers,
  Loader2,
  Play,
  Radar,
  ScanLine,
  Trash2,
  TriangleAlert,
  UploadCloud,
  XCircle,
} from "lucide-react";
import { useCallback, useMemo, useRef, useState } from "react";
import { Link } from "react-router";
import { toast } from "sonner";

const MAX_URLS = 100;
const CONCURRENCY = 4;

type BulkRow =
  | { status: "pending"; url: string }
  | { status: "scanning"; url: string }
  | { status: "done"; url: string; scan: ScanRecord }
  | { status: "error"; url: string; error: string };

type InputMode = "upload" | "paste";

const HEADER_WORDS = new Set([
  "url",
  "urls",
  "link",
  "links",
  "website",
  "domain",
  "address",
]);

export default function BulkScan() {
  const sessionId = useMemo(() => getSessionId(), []);
  const scan = useAction(api.scan.scanUrl);

  const [mode, setMode] = useState<InputMode>("upload");
  const [pasteText, setPasteText] = useState("");
  const [fileName, setFileName] = useState<string | null>(null);
  const [rows, setRows] = useState<BulkRow[]>([]);
  const [busy, setBusy] = useState(false);
  const [dragging, setDragging] = useState(false);
  const fileRef = useRef<HTMLInputElement>(null);

  const done = rows.filter((r) => r.status === "done").length;
  const failed = rows.filter((r) => r.status === "error").length;
  const scanned = done + failed;
  const invalid = useMemo(
    () => rows.filter((r) => r.status === "error" && r.error.startsWith("Invalid")),
    [rows],
  );

  const loadUrls = useCallback((text: string, name?: string) => {
    const parsed = parseCsv(text);
    if (parsed.length === 0) {
      toast.error("No URLs found in the input.");
      return;
    }
    let start = 0;
    const first = parsed[0][0]?.trim().toLowerCase() ?? "";
    if (HEADER_WORDS.has(first)) start = 1;

    const candidates = parsed
      .slice(start)
      .map((row) => row[0]?.trim())
      .filter((c): c is string => Boolean(c));

    if (candidates.length === 0) {
      toast.error("No URLs found — make sure each row starts with a URL.");
      return;
    }
    if (candidates.length > MAX_URLS) {
      toast.warning(
        `Input has ${candidates.length} URLs — only the first ${MAX_URLS} will be scanned.`,
      );
    }
    const next: BulkRow[] = candidates.slice(0, MAX_URLS).map((url) => {
      const v = validateUrlInput(url);
      return v.ok
        ? { status: "pending" as const, url: v.url }
        : { status: "error" as const, url: url.trim(), error: v.error };
    });
    setRows(next);
    setFileName(name ?? null);
  }, []);

  const handleFile = useCallback(
    (file: File | undefined | null) => {
      if (!file) return;
      const reader = new FileReader();
      reader.onload = () => loadUrls(String(reader.result ?? ""), file.name);
      reader.onerror = () => toast.error("Could not read that file.");
      reader.readAsText(file);
    },
    [loadUrls],
  );

  const startScan = useCallback(async () => {
    if (busy) return;
    const queue = rows.map((r, i) => ({ i, url: r.url }));
    if (queue.length === 0) return;
    setBusy(true);
    setRows((prev) =>
      prev.map((r) =>
        r.status === "pending" ? { status: "scanning", url: r.url } : r,
      ),
    );

    let cursor = 0;
    const worker = async () => {
      while (cursor < queue.length) {
        const { i, url } = queue[cursor++];
        try {
          const res = await scan({ url, sessionId });
          if (res.ok) {
            setRows((prev) =>
              prev.map((r, idx) =>
                idx === i ? { status: "done", url: res.scan.url, scan: res.scan } : r,
              ),
            );
          } else {
            setRows((prev) =>
              prev.map((r, idx) =>
                idx === i ? { status: "error", url, error: res.error } : r,
              ),
            );
          }
        } catch (e) {
          setRows((prev) =>
            prev.map((r, idx) =>
              idx === i
                ? {
                    status: "error",
                    url,
                    error: e instanceof Error ? e.message : "Scan failed.",
                  }
                : r,
            ),
          );
        }
      }
    };
    await Promise.all(
      Array.from({ length: Math.min(CONCURRENCY, queue.length) }, () => worker()),
    );
    setBusy(false);
  }, [busy, rows, scan, sessionId]);

  const reset = useCallback(() => {
    setRows([]);
    setFileName(null);
    setPasteText("");
    if (fileRef.current) fileRef.current.value = "";
  }, []);

  const downloadCsv = () => {
    const header = [
      "url",
      "hostname",
      "verdict",
      "threat_score",
      "confidence",
      "flagged_signals",
      "evaluated_signals",
      "latency_ms",
      "model",
    ];
    const body = rows
      .filter((r): r is Extract<BulkRow, { status: "done" }> => r.status === "done")
      .map((r) => [
        r.scan.url,
        r.scan.hostname,
        r.scan.verdict,
        r.scan.threatScore,
        r.scan.confidence,
        r.scan.flagged,
        r.scan.evaluated,
        r.scan.latencyMs,
        r.scan.model,
      ]);
    const text = buildCsv([header, ...body]);
    downloadText(
      `phishguard-bulk-${new Date().toISOString().slice(0, 10)}.csv`,
      text,
      "text/csv",
    );
    toast.success("CSV report downloaded.");
  };

  const downloadJsonReport = () => {
    const results = rows.map((r) => {
      if (r.status === "done") {
        return {
          url: r.scan.url,
          hostname: r.scan.hostname,
          verdict: r.scan.verdict,
          threatScore: r.scan.threatScore,
          confidence: r.scan.confidence,
          model: r.scan.model,
          latencyMs: r.scan.latencyMs,
          flagged: r.scan.flagged,
          evaluated: r.scan.evaluated,
          features: r.scan.features.map((f) => ({
            signal: f.key,
            level: f.level,
            detail: f.detail,
          })),
        };
      }
      if (r.status === "error") {
        return { url: r.url, status: "error", error: r.error };
      }
      return { url: r.url, status: r.status };
    });
    downloadJson(
      `phishguard-bulk-${new Date().toISOString().slice(0, 10)}.json`,
      {
        generatedAt: new Date().toISOString(),
        totals: { scanned: done, failed },
        results,
      },
    );
    toast.success("JSON report downloaded.");
  };

  const progressPct =
    rows.length > 0 ? Math.round((scanned / rows.length) * 100) : 0;

  return (
    <div className="relative min-h-screen">
      <BinaryField className="pointer-events-none fixed inset-0 -z-10 h-full w-full opacity-30" />

      <header className="sticky top-0 z-40 border-b border-white/5 bg-[#0a192f]/75 backdrop-blur-xl">
        <div className="mx-auto flex h-16 w-full max-w-6xl items-center justify-between px-4 sm:px-6">
          <Link to="/" className="flex items-center gap-2.5">
            <Logo size={32} />
            <span className="font-heading text-lg font-bold tracking-tight text-foreground">
              PhishGuard
            </span>
          </Link>
          <nav className="flex items-center gap-1.5">
            <Link
              to="/"
              className="rounded-lg px-3 py-1.5 text-sm text-muted-foreground transition-colors hover:bg-accent hover:text-foreground"
            >
              Home
            </Link>
            <Link
              to="/scan"
              className="inline-flex items-center gap-1.5 rounded-lg px-3 py-1.5 text-sm text-muted-foreground transition-colors hover:bg-accent hover:text-foreground"
            >
              <Radar className="size-3.5" />
              Scanner
            </Link>
            <Link
              to="/analytics"
              className="inline-flex items-center gap-1.5 rounded-lg px-3 py-1.5 text-sm text-muted-foreground transition-colors hover:bg-accent hover:text-foreground"
            >
              <BarChart3 className="size-3.5" />
              Analytics
            </Link>
            <span className="rounded-lg bg-neon/10 px-3 py-1.5 text-sm font-medium text-neon">
              Bulk
            </span>
          </nav>
        </div>
      </header>

      <main className="mx-auto w-full max-w-6xl px-4 pb-20 pt-8 sm:px-6">
        <div className="mb-6">
          <h1 className="font-heading text-2xl font-bold tracking-tight text-foreground">
            Bulk URL Scanner
          </h1>
          <p className="mt-1 text-sm text-muted-foreground">
            Upload a CSV of URLs (or paste a list) and scan them all — then
            download the results as CSV or JSON.
          </p>
        </div>

        <div className="grid items-start gap-6 lg:grid-cols-[minmax(0,1fr)_320px]">
          <div className="min-w-0 space-y-5">
            {/* Input card */}
            <section className="glass-card rounded-2xl p-5 sm:p-6">
              <div className="mb-4 flex items-center gap-2">
                <div className="flex rounded-lg border border-border bg-background/60 p-0.5">
                  {(
                    [
                      ["upload", "Upload CSV", UploadCloud],
                      ["paste", "Paste list", ClipboardList],
                    ] as const
                  ).map(([key, label, Icon]) => (
                    <button
                      key={key}
                      type="button"
                      onClick={() => setMode(key)}
                      className={`inline-flex items-center gap-1.5 rounded-md px-3 py-1.5 text-xs font-medium transition-colors ${
                        mode === key
                          ? "bg-neon/15 text-neon"
                          : "text-muted-foreground hover:text-foreground"
                      }`}
                    >
                      <Icon className="size-3.5" />
                      {label}
                    </button>
                  ))}
                </div>
                <span className="ml-auto font-mono text-[10px] text-muted-foreground">
                  max {MAX_URLS} URLs · first column only
                </span>
              </div>

              {mode === "upload" ? (
                <div
                  role="button"
                  tabIndex={0}
                  onClick={() => fileRef.current?.click()}
                  onKeyDown={(e) => {
                    if (e.key === "Enter" || e.key === " ") fileRef.current?.click();
                  }}
                  onDragOver={(e) => {
                    e.preventDefault();
                    setDragging(true);
                  }}
                  onDragLeave={() => setDragging(false)}
                  onDrop={(e) => {
                    e.preventDefault();
                    setDragging(false);
                    handleFile(e.dataTransfer.files?.[0]);
                  }}
                  className={`flex cursor-pointer flex-col items-center justify-center gap-3 rounded-xl border-2 border-dashed px-6 py-10 text-center transition-colors ${
                    dragging
                      ? "border-neon/60 bg-neon/5"
                      : "border-border hover:border-neon/40 hover:bg-background/40"
                  }`}
                >
                  <span className="flex size-12 items-center justify-center rounded-xl border border-neon/25 bg-neon/10 text-neon">
                    <FileSpreadsheet className="size-6" />
                  </span>
                  <div>
                    <p className="text-sm font-medium text-foreground">
                      {fileName ?? "Drop a CSV here, or click to browse"}
                    </p>
                    <p className="mt-1 font-mono text-[11px] text-muted-foreground">
                      .csv or .txt · one URL per row · a “url” header row is
                      auto-skipped
                    </p>
                  </div>
                  <input
                    ref={fileRef}
                    type="file"
                    accept=".csv,.txt,text/csv,text/plain"
                    className="hidden"
                    onChange={(e) => handleFile(e.target.files?.[0])}
                  />
                </div>
              ) : (
                <div className="space-y-2.5">
                  <textarea
                    value={pasteText}
                    onChange={(e) => setPasteText(e.target.value)}
                    placeholder={"https://example.com/login\nhttp://free.xyz/verify\nhttps://bit.ly/3xPh1sh"}
                    spellCheck={false}
                    rows={6}
                    className="w-full resize-y rounded-xl border border-border/70 bg-background/60 px-3.5 py-3 font-mono text-sm text-foreground placeholder:text-muted-foreground/50 focus:border-neon/60 focus:outline-none focus:ring-2 focus:ring-neon/20"
                  />
                  <button
                    type="button"
                    onClick={() => loadUrls(pasteText)}
                    className="inline-flex items-center gap-2 rounded-lg border border-neon/40 bg-neon/10 px-3.5 py-2 text-sm font-medium text-neon transition-all hover:bg-neon/20"
                  >
                    <ClipboardPaste className="size-4" />
                    Load URLs
                  </button>
                </div>
              )}

              {rows.length > 0 && (
                <div className="mt-4 flex flex-wrap items-center gap-3 border-t border-white/5 pt-4">
                  <span className="font-mono text-xs text-muted-foreground">
                    <span className="font-semibold text-neon">{rows.length}</span>{" "}
                    URLs loaded
                  </span>
                  {invalid.length > 0 && (
                    <span className="inline-flex items-center gap-1.5 font-mono text-xs text-warning">
                      <TriangleAlert className="size-3.5" />
                      {invalid.length} invalid skipped
                    </span>
                  )}
                  <div className="ml-auto flex items-center gap-2">
                    <button
                      type="button"
                      onClick={reset}
                      disabled={busy}
                      className="inline-flex items-center gap-1.5 rounded-lg border border-border bg-background/60 px-3 py-2 text-xs font-medium text-muted-foreground transition-colors hover:bg-accent hover:text-foreground disabled:opacity-50"
                    >
                      <Trash2 className="size-3.5" />
                      Clear
                    </button>
                    <button
                      type="button"
                      onClick={() => void startScan()}
                      disabled={busy || rows.every((r) => r.status === "done" || r.status === "error")}
                      className="inline-flex items-center gap-2 rounded-lg bg-neon px-4 py-2 text-sm font-semibold text-[#052229] transition-all hover:bg-neon/85 disabled:opacity-50"
                    >
                      {busy ? (
                        <Loader2 className="size-4 animate-spin" />
                      ) : (
                        <Play className="size-4" />
                      )}
                      {busy ? `Scanning ${scanned}/${rows.length}…` : "Start scan"}
                    </button>
                  </div>
                </div>
              )}
            </section>

            {/* Progress */}
            {busy && (
              <section className="glass-card rounded-2xl p-5">
                <div className="mb-2 flex items-center justify-between gap-3">
                  <p className="font-mono text-xs text-muted-foreground">
                    Scanning{" "}
                    <span className="font-semibold text-neon">{scanned}</span> of{" "}
                    {rows.length} URLs
                  </p>
                  <span className="font-mono text-xs font-semibold text-neon">
                    {progressPct}%
                  </span>
                </div>
                <div className="h-2 overflow-hidden rounded-full bg-background">
                  <motion.div
                    className="h-full rounded-full bg-gradient-to-r from-neon to-[#4facfe]"
                    animate={{ width: `${progressPct}%` }}
                    transition={{ duration: 0.3 }}
                  />
                </div>
              </section>
            )}

            {/* Results */}
            {rows.length > 0 && (
              <motion.section
                initial={{ opacity: 0, y: 12 }}
                animate={{ opacity: 1, y: 0 }}
                transition={{ duration: 0.35 }}
                className="glass-card rounded-2xl"
              >
                <header className="flex flex-wrap items-center justify-between gap-3 border-b border-white/5 px-5 py-4 sm:px-6">
                  <div className="flex flex-wrap items-center gap-2">
                    <h3 className="font-heading text-base font-semibold text-foreground">
                      Results
                    </h3>
                    <span className="rounded-full border border-safe/30 bg-safe/10 px-2 py-0.5 font-mono text-[10px] font-semibold text-safe">
                      {done} safe
                    </span>
                    <span className="rounded-full border border-warning/30 bg-warning/10 px-2 py-0.5 font-mono text-[10px] font-semibold text-warning">
                      {rows.filter((r) => r.status === "done" && r.scan.verdict === "suspicious").length} suspicious
                    </span>
                    <span className="rounded-full border border-red-400/30 bg-red-400/10 px-2 py-0.5 font-mono text-[10px] font-semibold text-red-400">
                      {rows.filter((r) => r.status === "done" && r.scan.verdict === "malicious").length} malicious
                    </span>
                    {failed > 0 && (
                      <span className="rounded-full border border-border bg-background/60 px-2 py-0.5 font-mono text-[10px] text-muted-foreground">
                        {failed} failed
                      </span>
                    )}
                  </div>
                  {done > 0 && (
                    <div className="flex items-center gap-2">
                      <button
                        type="button"
                        onClick={downloadCsv}
                        className="inline-flex items-center gap-1.5 rounded-lg border border-neon/40 bg-neon/10 px-3 py-1.5 text-xs font-medium text-neon transition-all hover:bg-neon/20"
                      >
                        <Download className="size-3.5" />
                        CSV
                      </button>
                      <button
                        type="button"
                        onClick={downloadJsonReport}
                        className="inline-flex items-center gap-1.5 rounded-lg border border-neon/40 bg-neon/10 px-3 py-1.5 text-xs font-medium text-neon transition-all hover:bg-neon/20"
                      >
                        <Download className="size-3.5" />
                        JSON
                      </button>
                    </div>
                  )}
                </header>

                <ul className="max-h-[520px] divide-y divide-white/5 overflow-y-auto">
                  {rows.map((row, i) => (
                    <li key={`${row.url}-${i}`} className="px-5 py-3 sm:px-6">
                      {row.status === "done" ? (
                        <div className="flex flex-wrap items-center gap-x-4 gap-y-1.5">
                          <VerdictBadge verdict={row.scan.verdict} />
                          <span className="min-w-0 flex-1 truncate font-mono text-xs text-foreground/90">
                            {row.scan.url}
                          </span>
                          <span className="font-mono text-[11px] text-muted-foreground">
                            score{" "}
                            <span
                              className={
                                row.scan.threatScore >= 60
                                  ? "font-semibold text-red-400"
                                  : row.scan.threatScore >= 30
                                    ? "font-semibold text-warning"
                                    : "font-semibold text-safe"
                              }
                            >
                              {row.scan.threatScore}
                            </span>
                          </span>
                          <span className="font-mono text-[11px] text-muted-foreground">
                            {row.scan.confidence}% conf
                          </span>
                        </div>
                      ) : row.status === "error" ? (
                        <div className="flex flex-wrap items-center gap-x-4 gap-y-1.5">
                          <span className="inline-flex items-center gap-1.5 rounded-full border border-border bg-background/60 px-2.5 py-1 text-[10px] font-semibold tracking-wide text-muted-foreground">
                            <XCircle className="size-3" />
                            {row.error.startsWith("Invalid") ? "INVALID" : "FAILED"}
                          </span>
                          <span className="min-w-0 flex-1 truncate font-mono text-xs text-foreground/70">
                            {row.url}
                          </span>
                          <span className="font-mono text-[11px] text-muted-foreground">
                            {row.error}
                          </span>
                        </div>
                      ) : (
                        <div className="flex flex-wrap items-center gap-x-4 gap-y-1.5">
                          <span className="inline-flex items-center gap-1.5 rounded-full border border-border bg-background/60 px-2.5 py-1 text-[10px] font-semibold tracking-wide text-muted-foreground">
                            {row.status === "scanning" ? (
                              <Loader2 className="size-3 animate-spin text-neon" />
                            ) : (
                              <Layers className="size-3" />
                            )}
                            {row.status === "scanning" ? "SCANNING" : "QUEUED"}
                          </span>
                          <span className="min-w-0 flex-1 truncate font-mono text-xs text-foreground/70">
                            {row.url}
                          </span>
                        </div>
                      )}
                    </li>
                  ))}
                </ul>
              </motion.section>
            )}
          </div>

          {/* Sidebar */}
          <aside className="space-y-5 lg:sticky lg:top-24">
            <div className="glass-card rounded-2xl p-5">
              <h3 className="flex items-center gap-2 font-heading text-sm font-semibold text-foreground">
                <UploadCloud className="size-4 text-neon" />
                CSV format
              </h3>
              <pre className="mt-3 overflow-x-auto rounded-xl border border-white/8 bg-background/60 p-3 font-mono text-[11px] leading-relaxed text-muted-foreground">
{`url,source
https://google.com,email
http://free-login.xyz,unknown`}
              </pre>
              <ul className="mt-4 space-y-2 text-xs text-muted-foreground">
                <li className="flex items-start gap-2">
                  <CheckCircle2 className="mt-0.5 size-3.5 shrink-0 text-safe" />
                  Only the first column is read — extra columns are ignored.
                </li>
                <li className="flex items-start gap-2">
                  <CheckCircle2 className="mt-0.5 size-3.5 shrink-0 text-safe" />
                  A header row with “url” is detected and skipped.
                </li>
                <li className="flex items-start gap-2">
                  <CheckCircle2 className="mt-0.5 size-3.5 shrink-0 text-safe" />
                  Duplicates are scanned once; invalid URLs are marked, not
                  dropped silently.
                </li>
              </ul>
            </div>

            <div className="glass-card rounded-2xl p-5">
              <h3 className="flex items-center gap-2 font-heading text-sm font-semibold text-foreground">
                <ScanLine className="size-4 text-neon" />
                Live run
              </h3>
              <p className="mt-2 text-xs leading-relaxed text-muted-foreground">
                URLs are scanned {CONCURRENCY} at a time with per-signal live
                lookups (WHOIS, DNS, page content). Scans also appear in your
                session history on the scanner page.
              </p>
              <div className="mt-4 h-1.5 overflow-hidden rounded-full bg-background">
                <div
                  className="h-full rounded-full bg-neon transition-all duration-300"
                  style={{ width: `${progressPct}%` }}
                />
              </div>
            </div>
          </aside>
        </div>
      </main>

      <footer className="border-t border-white/5 py-6">
        <p className="text-center font-mono text-[11px] text-muted-foreground">
          PhishGuard — academic demo · session history stays in this browser ·
          not a substitute for enterprise security
        </p>
        <p className="mt-1 text-center font-mono text-[11px] text-neon/90">
          Heads: Kishan Soni &amp; Nitin Pathak
        </p>
        <p className="text-center font-mono text-[11px] text-muted-foreground">
          Team: Parth Singh, Priya Singh, Vikash Yadav
        </p>
      </footer>
    </div>
  );
}
