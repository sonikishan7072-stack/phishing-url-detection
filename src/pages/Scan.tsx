import { api } from "@/convex/_generated/api";
import type { Id } from "@/convex/_generated/dataModel";
import type { ScanRecord } from "@/convex/scan";
import { BinaryField } from "@/components/scan/BinaryField";
import { HistoryList } from "@/components/scan/HistoryList";
import { RadarLoader } from "@/components/scan/RadarLoader";
import { ScanResult } from "@/components/scan/ScanResult";
import { Logo } from "@/components/Logo";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { validateUrlInput } from "@/lib/format";
import { getSessionId } from "@/lib/session";
import { useAction, useQuery } from "convex/react";
import { motion } from "framer-motion";
import {
  BarChart3,
  Link2,
  Loader2,
  Radar,
  ShieldQuestion,
  UploadCloud,
} from "lucide-react";
import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import { Link, useNavigate, useSearchParams } from "react-router";
import { toast } from "sonner";

const EXAMPLES = [
  { label: "google.com", url: "https://www.google.com" },
  {
    label: "paypal.com.verify-login.support-account.xyz",
    url: "http://paypal.com.verify-login.support-account.xyz/secure/login",
  },
  { label: "bit.ly/3xPh1sh", url: "https://bit.ly/3xPh1sh" },
  { label: "wikipedia.org", url: "https://www.wikipedia.org" },
];

export default function Scan() {
  const navigate = useNavigate();
  const [searchParams] = useSearchParams();

  const [input, setInput] = useState("");
  const [error, setError] = useState<string | null>(null);
  const [scanning, setScanning] = useState(false);
  const [result, setResult] = useState<ScanRecord | null>(null);
  const inputRef = useRef<HTMLInputElement>(null);

  const sessionId = useMemo(() => getSessionId(), []);
  const scan = useAction(api.scan.scanUrl);
  const history = useQuery(api.scan.getRecentScans, { sessionId });

  // Shared-scan view: /scan?id=<scanId> (from a copied share link).
  const sharedId = searchParams.get("id");
  const sharedScan = useQuery(
    api.scan.getScanById,
    sharedId ? { id: sharedId as Id<"scans"> } : "skip",
  );

  const runScan = useCallback(
    async (raw: string) => {
      const v = validateUrlInput(raw);
      if (!v.ok) {
        setError(v.error);
        toast.error(v.error);
        return;
      }
      setInput(raw.trim());
      setError(null);
      setScanning(true);
      setResult(null);
      try {
        const res = await scan({ url: v.url, sessionId });
        if (res.ok) {
          setResult(res.scan);
        } else {
          setError(res.error);
          toast.error(res.error);
        }
      } catch (e) {
        const msg =
          e instanceof Error ? e.message : "Scan failed — please try again.";
        setError(msg);
        toast.error(msg);
      } finally {
        setScanning(false);
      }
    },
    [scan, sessionId],
  );

  // Auto-scan once when arriving from the landing hero with ?url=...
  const autoRan = useRef(false);
  useEffect(() => {
    const autoUrl = searchParams.get("url");
    if (autoUrl && !autoRan.current) {
      autoRan.current = true;
      setInput(autoUrl);
      void runScan(autoUrl);
      navigate("/scan", { replace: true });
    }
  }, [searchParams, runScan, navigate]);

  const handleReset = useCallback(() => {
    setResult(null);
    setError(null);
    setInput("");
    inputRef.current?.focus();
  }, []);

  const handleSelectHistory = useCallback((scan: ScanRecord) => {
    setResult(scan);
    setError(null);
    window.scrollTo({ top: 0, behavior: "smooth" });
  }, []);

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
              to="/bulk"
              className="inline-flex items-center gap-1.5 rounded-lg px-3 py-1.5 text-sm text-muted-foreground transition-colors hover:bg-accent hover:text-foreground"
            >
              <UploadCloud className="size-3.5" />
              Bulk
            </Link>
            <Link
              to="/analytics"
              className="inline-flex items-center gap-1.5 rounded-lg px-3 py-1.5 text-sm text-muted-foreground transition-colors hover:bg-accent hover:text-foreground"
            >
              <BarChart3 className="size-3.5" />
              Analytics
            </Link>
            <span className="rounded-lg bg-neon/10 px-3 py-1.5 text-sm font-medium text-neon">
              Scanner
            </span>
          </nav>
        </div>
      </header>

      <main className="mx-auto w-full max-w-6xl px-4 pb-20 pt-8 sm:px-6">
        <div className="mb-6">
          <h1 className="font-heading text-2xl font-bold tracking-tight text-foreground">
            URL Scanner
          </h1>
          <p className="mt-1 text-sm text-muted-foreground">
            Paste any link — PhishGuard extracts 30+ signals and returns a
            verdict with confidence in seconds.
          </p>
        </div>

        {sharedId ? (
          <div className="space-y-5">
            <div className="glass-card flex flex-wrap items-center justify-between gap-3 rounded-2xl px-5 py-4">
              <div>
                <p className="font-heading text-sm font-semibold text-foreground">
                  Shared scan
                </p>
                <p className="mt-0.5 text-xs text-muted-foreground">
                  You&apos;re viewing a scan opened from a share link.
                </p>
              </div>
              <button
                type="button"
                onClick={() => navigate("/scan")}
                className="inline-flex items-center gap-2 rounded-lg border border-neon/40 bg-neon/10 px-3.5 py-2 text-sm font-medium text-neon transition-all hover:bg-neon/20"
              >
                <Radar className="size-4" />
                Open scanner
              </button>
            </div>

            {sharedScan === undefined ? (
              <div className="glass-card flex flex-col items-center gap-3 rounded-2xl px-6 py-14 text-center">
                <Loader2 className="size-6 animate-spin text-neon" />
                <p className="font-mono text-sm text-muted-foreground">
                  Loading shared scan…
                </p>
              </div>
            ) : sharedScan === null ? (
              <div className="glass-card flex flex-col items-center gap-3 rounded-2xl px-6 py-14 text-center">
                <ShieldQuestion className="size-8 text-muted-foreground/50" />
                <p className="max-w-md text-sm leading-relaxed text-muted-foreground">
                  This scan could not be found — it may have been removed or the
                  link is incomplete.
                </p>
              </div>
            ) : (
              <ScanResult scan={sharedScan} onReset={() => navigate("/scan")} />
            )}
          </div>
        ) : (
        <div className="grid items-start gap-6 lg:grid-cols-[minmax(0,1fr)_320px]">
          <div className="min-w-0 space-y-5">
            {/* Input */}
            <section className="glass-card rounded-2xl p-5 sm:p-6">
              <div className="mb-2 flex items-center justify-between gap-2">
                <label
                  htmlFor="scan-input"
                  className="font-heading text-sm font-semibold text-foreground"
                >
                  URL to analyze
                </label>
                <span className="font-mono text-[10px] text-muted-foreground">
                  address bar · domain · page content
                </span>
              </div>
              <form
                onSubmit={(e) => {
                  e.preventDefault();
                  void runScan(input);
                }}
                className="flex flex-col gap-2.5 sm:flex-row"
              >
                <div className="relative min-w-0 flex-1">
                  <Link2 className="pointer-events-none absolute left-3 top-1/2 size-4 -translate-y-1/2 text-muted-foreground" />
                  <Input
                    ref={inputRef}
                    id="scan-input"
                    value={input}
                    onChange={(e) => {
                      setInput(e.target.value);
                      if (error) setError(null);
                    }}
                    placeholder="https://example.com/login"
                    disabled={scanning}
                    autoComplete="off"
                    spellCheck={false}
                    className="h-11 border-border/70 bg-background/60 pl-9 font-mono text-sm focus-visible:border-neon/60 focus-visible:ring-neon/20"
                  />
                </div>
                <Button
                  type="submit"
                  disabled={scanning}
                  className="glow-cyan h-11 shrink-0 gap-2 bg-neon px-5 font-semibold text-[#052229] hover:bg-neon/85"
                >
                  {scanning ? (
                    <Loader2 className="size-4 animate-spin" />
                  ) : (
                    <Radar className="size-4" />
                  )}
                  {scanning ? "Scanning…" : "Scan URL"}
                </Button>
              </form>
              {error && (
                <p className="mt-2 text-xs text-red-400" role="alert">
                  {error}
                </p>
              )}
              <div className="mt-3.5 flex flex-wrap items-center gap-1.5">
                <span className="text-[11px] text-muted-foreground">
                  Try an example:
                </span>
                {EXAMPLES.map((ex) => (
                  <button
                    key={ex.label}
                    type="button"
                    disabled={scanning}
                    onClick={() => void runScan(ex.url)}
                    className="rounded-full border border-border bg-background/50 px-2.5 py-1 font-mono text-[11px] text-muted-foreground transition-colors hover:border-neon/40 hover:text-neon disabled:opacity-50"
                  >
                    {ex.label}
                  </button>
                ))}
              </div>
            </section>

            {/* Scanning / Result / Idle */}
            {scanning ? (
              <motion.div
                initial={{ opacity: 0, scale: 0.98 }}
                animate={{ opacity: 1, scale: 1 }}
                transition={{ duration: 0.25 }}
                className="glass-card rounded-2xl"
              >
                <RadarLoader />
              </motion.div>
            ) : result ? (
              <ScanResult scan={result} onReset={handleReset} />
            ) : (
              <div className="glass-card flex flex-col items-center gap-3 rounded-2xl px-6 py-12 text-center">
                <span className="flex size-12 items-center justify-center rounded-xl border border-border bg-background/60">
                  <ShieldQuestion className="size-6 text-muted-foreground/70" />
                </span>
                <p className="max-w-md text-sm leading-relaxed text-muted-foreground">
                  Paste a URL above to run a live scan. The result shows a
                  threat score, confidence level, and the full breakdown of
                  every signal that influenced the verdict.
                </p>
              </div>
            )}
          </div>

          <HistoryList
            scans={history}
            activeId={result?.id}
            onSelect={handleSelectHistory}
            className="lg:sticky lg:top-24"
          />
        </div>
        )}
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
          Team: Parth Singh, Priya Singh, Shivam Yadav
        </p>
      </footer>
    </div>
  );
}
