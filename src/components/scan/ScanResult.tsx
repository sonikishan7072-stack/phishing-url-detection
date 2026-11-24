import type { ScanRecord } from "@/convex/scan";
import { downloadJson, formatDate } from "@/lib/format";
import { motion } from "framer-motion";
import {
  Check,
  Clock,
  Cpu,
  Download,
  Link2,
  RefreshCw,
  Signal,
} from "lucide-react";
import { useState } from "react";
import { toast } from "sonner";
import { FeatureBreakdown } from "./FeatureBreakdown";
import { ThreatGauge } from "./ThreatGauge";
import { VERDICTS } from "./verdict";

export function ScanResult({
  scan,
  onReset,
}: {
  scan: ScanRecord;
  onReset: () => void;
}) {
  const config = VERDICTS[scan.verdict];
  const Icon = config.icon;
  const [copied, setCopied] = useState(false);

  const handleShare = async () => {
    const shareUrl = `${window.location.origin}/scan?id=${scan.id}`;
    try {
      await navigator.clipboard.writeText(shareUrl);
      setCopied(true);
      toast.success("Share link copied — anyone can open it.");
      window.setTimeout(() => setCopied(false), 2200);
    } catch {
      toast.error("Clipboard unavailable in this browser.");
    }
  };

  const handleDownload = () => {
    downloadJson(`phishguard-scan-${scan.id}.json`, {
      scanId: scan.id,
      url: scan.url,
      hostname: scan.hostname,
      verdict: scan.verdict,
      threatScore: scan.threatScore,
      confidence: scan.confidence,
      model: scan.model,
      latencyMs: scan.latencyMs,
      evaluatedSignals: scan.evaluated,
      flaggedSignals: scan.flagged,
      analyzedAt: new Date(scan.createdAt).toISOString(),
      features: scan.features.map((f) => ({
        signal: f.key,
        name: f.name,
        category: f.category,
        level: f.level,
        weight: f.weight,
        detail: f.detail,
      })),
    });
  };

  return (
    <motion.div
      initial={{ opacity: 0, y: 16 }}
      animate={{ opacity: 1, y: 0 }}
      transition={{ duration: 0.45, ease: "easeOut" }}
      className="space-y-5"
    >
      <div
        className="glass-card rounded-2xl p-5 sm:p-6"
        style={{
          borderColor: `${config.color}40`,
          boxShadow: `0 24px 60px -28px rgba(2,8,20,.85), 0 0 44px -18px ${config.color}45`,
        }}
      >
        <div className="flex flex-col gap-6 lg:flex-row lg:items-center">
          <div className="min-w-0 flex-1">
            <div className="flex flex-wrap items-center gap-3">
              <span
                className="flex size-12 items-center justify-center rounded-xl border"
                style={{
                  color: config.color,
                  borderColor: `${config.color}45`,
                  background: `${config.color}12`,
                }}
              >
                <Icon className="size-6" />
              </span>
              <div>
                <p
                  className="font-heading text-2xl font-bold tracking-tight sm:text-3xl"
                  style={{ color: config.color }}
                >
                  {config.label}
                </p>
                <p className="mt-0.5 text-xs text-muted-foreground">
                  {config.description}
                </p>
              </div>
            </div>

            <div className="mt-4 flex flex-wrap items-center gap-x-6 gap-y-2">
              <span className="font-mono text-sm text-foreground/90">
                Confidence{" "}
                <span className="font-semibold text-neon">
                  {scan.confidence}%
                </span>
              </span>
              <span className="font-mono text-sm text-foreground/90">
                Threat score{" "}
                <span
                  className="font-semibold"
                  style={{ color: config.color }}
                >
                  {scan.threatScore}/100
                </span>
              </span>
            </div>

            <div className="mt-4 overflow-hidden rounded-lg border border-white/10 bg-background/60 px-3 py-2">
              <p className="truncate font-mono text-xs text-foreground/85">
                {scan.url}
              </p>
            </div>

            <div className="mt-4 flex flex-wrap items-center gap-x-5 gap-y-1.5 text-[11px] text-muted-foreground">
              <span className="inline-flex items-center gap-1.5">
                <Cpu className="size-3" /> {scan.model}
              </span>
              <span className="inline-flex items-center gap-1.5">
                <Clock className="size-3" /> {scan.latencyMs}ms
              </span>
              <span className="inline-flex items-center gap-1.5">
                <Signal className="size-3" /> {scan.evaluated}/{scan.total}{" "}
                signals
              </span>
              <span>{formatDate(scan.createdAt)}</span>
            </div>

            <div className="mt-5 flex flex-wrap items-center gap-2.5">
              <button
                type="button"
                onClick={handleShare}
                className="inline-flex items-center gap-2 rounded-lg border border-neon/40 bg-neon/10 px-3.5 py-2 text-sm font-medium text-neon transition-all hover:bg-neon/20 hover:shadow-[0_0_20px_-6px_rgba(0,229,255,0.6)]"
              >
                {copied ? (
                  <Check className="size-4" />
                ) : (
                  <Link2 className="size-4" />
                )}
                {copied ? "Link copied" : "Copy share link"}
              </button>
              <button
                type="button"
                onClick={handleDownload}
                className="inline-flex items-center gap-2 rounded-lg border border-white/10 bg-background/60 px-3.5 py-2 text-sm font-medium text-muted-foreground transition-colors hover:bg-accent hover:text-foreground"
              >
                <Download className="size-4" />
                Download JSON report
              </button>
              <button
                type="button"
                onClick={onReset}
                className="inline-flex items-center gap-2 rounded-lg border border-border bg-background/60 px-3.5 py-2 text-sm font-medium text-muted-foreground transition-colors hover:bg-accent hover:text-foreground"
              >
                <RefreshCw className="size-4" />
                Scan another URL
              </button>
            </div>
          </div>

          <div className="flex justify-center lg:shrink-0">
            <ThreatGauge score={scan.threatScore} size={260} />
          </div>
        </div>
      </div>

      <FeatureBreakdown features={scan.features} total={scan.total} />
    </motion.div>
  );
}
