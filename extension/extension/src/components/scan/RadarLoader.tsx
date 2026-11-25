import { CheckCircle2, Loader2, ScanSearch } from "lucide-react";
import { useEffect, useState } from "react";
import { cn } from "@/lib/utils";

const STAGES = [
  "Normalizing URL",
  "Extracting address-bar signals",
  "Resolving domain & DNS records",
  "Analyzing page content",
  "Running ensemble inference",
];

const CATEGORY_STEPS = [
  { label: "Address bar", doneAt: 1 },
  { label: "Domain & DNS", doneAt: 2 },
  { label: "Page content", doneAt: 3 },
];

export function RadarLoader() {
  const [stage, setStage] = useState(0);

  useEffect(() => {
    const t = window.setInterval(
      () => setStage((s) => Math.min(s + 1, STAGES.length - 1)),
      850,
    );
    return () => window.clearInterval(t);
  }, []);

  return (
    <div className="flex flex-col items-center gap-7 py-8">
      <div className="relative size-52">
        {/* rings */}
        <div className="absolute inset-0 rounded-full border border-neon/10" />
        <div className="absolute inset-6 rounded-full border border-neon/15" />
        <div className="absolute inset-12 rounded-full border border-neon/20" />
        <div className="absolute inset-20 rounded-full border border-neon/25" />
        {/* crosshair */}
        <div className="absolute left-1/2 top-1/2 h-px w-full -translate-x-1/2 -translate-y-1/2 bg-neon/10" />
        <div className="absolute left-1/2 top-1/2 h-full w-px -translate-x-1/2 -translate-y-1/2 bg-neon/10" />
        {/* rotating sweep */}
        <div
          className="animate-radar absolute inset-0 rounded-full"
          style={{
            background:
              "conic-gradient(from 0deg, rgba(0,229,255,0.4), rgba(0,229,255,0.08) 70deg, transparent 90deg)",
            WebkitMaskImage:
              "radial-gradient(circle, black 0%, black 70%, transparent 72%)",
            maskImage:
              "radial-gradient(circle, black 0%, black 70%, transparent 72%)",
          }}
        />
        {/* blips */}
        <div className="animate-pulse-soft absolute left-[30%] top-[34%] size-1.5 rounded-full bg-neon shadow-[0_0_10px_2px_rgba(0,229,255,0.6)]" />
        <div className="animate-pulse-soft absolute left-[64%] top-[58%] size-1 rounded-full bg-safe shadow-[0_0_8px_2px_rgba(0,230,118,0.5)]" style={{ animationDelay: "0.8s" }} />
        {/* center */}
        <div className="glass-card glow-cyan absolute inset-0 m-auto flex size-24 items-center justify-center rounded-full">
          <ScanSearch className="size-9 text-neon" />
        </div>
      </div>

      <div className="flex flex-col items-center gap-2">
        <p className="font-mono text-sm text-foreground">
          {STAGES[stage]}
          <span className="animate-blink text-neon">▍</span>
        </p>
        <div className="flex items-center gap-2">
          {CATEGORY_STEPS.map((step) => {
            const done = stage >= step.doneAt;
            const active = stage === step.doneAt - 1;
            return (
              <span
                key={step.label}
                className={cn(
                  "inline-flex items-center gap-1.5 rounded-full border px-2.5 py-1 text-[11px] font-medium transition-colors",
                  done
                    ? "border-safe/30 bg-safe/10 text-safe"
                    : active
                      ? "border-neon/30 bg-neon/10 text-neon"
                      : "border-border text-muted-foreground/60",
                )}
              >
                {done ? (
                  <CheckCircle2 className="size-3" />
                ) : active ? (
                  <Loader2 className="size-3 animate-spin" />
                ) : (
                  <span className="size-1.5 rounded-full bg-current opacity-50" />
                )}
                {step.label}
              </span>
            );
          })}
        </div>
      </div>
    </div>
  );
}
