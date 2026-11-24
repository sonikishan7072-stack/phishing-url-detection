import { FileQuestion } from "lucide-react";
import type { Feature, FeatureCategory } from "@/convex/features";
import { cn } from "@/lib/utils";

const CATEGORY_META: Record<
  FeatureCategory,
  { label: string; description: string }
> = {
  address: {
    label: "Address bar & lexical",
    description: "Structural traits of the URL itself",
  },
  domain: {
    label: "Domain & network",
    description: "WHOIS age, DNS, TLS — checked live",
  },
  content: {
    label: "Page content (HTML/JS)",
    description: "Inspection of the live page markup",
  },
};

const CATEGORY_ORDER: FeatureCategory[] = ["address", "domain", "content"];

function LevelBadge({ value }: { value: number }) {
  if (value < 0)
    return (
      <span className="rounded-full border border-red-400/30 bg-red-400/10 px-2 py-0.5 text-[10px] font-semibold tracking-wide text-red-400">
        SUSPICIOUS
      </span>
    );
  if (value > 0)
    return (
      <span className="rounded-full border border-emerald-400/30 bg-emerald-400/10 px-2 py-0.5 text-[10px] font-semibold tracking-wide text-emerald-400">
        LEGITIMATE
      </span>
    );
  return (
    <span className="rounded-full border border-slate-400/25 bg-slate-400/10 px-2 py-0.5 text-[10px] font-semibold tracking-wide text-slate-400">
      NEUTRAL
    </span>
  );
}

export function FeatureBreakdown({
  features,
  total,
}: {
  features: Feature[];
  total: number;
}) {
  const evaluated = features.length;
  const flagged = features.filter((f) => f.value < 0).length;
  const contentEvaluated = features.some((f) => f.category === "content");

  return (
    <section className="glass-card rounded-2xl">
      <header className="flex flex-wrap items-center justify-between gap-3 border-b border-white/5 px-5 py-4 sm:px-6">
        <div>
          <h3 className="font-heading text-base font-semibold text-foreground">
            Feature breakdown
          </h3>
          <p className="mt-0.5 text-xs text-muted-foreground">
            Every signal the engine evaluated, grouped by category
          </p>
        </div>
        <div className="flex items-center gap-2">
          <span className="rounded-full border border-border bg-background/60 px-2.5 py-1 font-mono text-[11px] text-muted-foreground">
            {evaluated}/{total} signals
          </span>
          {flagged > 0 && (
            <span className="rounded-full border border-red-400/30 bg-red-400/10 px-2.5 py-1 font-mono text-[11px] font-semibold text-red-400">
              {flagged} flagged
            </span>
          )}
        </div>
      </header>

      {!contentEvaluated && (
        <div className="mx-5 mt-4 flex items-start gap-2 rounded-xl border border-warning/25 bg-warning/8 px-3.5 py-2.5 text-xs text-warning sm:mx-6">
          <FileQuestion className="mt-0.5 size-3.5 shrink-0" />
          <span>
            The page couldn&apos;t be fetched, so content signals were skipped —
            the verdict was computed from address-bar and domain signals only.
          </span>
        </div>
      )}

      <div className="divide-y divide-white/5">
        {CATEGORY_ORDER.map((cat) => {
          const catFeatures = features.filter((f) => f.category === cat);
          const meta = CATEGORY_META[cat];
          return (
            <div key={cat} className="px-5 py-4 sm:px-6">
              <div className="mb-3 flex items-baseline justify-between gap-2">
                <h4 className="text-sm font-semibold text-foreground">
                  {meta.label}
                </h4>
                <span className="text-[11px] text-muted-foreground">
                  {meta.description}
                </span>
              </div>

              {catFeatures.length === 0 ? (
                <p className="rounded-lg border border-dashed border-border px-3 py-2.5 font-mono text-xs text-muted-foreground">
                  Not evaluated — live lookups unavailable for this scan.
                </p>
              ) : (
                <ul className="space-y-1.5">
                  {catFeatures.map((f) => {
                    const isFlag = f.value < 0;
                    return (
                      <li
                        key={f.key}
                        className={cn(
                          "flex items-start justify-between gap-3 rounded-lg border px-3 py-2.5 transition-colors",
                          isFlag
                            ? "border-red-400/20 bg-red-400/5"
                            : "border-white/5 bg-background/40 hover:bg-background/70",
                        )}
                      >
                        <div className="min-w-0">
                          <div className="flex flex-wrap items-center gap-2">
                            <span
                              className={cn(
                                "size-1.5 shrink-0 rounded-full",
                                isFlag
                                  ? "bg-red-400"
                                  : f.value > 0
                                    ? "bg-emerald-400"
                                    : "bg-slate-400",
                              )}
                            />
                            <span className="text-[13px] font-medium text-foreground">
                              {f.name}
                            </span>
                            <LevelBadge value={f.value} />
                          </div>
                          <p className="mt-1 pl-3.5 text-xs leading-relaxed text-muted-foreground">
                            {f.detail}
                          </p>
                        </div>
                        <span
                          className={cn(
                            "mt-0.5 shrink-0 font-mono text-xs font-semibold",
                            isFlag
                              ? "text-red-400"
                              : f.value > 0
                                ? "text-emerald-400"
                                : "text-slate-500",
                          )}
                          title={`Signal weight ${f.weight}`}
                        >
                          {f.value > 0 ? `+${f.weight}` : f.value < 0 ? `−${f.weight}` : "0"}
                        </span>
                      </li>
                    );
                  })}
                </ul>
              )}
            </div>
          );
        })}
      </div>
    </section>
  );
}
