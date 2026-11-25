import { ShieldAlert, ShieldCheck, ShieldX } from "lucide-react";
import type { Verdict } from "@/convex/scan";
import { cn } from "@/lib/utils";

export const VERDICTS: Record<
  Verdict,
  {
    label: string;
    color: string;
    icon: typeof ShieldCheck;
    description: string;
  }
> = {
  safe: {
    label: "Safe",
    color: "#00e676",
    icon: ShieldCheck,
    description:
      "No significant phishing indicators detected. Stay alert anyway — no detector is perfect.",
  },
  suspicious: {
    label: "Suspicious",
    color: "#ffb74d",
    icon: ShieldAlert,
    description:
      "Several weak indicators present. Treat links from strangers with extra caution.",
  },
  malicious: {
    label: "Malicious",
    color: "#ff3b3b",
    icon: ShieldX,
    description:
      "Strong phishing indicators detected. Do not open it, and never enter credentials.",
  },
};

export function VerdictBadge({
  verdict,
  className,
}: {
  verdict: Verdict;
  className?: string;
}) {
  const config = VERDICTS[verdict];
  const Icon = config.icon;
  return (
    <span
      className={cn(
        "inline-flex items-center gap-1.5 rounded-full border px-2.5 py-1 text-xs font-semibold tracking-wide",
        className,
      )}
      style={{
        color: config.color,
        borderColor: `${config.color}55`,
        background: `${config.color}14`,
      }}
    >
      <Icon className="size-3.5" />
      {config.label.toUpperCase()}
    </span>
  );
}
