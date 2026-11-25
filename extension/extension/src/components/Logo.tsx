import { ShieldCheck } from "lucide-react";

export function Logo({ size = 34 }: { size?: number }) {
  return (
    <span
      className="inline-flex shrink-0 items-center justify-center rounded-xl border border-neon/30 bg-gradient-to-br from-[#12304f] to-[#0a192f] shadow-[0_0_18px_-4px_rgba(0,229,255,0.55)]"
      style={{ width: size, height: size }}
    >
      <ShieldCheck
        className="text-neon"
        style={{ width: size * 0.58, height: size * 0.58 }}
      />
    </span>
  );
}
