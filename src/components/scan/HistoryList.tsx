import type { ScanRecord } from "@/convex/scan";
import { timeAgo } from "@/lib/format";
import { History, ScanLine } from "lucide-react";
import { cn } from "@/lib/utils";
import { VERDICTS } from "./verdict";

export function HistoryList({
  scans,
  activeId,
  onSelect,
  className,
}: {
  scans: ScanRecord[] | undefined;
  activeId?: string;
  onSelect: (scan: ScanRecord) => void;
  className?: string;
}) {
  return (
    <aside
      className={cn(
        "glass-card flex min-w-0 flex-col rounded-2xl",
        className,
      )}
    >
      <header className="flex items-center justify-between gap-2 border-b border-white/5 px-5 py-4">
        <div className="flex items-center gap-2">
          <History className="size-4 text-neon" />
          <h3 className="font-heading text-sm font-semibold text-foreground">
            Recent scans
          </h3>
        </div>
        <span className="rounded-full border border-border bg-background/60 px-2 py-0.5 font-mono text-[10px] text-muted-foreground">
          this session
        </span>
      </header>

      {!scans || scans.length === 0 ? (
        <div className="flex flex-col items-center gap-2 px-6 py-10 text-center">
          <ScanLine className="size-6 text-muted-foreground/40" />
          <p className="text-xs text-muted-foreground">
            No scans yet. Run your first scan and it will show up here — kept
            for this browser session.
          </p>
        </div>
      ) : (
        <ul className="max-h-[420px] divide-y divide-white/5 overflow-y-auto lg:max-h-[560px]">
          {scans.map((scan) => {
            const config = VERDICTS[scan.verdict];
            const active = scan.id === activeId;
            return (
              <li key={scan.id}>
                <button
                  type="button"
                  onClick={() => onSelect(scan)}
                  className={cn(
                    "flex w-full items-center gap-3 px-4 py-3 text-left transition-colors",
                    active
                      ? "bg-neon/8"
                      : "hover:bg-background/60",
                  )}
                >
                  <span
                    className="size-2 shrink-0 rounded-full"
                    style={{
                      background: config.color,
                      boxShadow: `0 0 8px 1px ${config.color}70`,
                    }}
                  />
                  <span className="min-w-0 flex-1">
                    <span className="block truncate font-mono text-xs text-foreground/90">
                      {scan.hostname}
                    </span>
                    <span className="mt-0.5 flex items-center gap-2 text-[10px] text-muted-foreground">
                      <span style={{ color: config.color }}>
                        {config.label}
                      </span>
                      <span>·</span>
                      <span>{timeAgo(scan.createdAt)}</span>
                    </span>
                  </span>
                  <span className="flex w-14 shrink-0 flex-col items-end gap-1">
                    <span className="font-mono text-[10px] text-muted-foreground">
                      {scan.threatScore}
                    </span>
                    <span className="h-1 w-full overflow-hidden rounded-full bg-background">
                      <span
                        className="block h-full rounded-full"
                        style={{
                          width: `${scan.threatScore}%`,
                          background: config.color,
                        }}
                      />
                    </span>
                  </span>
                </button>
              </li>
            );
          })}
        </ul>
      )}
    </aside>
  );
}
