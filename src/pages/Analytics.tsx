import { api } from "@/convex/_generated/api";
import type { Analytics } from "@/convex/scan";
import { BinaryField } from "@/components/scan/BinaryField";
import { Logo } from "@/components/Logo";
import { useQuery } from "convex/react";
import { motion } from "framer-motion";
import {
  Activity,
  BarChart3,
  Fingerprint,
  Gauge,
  Loader2,
  Radar,
  ShieldCheck,
  UploadCloud,
  Users,
} from "lucide-react";
import { Link } from "react-router";
import {
  Area,
  AreaChart,
  Bar,
  BarChart,
  CartesianGrid,
  Cell,
  Pie,
  PieChart,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from "recharts";

const SAFE = "#00e676";
const WARNING = "#ffb74d";
const RED = "#ff3b3b";
const NEON = "#00e5ff";
const BLUE = "#4facfe";

const VERDICT_COLORS: Record<string, string> = {
  Safe: SAFE,
  Suspicious: WARNING,
  Malicious: RED,
};

function ChartTip({
  active,
  payload,
  label,
}: {
  active?: boolean;
  payload?: { name?: string; value?: number | string; color?: string; fill?: string }[];
  label?: string | number;
}) {
  if (!active || !payload || payload.length === 0) return null;
  return (
    <div className="rounded-lg border border-white/10 bg-[#0e1f35]/95 px-3 py-2 text-xs shadow-xl backdrop-blur">
      {label !== undefined && label !== "" && (
        <p className="mb-1 font-mono text-[10px] uppercase tracking-wider text-muted-foreground">
          {label}
        </p>
      )}
      {payload.map((p) => (
        <p
          key={String(p.name)}
          className="flex items-center gap-2 font-mono text-foreground/90"
        >
          <span
            className="size-1.5 rounded-full"
            style={{ background: p.color || p.fill || NEON }}
          />
          <span className="text-muted-foreground">{p.name}</span>
          <span className="font-semibold">{p.value}</span>
        </p>
      ))}
    </div>
  );
}

const STAT_CARDS = (a: Analytics) => [
  { label: "Total scans", value: a.total, icon: Radar, color: NEON },
  { label: "Flagged scans", value: a.flagged, icon: Activity, color: RED },
  { label: "Avg threat score", value: a.avgThreat, icon: Gauge, color: WARNING },
  { label: "Active sessions", value: a.sessions, icon: Users, color: BLUE },
];

export default function Analytics() {
  const analytics = useQuery(api.scan.getAnalytics, {});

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
              to="/bulk"
              className="inline-flex items-center gap-1.5 rounded-lg px-3 py-1.5 text-sm text-muted-foreground transition-colors hover:bg-accent hover:text-foreground"
            >
              <UploadCloud className="size-3.5" />
              Bulk
            </Link>
            <span className="rounded-lg bg-neon/10 px-3 py-1.5 text-sm font-medium text-neon">
              Analytics
            </span>
          </nav>
        </div>
      </header>

      <main className="mx-auto w-full max-w-6xl px-4 pb-20 pt-8 sm:px-6">
        <div className="mb-6">
          <h1 className="font-heading text-2xl font-bold tracking-tight text-foreground">
            Analytics
          </h1>
          <p className="mt-1 text-sm text-muted-foreground">
            Aggregate view of every scan PhishGuard has run — across web app,
            bulk runs, and the Chrome extension.
          </p>
        </div>

        {analytics === undefined ? (
          <div className="glass-card flex flex-col items-center gap-3 rounded-2xl px-6 py-16 text-center">
            <Loader2 className="size-6 animate-spin text-neon" />
            <p className="font-mono text-sm text-muted-foreground">
              Aggregating scan data…
            </p>
          </div>
        ) : analytics.total === 0 ? (
          <div className="glass-card flex flex-col items-center gap-4 rounded-2xl px-6 py-16 text-center">
            <BarChart3 className="size-9 text-muted-foreground/50" />
            <p className="max-w-md text-sm leading-relaxed text-muted-foreground">
              No scans recorded yet. Run a few scans in the scanner or the bulk
              tool and the dashboard will light up here.
            </p>
            <Link
              to="/scan"
              className="inline-flex items-center gap-2 rounded-xl bg-neon px-5 py-2.5 text-sm font-semibold text-[#052229] transition-all hover:bg-neon/85"
            >
              <Radar className="size-4" />
              Scan a URL
            </Link>
          </div>
        ) : (
          <motion.div
            initial={{ opacity: 0, y: 12 }}
            animate={{ opacity: 1, y: 0 }}
            transition={{ duration: 0.4 }}
            className="space-y-5"
          >
            {/* KPI cards */}
            <div className="grid grid-cols-2 gap-3 lg:grid-cols-4">
              {STAT_CARDS(analytics).map((s) => (
                <div key={s.label} className="glass-card rounded-xl px-4 py-5">
                  <span
                    className="flex size-9 items-center justify-center rounded-lg border"
                    style={{
                      color: s.color,
                      borderColor: `${s.color}40`,
                      background: `${s.color}10`,
                    }}
                  >
                    <s.icon className="size-4" />
                  </span>
                  <p className="mt-3 font-heading text-2xl font-bold text-foreground">
                    {s.value}
                  </p>
                  <p className="mt-0.5 text-[11px] uppercase tracking-wider text-muted-foreground">
                    {s.label}
                  </p>
                </div>
              ))}
            </div>

            {/* Verdict distribution + signal health */}
            <div className="grid gap-5 lg:grid-cols-[1.1fr_1fr]">
              <section className="glass-card rounded-2xl p-5 sm:p-6">
                <h3 className="font-heading text-sm font-semibold text-foreground">
                  Verdict distribution
                </h3>
                <p className="mt-0.5 text-xs text-muted-foreground">
                  Share of scans by outcome
                </p>
                <div className="mt-2 flex items-center gap-6">
                  <ResponsiveContainer width="55%" height={240}>
                    <PieChart>
                      <Pie
                        data={[
                          { name: "Safe", value: analytics.safe },
                          { name: "Suspicious", value: analytics.suspicious },
                          { name: "Malicious", value: analytics.malicious },
                        ]}
                        dataKey="value"
                        nameKey="name"
                        innerRadius={62}
                        outerRadius={92}
                        paddingAngle={3}
                        stroke="none"
                      >
                        {(
                          [
                            ["Safe", SAFE],
                            ["Suspicious", WARNING],
                            ["Malicious", RED],
                          ] as const
                        ).map(([name, color]) => (
                          <Cell key={name} fill={color} />
                        ))}
                      </Pie>
                      <Tooltip content={<ChartTip />} />
                    </PieChart>
                  </ResponsiveContainer>
                  <ul className="min-w-0 flex-1 space-y-3">
                    {(
                      [
                        ["Safe", analytics.safe, SAFE],
                        ["Suspicious", analytics.suspicious, WARNING],
                        ["Malicious", analytics.malicious, RED],
                      ] as const
                    ).map(([name, count, color]) => {
                      const pct =
                        analytics.total > 0
                          ? Math.round((count / analytics.total) * 100)
                          : 0;
                      return (
                        <li key={name}>
                          <div className="flex items-center justify-between gap-2">
                            <span className="flex items-center gap-2 text-xs text-muted-foreground">
                              <span
                                className="size-2 rounded-full"
                                style={{ background: color }}
                              />
                              {name}
                            </span>
                            <span className="font-mono text-xs text-foreground">
                              {count}
                              <span className="ml-1.5 text-muted-foreground">
                                {pct}%
                              </span>
                            </span>
                          </div>
                          <div className="mt-1.5 h-1.5 overflow-hidden rounded-full bg-background">
                            <div
                              className="h-full rounded-full"
                              style={{ width: `${pct}%`, background: color }}
                            />
                          </div>
                        </li>
                      );
                    })}
                  </ul>
                </div>
              </section>

              <section className="glass-card flex flex-col rounded-2xl p-5 sm:p-6">
                <h3 className="font-heading text-sm font-semibold text-foreground">
                  Signal engine health
                </h3>
                <p className="mt-0.5 text-xs text-muted-foreground">
                  How many of the 30 signals were actually computed
                </p>
                <div className="mt-5 flex flex-1 flex-col justify-center gap-4">
                  <div>
                    <div className="flex items-baseline justify-between">
                      <p className="font-heading text-3xl font-bold text-neon">
                        {analytics.avgConfidence}%
                      </p>
                      <span className="text-[11px] text-muted-foreground">
                        avg confidence
                      </span>
                    </div>
                    <div className="mt-2 h-2 overflow-hidden rounded-full bg-background">
                      <div
                        className="h-full rounded-full bg-gradient-to-r from-neon to-[#4facfe]"
                        style={{ width: `${analytics.avgConfidence}%` }}
                      />
                    </div>
                  </div>
                  <div>
                    <div className="flex items-baseline justify-between">
                      <p className="font-heading text-3xl font-bold text-foreground">
                        {analytics.evaluatedSignals > 0
                          ? Math.round(
                              (analytics.flaggedSignals /
                                analytics.evaluatedSignals) *
                                100,
                            )
                          : 0}
                        %
                      </p>
                      <span className="text-[11px] text-muted-foreground">
                        of evaluated signals flagged
                      </span>
                    </div>
                    <div className="mt-2 h-2 overflow-hidden rounded-full bg-background">
                      <div
                        className="h-full rounded-full bg-red-400"
                        style={{
                          width: `${
                            analytics.evaluatedSignals > 0
                              ? Math.round(
                                  (analytics.flaggedSignals /
                                    analytics.evaluatedSignals) *
                                    100,
                                )
                              : 0
                          }%`,
                        }}
                      />
                    </div>
                  </div>
                  <p className="flex items-center gap-2 font-mono text-[11px] text-muted-foreground">
                    <Fingerprint className="size-3.5 text-neon" />
                    {analytics.flaggedSignals} flagged /{" "}
                    {analytics.evaluatedSignals} evaluated across all scans
                  </p>
                </div>
              </section>
            </div>

            {/* Timeline */}
            <section className="glass-card rounded-2xl p-5 sm:p-6">
              <h3 className="font-heading text-sm font-semibold text-foreground">
                Scans over time
              </h3>
              <p className="mt-0.5 text-xs text-muted-foreground">
                Last 14 days — total vs flagged scans
              </p>
              <div className="mt-4 h-64">
                <ResponsiveContainer width="100%" height="100%">
                  <AreaChart
                    data={analytics.timeline}
                    margin={{ top: 8, right: 8, left: -18, bottom: 0 }}
                  >
                    <defs>
                      <linearGradient id="gScans" x1="0" y1="0" x2="0" y2="1">
                        <stop offset="0%" stopColor={NEON} stopOpacity={0.35} />
                        <stop offset="100%" stopColor={NEON} stopOpacity={0} />
                      </linearGradient>
                      <linearGradient id="gFlagged" x1="0" y1="0" x2="0" y2="1">
                        <stop offset="0%" stopColor={RED} stopOpacity={0.4} />
                        <stop offset="100%" stopColor={RED} stopOpacity={0} />
                      </linearGradient>
                    </defs>
                    <CartesianGrid stroke="rgba(148,180,224,0.1)" vertical={false} />
                    <XAxis
                      dataKey="date"
                      tick={{ fill: "#8fa5c6", fontSize: 10, fontFamily: "JetBrains Mono, monospace" }}
                      tickLine={false}
                      axisLine={{ stroke: "rgba(148,180,224,0.15)" }}
                      tickFormatter={(v: string) => v.slice(5)}
                      interval="preserveStartEnd"
                    />
                    <YAxis
                      allowDecimals={false}
                      tick={{ fill: "#8fa5c6", fontSize: 10, fontFamily: "JetBrains Mono, monospace" }}
                      tickLine={false}
                      axisLine={false}
                    />
                    <Tooltip content={<ChartTip />} cursor={{ stroke: "rgba(0,229,255,0.25)" }} />
                    <Area
                      type="monotone"
                      dataKey="scans"
                      name="scans"
                      stroke={NEON}
                      strokeWidth={2}
                      fill="url(#gScans)"
                    />
                    <Area
                      type="monotone"
                      dataKey="flagged"
                      name="flagged"
                      stroke={RED}
                      strokeWidth={2}
                      fill="url(#gFlagged)"
                    />
                  </AreaChart>
                </ResponsiveContainer>
              </div>
            </section>

            {/* Top domains + confidence buckets */}
            <div className="grid gap-5 lg:grid-cols-2">
              <section className="glass-card rounded-2xl p-5 sm:p-6">
                <h3 className="font-heading text-sm font-semibold text-foreground">
                  Most-flagged domains
                </h3>
                <p className="mt-0.5 text-xs text-muted-foreground">
                  Hostnames with the most risky verdicts
                </p>
                {analytics.topDomains.length === 0 ? (
                  <p className="mt-6 rounded-lg border border-dashed border-border px-3 py-4 text-center font-mono text-xs text-muted-foreground">
                    No flagged domains yet.
                  </p>
                ) : (
                  <div className="mt-4 h-72">
                    <ResponsiveContainer width="100%" height="100%">
                      <BarChart
                        data={analytics.topDomains}
                        layout="vertical"
                        margin={{ top: 0, right: 24, left: 8, bottom: 0 }}
                      >
                        <CartesianGrid stroke="rgba(148,180,224,0.1)" horizontal={false} />
                        <XAxis
                          type="number"
                          allowDecimals={false}
                          tick={{ fill: "#8fa5c6", fontSize: 10, fontFamily: "JetBrains Mono, monospace" }}
                          tickLine={false}
                          axisLine={false}
                        />
                        <YAxis
                          type="category"
                          dataKey="hostname"
                          width={190}
                          tick={{ fill: "#8fa5c6", fontSize: 10, fontFamily: "JetBrains Mono, monospace" }}
                          tickLine={false}
                          axisLine={false}
                          tickFormatter={(v: string) =>
                            v.length > 26 ? `${v.slice(0, 24)}…` : v
                          }
                        />
                        <Tooltip content={<ChartTip />} cursor={{ fill: "rgba(0,229,255,0.06)" }} />
                        <Bar dataKey="flagged" name="flagged" radius={[0, 4, 4, 0]} barSize={16}>
                          {analytics.topDomains.map((d) => (
                            <Cell
                              key={d.hostname}
                              fill={d.flagged >= 5 ? RED : d.flagged >= 2 ? WARNING : NEON}
                            />
                          ))}
                        </Bar>
                      </BarChart>
                    </ResponsiveContainer>
                  </div>
                )}
              </section>

              <section className="glass-card rounded-2xl p-5 sm:p-6">
                <h3 className="font-heading text-sm font-semibold text-foreground">
                  Model confidence distribution
                </h3>
                <p className="mt-0.5 text-xs text-muted-foreground">
                  How decisive the engine was, per scan
                </p>
                <div className="mt-4 h-72">
                  <ResponsiveContainer width="100%" height="100%">
                    <BarChart
                      data={analytics.confidenceBuckets}
                      margin={{ top: 8, right: 8, left: -18, bottom: 0 }}
                    >
                      <CartesianGrid stroke="rgba(148,180,224,0.1)" vertical={false} />
                      <XAxis
                        dataKey="bucket"
                        tick={{ fill: "#8fa5c6", fontSize: 10, fontFamily: "JetBrains Mono, monospace" }}
                        tickLine={false}
                        axisLine={{ stroke: "rgba(148,180,224,0.15)" }}
                      />
                      <YAxis
                        allowDecimals={false}
                        tick={{ fill: "#8fa5c6", fontSize: 10, fontFamily: "JetBrains Mono, monospace" }}
                        tickLine={false}
                        axisLine={false}
                      />
                      <Tooltip content={<ChartTip />} cursor={{ fill: "rgba(0,229,255,0.06)" }} />
                      <Bar dataKey="count" name="scans" radius={[4, 4, 0, 0]} barSize={34}>
                        {analytics.confidenceBuckets.map((b, i) => (
                          <Cell key={b.bucket} fill={i >= 3 ? NEON : `${NEON}55`} />
                        ))}
                      </Bar>
                    </BarChart>
                  </ResponsiveContainer>
                </div>
                <p className="mt-2 flex items-center gap-2 font-mono text-[11px] text-muted-foreground">
                  <ShieldCheck className="size-3.5 text-safe" />
                  Higher confidence = stronger signal margin. Low-confidence
                  scans are mostly pages that couldn&apos;t be fetched.
                </p>
              </section>
            </div>
          </motion.div>
        )}
      </main>

      <footer className="border-t border-white/5 py-6">
        <p className="text-center font-mono text-[11px] text-muted-foreground">
          PhishGuard — academic demo · aggregates the last 5,000 scans ·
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
