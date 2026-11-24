import { v } from "convex/values";
import { action, mutation, query } from "./_generated/server";
import { api } from "./_generated/api";
import type { Doc } from "./_generated/dataModel";
import {
  DomainInfo,
  Feature,
  InferenceResult,
  ScanError,
  extractContentFeatures,
  extractDomainFeatures,
  extractLexicalFeatures,
  infer,
  isIpLiteral,
  parseTarget,
  titleBaitPhrases,
} from "./features";

export type Verdict = "safe" | "suspicious" | "malicious";

export interface ScanRecord {
  id: string;
  url: string;
  hostname: string;
  verdict: Verdict;
  threatScore: number;
  confidence: number;
  model: string;
  latencyMs: number;
  evaluated: number;
  total: number;
  flagged: number;
  features: Feature[];
  createdAt: number;
}

export type ScanUrlResult =
  | { ok: true; scan: ScanRecord }
  | { ok: false; error: string };

const LOOKUP_TIMEOUT_MS = 2000;
const PAGE_FETCH_TIMEOUT_MS = 2600;
const MAX_PAGE_BYTES = 200_000;

async function fetchWithTimeout(
  url: string,
  timeoutMs: number,
  init?: RequestInit,
): Promise<Response> {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);
  try {
    return await fetch(url, { ...init, signal: controller.signal });
  } finally {
    clearTimeout(timer);
  }
}

function isPrivateHostname(hostname: string): boolean {
  const h = hostname.toLowerCase().replace(/\.$/, "");
  if (
    h === "localhost" ||
    h.endsWith(".localhost") ||
    h.endsWith(".local") ||
    h.endsWith(".internal")
  ) {
    return true;
  }
  if (h.includes(":")) return true; // IPv6 — skip fetch
  const m = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/.exec(h);
  if (!m) return false;
  const a = Number(m[1]);
  const b = Number(m[2]);
  return (
    a === 0 ||
    a === 10 ||
    a === 127 ||
    (a === 100 && b >= 64 && b <= 127) ||
    (a === 169 && b === 254) ||
    (a === 172 && b >= 16 && b <= 31) ||
    (a === 192 && b === 168)
  );
}

/** WHOIS age via the free, keyless RDAP bootstrap service. */
async function rdapLookup(
  domain: string | null,
): Promise<{ ageDays: number; date: string } | null> {
  if (!domain || isIpLiteral(domain)) return null;
  try {
    const res = await fetchWithTimeout(
      `https://rdap.org/domain/${encodeURIComponent(domain)}`,
      LOOKUP_TIMEOUT_MS,
      {
        redirect: "follow",
        headers: { accept: "application/rdap+json, application/json" },
      },
    );
    if (!res.ok) return null;
    const data = (await res.json()) as {
      events?: { eventAction?: string; eventDate?: string }[];
    };
    const registration = (data.events ?? []).find(
      (e) => e.eventAction === "registration",
    );
    if (!registration?.eventDate) return null;
    const registered = new Date(registration.eventDate);
    if (Number.isNaN(registered.getTime())) return null;
    const ageDays = Math.max(
      0,
      Math.floor((Date.now() - registered.getTime()) / 86_400_000),
    );
    return { ageDays, date: registration.eventDate };
  } catch {
    return null;
  }
}

/** DNS resolution via Cloudflare DNS-over-HTTPS (keyless). */
async function dnsLookup(hostname: string): Promise<boolean | null> {
  try {
    const res = await fetchWithTimeout(
      `https://cloudflare-dns.com/dns-query?name=${encodeURIComponent(hostname)}&type=A`,
      LOOKUP_TIMEOUT_MS,
      { headers: { accept: "application/dns-json" } },
    );
    if (!res.ok) return null;
    const data = (await res.json()) as { Status?: number; Answer?: unknown[] };
    if (data.Status === 0) return Array.isArray(data.Answer) && data.Answer.length > 0;
    return false;
  } catch {
    return null;
  }
}

/** Fetch the live page HTML (SSRF-guarded, size-capped, fail-soft). */
async function fetchPage(
  url: string,
): Promise<{ html: string | null; httpsOk: boolean | null; isHttps: boolean }> {
  try {
    const u = new URL(url);
    if (isPrivateHostname(u.hostname)) {
      return { html: null, httpsOk: null, isHttps: u.protocol === "https:" };
    }
    const res = await fetchWithTimeout(url, PAGE_FETCH_TIMEOUT_MS, {
      redirect: "follow",
      headers: {
        "user-agent": "PhishGuard/1.0 (+academic phishing demo)",
        accept: "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
      },
    });
    const isHttps = u.protocol === "https:";
    if (!res.ok) return { html: null, httpsOk: false, isHttps };
    const text = await res.text();
    return {
      html: text.slice(0, MAX_PAGE_BYTES),
      httpsOk: true,
      isHttps,
    };
  } catch {
    return { html: null, httpsOk: null, isHttps: url.startsWith("https:") };
  }
}

export const saveScan = mutation({
  args: {
    scan: v.object({
      sessionId: v.string(),
      url: v.string(),
      hostname: v.string(),
      verdict: v.union(
        v.literal("safe"),
        v.literal("suspicious"),
        v.literal("malicious"),
      ),
      threatScore: v.number(),
      confidence: v.number(),
      model: v.string(),
      latencyMs: v.number(),
      evaluated: v.number(),
      total: v.number(),
      flagged: v.number(),
      features: v.array(
        v.object({
          key: v.string(),
          name: v.string(),
          category: v.union(
            v.literal("address"),
            v.literal("domain"),
            v.literal("content"),
          ),
          value: v.number(),
          level: v.union(
            v.literal("suspicious"),
            v.literal("neutral"),
            v.literal("legitimate"),
          ),
          detail: v.string(),
          weight: v.number(),
        }),
      ),
      createdAt: v.number(),
    }),
  },
  handler: async (ctx, { scan }) => {
    return await ctx.db.insert("scans", scan);
  },
});

export interface ScanInput {
  sessionId: string;
  url: string;
  hostname: string;
  verdict: Verdict;
  threatScore: number;
  confidence: number;
  model: string;
  latencyMs: number;
  evaluated: number;
  total: number;
  flagged: number;
  features: Feature[];
  createdAt: number;
}

function toRecord(d: Doc<"scans">): ScanRecord {
  return {
    id: d._id,
    url: d.url,
    hostname: d.hostname,
    verdict: d.verdict,
    threatScore: d.threatScore,
    confidence: d.confidence,
    model: d.model,
    latencyMs: d.latencyMs,
    evaluated: d.evaluated,
    total: d.total,
    flagged: d.flagged,
    features: d.features,
    createdAt: d.createdAt,
  };
}

/**
 * Shared scan pipeline: normalize → extract 30+ signals across the address
 * bar, domain records and live page content → run inference → persist.
 *
 * Used by the `scanUrl` action (web app) and the public HTTP actions
 * (`POST /api/scan`, `POST /api/scan/bulk`) that power the Chrome extension.
 * All external lookups fail soft; `persist` writes the record and returns id.
 */
export async function performScan(
  url: string,
  sessionId: string,
  persist: (scan: ScanInput) => Promise<string>,
): Promise<ScanUrlResult> {
  const started = Date.now();

  let parsed;
  try {
    parsed = parseTarget(url);
  } catch (err) {
    return {
      ok: false,
      error: err instanceof ScanError ? err.message : "Invalid URL.",
    };
  }

  const lexical = extractLexicalFeatures(parsed);

  const [rdap, dns, page] = await Promise.all([
    rdapLookup(parsed.domain),
    dnsLookup(parsed.hostname),
    fetchPage(parsed.url),
  ]);

  const domainInfo: DomainInfo = {
    rdapAgeDays: rdap?.ageDays ?? null,
    rdapRegisteredDate: rdap?.date ?? null,
    dnsExists: dns,
    httpsOk: page.httpsOk,
    isHttps: page.isHttps,
  };

  const domain = extractDomainFeatures(domainInfo);

  let content: Feature[] = [];
  if (page.html) {
    const bait = titleBaitPhrases(
      /<title[^>]*>([\s\S]*?)<\/title>/i.exec(page.html)?.[1]?.trim() ?? null,
    );
    content = extractContentFeatures(page.html, parsed.url, bait);
  }

  const features = [...lexical, ...domain, ...content];
  const result: InferenceResult = infer(features);

  const createdAt = Date.now();
  const scan: ScanInput = {
    sessionId,
    url: parsed.url,
    hostname: parsed.hostname,
    verdict: result.verdict,
    threatScore: result.threatScore,
    confidence: result.confidence,
    model: result.model,
    latencyMs: createdAt - started,
    evaluated: result.evaluated,
    total: result.total,
    flagged: result.flagged,
    features,
    createdAt,
  };
  const id = await persist(scan);

  return {
    ok: true,
    scan: { id, ...scan },
  };
}

/** Scan a single URL end-to-end and persist it to the session history. */
export const scanUrl = action({
  args: { url: v.string(), sessionId: v.string() },
  handler: async (ctx, { url, sessionId }): Promise<ScanUrlResult> =>
    performScan(url, sessionId, async (scan) => {
      const id = await ctx.runMutation(api.scan.saveScan, { scan });
      return id;
    }),
});

/** Session-scoped history: last 20 scans for this anonymous session. */
export const getRecentScans = query({
  args: { sessionId: v.string() },
  handler: async (ctx, { sessionId }): Promise<ScanRecord[]> => {
    const docs = await ctx.db
      .query("scans")
      .withIndex("by_session", (q) => q.eq("sessionId", sessionId))
      .order("desc")
      .take(20);
    return docs.map(toRecord);
  },
});

/** Public lookup for shareable scan links (/scan?id=…). */
export const getScanById = query({
  args: { id: v.id("scans") },
  handler: async (ctx, { id }): Promise<ScanRecord | null> => {
    const doc = await ctx.db.get(id);
    return doc ? toRecord(doc) : null;
  },
});

/* ------------------------------------------------------------------ */
/* Analytics                                                           */
/* ------------------------------------------------------------------ */

export interface Analytics {
  total: number;
  sessions: number;
  safe: number;
  suspicious: number;
  malicious: number;
  flagged: number;
  avgThreat: number;
  avgConfidence: number;
  flaggedSignals: number;
  evaluatedSignals: number;
  topDomains: { hostname: string; scans: number; flagged: number }[];
  confidenceBuckets: { bucket: string; count: number }[];
  timeline: { date: string; scans: number; flagged: number }[];
}

const CONFIDENCE_BUCKETS = [
  { label: "0–20", min: 0, max: 20 },
  { label: "21–40", min: 21, max: 40 },
  { label: "41–60", min: 41, max: 60 },
  { label: "61–80", min: 61, max: 80 },
  { label: "81–100", min: 81, max: 100 },
];

/** Aggregated stats for the analytics dashboard (demo — last 5000 scans). */
export const getAnalytics = query({
  args: {},
  handler: async (ctx): Promise<Analytics> => {
    const docs = await ctx.db.query("scans").order("desc").take(5000);

    const sessions = new Set<string>();
    let safe = 0;
    let suspicious = 0;
    let malicious = 0;
    let threatSum = 0;
    let confSum = 0;
    let flaggedSignals = 0;
    let evaluatedSignals = 0;
    const domainMap = new Map<string, { scans: number; flagged: number }>();
    const bucketCounts = CONFIDENCE_BUCKETS.map((b) => ({ ...b, count: 0 }));

    // Last 14 days, oldest → newest.
    const now = Date.now();
    const timeline: Analytics["timeline"] = [];
    for (let i = 13; i >= 0; i--) {
      const d = new Date(now - i * 86_400_000);
      timeline.push({
        date: d.toISOString().slice(0, 10),
        scans: 0,
        flagged: 0,
      });
    }
    const dayIndex = new Map(timeline.map((d, i) => [d.date, i]));

    for (const doc of docs) {
      sessions.add(doc.sessionId);
      if (doc.verdict === "safe") safe += 1;
      else if (doc.verdict === "suspicious") suspicious += 1;
      else malicious += 1;
      threatSum += doc.threatScore;
      confSum += doc.confidence;
      flaggedSignals += doc.flagged;
      evaluatedSignals += doc.evaluated;

      const entry = domainMap.get(doc.hostname) ?? { scans: 0, flagged: 0 };
      entry.scans += 1;
      if (doc.verdict !== "safe") entry.flagged += 1;
      domainMap.set(doc.hostname, entry);

      const bucket = bucketCounts.find(
        (b) => doc.confidence >= b.min && doc.confidence <= b.max,
      );
      if (bucket) bucket.count += 1;

      const key = new Date(doc.createdAt).toISOString().slice(0, 10);
      const idx = dayIndex.get(key);
      if (idx !== undefined) {
        timeline[idx].scans += 1;
        if (doc.verdict !== "safe") timeline[idx].flagged += 1;
      }
    }

    const total = docs.length;
    const topDomains = [...domainMap.entries()]
      .map(([hostname, v]) => ({ hostname, ...v }))
      .sort((a, b) => b.flagged - a.flagged || b.scans - a.scans)
      .slice(0, 8);

    return {
      total,
      sessions: sessions.size,
      safe,
      suspicious,
      malicious,
      flagged: suspicious + malicious,
      avgThreat: total ? Math.round(threatSum / total) : 0,
      avgConfidence: total ? Math.round(confSum / total) : 0,
      flaggedSignals,
      evaluatedSignals,
      topDomains,
      confidenceBuckets: bucketCounts.map((b) => ({
        bucket: b.label,
        count: b.count,
      })),
      timeline,
    };
  },
});
