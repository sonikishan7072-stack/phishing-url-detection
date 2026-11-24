import { httpRouter } from "convex/server";
import { httpAction } from "./_generated/server";
import { auth } from "./auth";
import { api } from "./_generated/api";
import { performScan, type ScanRecord } from "./scan";

const http = httpRouter();

auth.addHttpRoutes(http);

/* ------------------------------------------------------------------ */
/* Public REST API — shared by the web app and the Chrome extension    */
/* ------------------------------------------------------------------ */

const CORS_HEADERS = {
  "Access-Control-Allow-Origin": "*",
  "Access-Control-Allow-Methods": "GET, POST, OPTIONS",
  "Access-Control-Allow-Headers": "Content-Type",
};

function json(data: unknown, status = 200): Response {
  return new Response(JSON.stringify(data), {
    status,
    headers: { "content-type": "application/json", ...CORS_HEADERS },
  });
}

function corsPreflight(): Response {
  return new Response(null, { status: 204, headers: CORS_HEADERS });
}

function sessionIdOf(raw: unknown): string {
  return typeof raw === "string" && raw.trim() ? raw.trim() : "http-anon";
}

http.route({
  path: "/api/health",
  method: "GET",
  handler: httpAction(async () =>
    json({
      ok: true,
      service: "phishguard",
      version: "1.0.0",
      endpoints: ["POST /api/scan", "POST /api/scan/bulk"],
    }),
  ),
});

http.route({
  path: "/api/scan",
  method: "OPTIONS",
  handler: httpAction(async () => corsPreflight()),
});

/** POST /api/scan  { url, sessionId? } → { ok, scan } | { ok: false, error } */
http.route({
  path: "/api/scan",
  method: "POST",
  handler: httpAction(async (ctx, request) => {
    let body: unknown;
    try {
      body = await request.json();
    } catch {
      return json({ ok: false, error: "Request body must be valid JSON." }, 400);
    }
    const b = (body ?? {}) as { url?: unknown; sessionId?: unknown };
    if (typeof b.url !== "string" || !b.url.trim()) {
      return json({ ok: false, error: "Provide a non-empty 'url' string." }, 400);
    }

    const result = await performScan(b.url.trim(), sessionIdOf(b.sessionId), (scan) =>
      ctx.runMutation(api.scan.saveScan, { scan }),
    );
    return json(
      result.ok ? { ok: true, scan: result.scan } : { ok: false, error: result.error },
      result.ok ? 200 : 400,
    );
  }),
});

http.route({
  path: "/api/scan/bulk",
  method: "OPTIONS",
  handler: httpAction(async () => corsPreflight()),
});

/**
 * POST /api/scan/bulk  { urls: string[], sessionId? } → { ok, scanned, results }
 * Scans up to 100 URLs with limited concurrency; each result is a full scan
 * record or a per-URL error.
 */
http.route({
  path: "/api/scan/bulk",
  method: "POST",
  handler: httpAction(async (ctx, request) => {
    let body: unknown;
    try {
      body = await request.json();
    } catch {
      return json({ ok: false, error: "Request body must be valid JSON." }, 400);
    }
    const b = (body ?? {}) as { urls?: unknown; sessionId?: unknown };
    if (!Array.isArray(b.urls) || b.urls.length === 0) {
      return json({ ok: false, error: "Provide a non-empty 'urls' array." }, 400);
    }
    const urls = [
      ...new Set(
        b.urls
          .filter((u): u is string => typeof u === "string" && u.trim().length > 0)
          .map((u) => u.trim()),
      ),
    ].slice(0, 100);

    const sessionId = sessionIdOf(b.sessionId);
    const results: (
      | { ok: true; scan: ScanRecord }
      | { ok: false; url: string; error: string }
    )[] = new Array(urls.length);

    let cursor = 0;
    const worker = async () => {
      while (cursor < urls.length) {
        const i = cursor++;
        const url = urls[i];
        try {
          const r = await performScan(url, sessionId, (scan) =>
            ctx.runMutation(api.scan.saveScan, { scan }),
          );
          results[i] = r.ok
            ? { ok: true, scan: r.scan }
            : { ok: false, url, error: r.error };
        } catch (e) {
          results[i] = {
            ok: false,
            url,
            error: e instanceof Error ? e.message : "Scan failed.",
          };
        }
      }
    };

    await Promise.all(
      Array.from({ length: Math.min(4, urls.length) }, () => worker()),
    );

    return json({ ok: true, scanned: urls.length, results });
  }),
});

export default http;
