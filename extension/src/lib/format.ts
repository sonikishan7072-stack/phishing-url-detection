export type UrlValidation =
  | { ok: true; url: string; hostname: string }
  | { ok: false; error: string };

/** Client-side mirror of the backend URL normalizer. */
export function validateUrlInput(raw: string): UrlValidation {
  let s = (raw ?? "").trim().replace(/^["']|["']$/g, "");
  if (!s) return { ok: false, error: "Enter a URL to scan." };
  if (!/^[a-zA-Z][a-zA-Z0-9+.-]*:\/\//.test(s)) s = `https://${s}`;

  let u: URL;
  try {
    u = new URL(s);
  } catch {
    return { ok: false, error: "That doesn't look like a valid URL." };
  }
  if (u.protocol !== "http:" && u.protocol !== "https:") {
    return { ok: false, error: "Only http:// and https:// URLs can be scanned." };
  }
  const hostname = u.hostname.toLowerCase().replace(/\.$/, "");
  if (!hostname) return { ok: false, error: "The URL has no recognizable hostname." };
  if (!hostname.includes(".") && hostname !== "localhost") {
    return { ok: false, error: "The URL has no recognizable domain." };
  }
  return { ok: true, url: u.href, hostname };
}

/** "2m ago" style relative timestamps. */
export function timeAgo(ts: number): string {
  const diff = Math.max(0, Date.now() - ts);
  const s = Math.floor(diff / 1000);
  if (s < 60) return "just now";
  const m = Math.floor(s / 60);
  if (m < 60) return `${m}m ago`;
  const h = Math.floor(m / 60);
  if (h < 24) return `${h}h ago`;
  const d = Math.floor(h / 24);
  return `${d}d ago`;
}

export function formatClock(ts: number): string {
  return new Date(ts).toLocaleTimeString([], {
    hour: "2-digit",
    minute: "2-digit",
  });
}

export function formatDate(ts: number): string {
  return new Date(ts).toLocaleString([], {
    month: "short",
    day: "numeric",
    hour: "2-digit",
    minute: "2-digit",
  });
}

export function downloadJson(
  filename: string,
  data: Record<string, unknown>,
): void {
  const blob = new Blob([JSON.stringify(data, null, 2)], {
    type: "application/json",
  });
  const url = URL.createObjectURL(blob);
  const a = document.createElement("a");
  a.href = url;
  a.download = filename;
  document.body.appendChild(a);
  a.click();
  a.remove();
  setTimeout(() => URL.revokeObjectURL(url), 2000);
}
