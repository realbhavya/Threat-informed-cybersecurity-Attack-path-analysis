export async function api<T = any>(path: string, init: RequestInit = {}): Promise<T> {
  const key = localStorage.getItem("apiKey");
  const headers: Record<string, string> = { ...(init.headers as Record<string, string>) };
  if (key) headers["X-API-Key"] = key;
  if (init.body && !(init.body instanceof FormData)) headers["Content-Type"] = "application/json";
  const r = await fetch(`/api${path}`, { ...init, headers });
  if (r.status === 401) throw new Error("This app needs its API key: click API key in the top bar");
  if (!r.ok) {
    const body = await r.json().catch(() => ({}));
    throw new Error(body.detail ? JSON.stringify(body.detail) : `${r.status} ${r.statusText}`);
  }
  return r.json();
}

// EPSS tops out at 0.99999; rounding that to "100%" would claim certainty.
export const pct = (x: number | null | undefined) =>
  x == null ? "–" : x > 0.999 && x < 1 ? ">99.9%" : `${(x * 100).toFixed(x > 0 && x < 0.01 ? 2 : 1)}%`;

// Edge ids that are not CVEs: "IAM:src/role->dst" and "MOVE:src->dst#how".
export const moveName = (id: string, role = "instance role credentials") => id.replace(/^IAM:.*/, role).replace(/^MOVE:[^#]*#/, "");

export const sourceUrl = (id: string): string | null => {
  if (id.startsWith("CVE-")) return `https://nvd.nist.gov/vuln/detail/${id}`;
  if (/^T\d{4}/.test(id)) return `https://attack.mitre.org/techniques/${id.replace(".", "/")}/`;
  if (/^M1\d{3}$/.test(id)) return `https://attack.mitre.org/mitigations/${id}/`;
  return null;
};

// arg: the part of the hash after "/", e.g. #Asset/db-prod or #Worklist/owner=payments-team
export type PageProps = { arg: string; go: (page: string, arg?: string) => void };

export const TIER: Record<number, { label: string; color: string }> = {
  1: { label: "Fix now", color: "var(--route)" }, 2: { label: "This month", color: "var(--ochre)" },
  3: { label: "This quarter", color: "var(--ink-2)" }, 4: { label: "Backlog", color: "var(--ink-2)" },
};

const rtf = new Intl.RelativeTimeFormat("en", { numeric: "auto" });
export const ago = (iso: string | null | undefined) => {
  if (!iso) return "never";
  const s = (new Date(iso).getTime() - Date.now()) / 1000;
  for (const [unit, n] of [["day", 86400], ["hour", 3600], ["minute", 60]] as const)
    if (Math.abs(s) >= n) return rtf.format(Math.round(s / n), unit);
  return "just now";
};
export const day = (iso: string) => new Date(iso).toLocaleDateString("en", { day: "numeric", month: "short", year: "numeric" });

/** Save rows as CSV (Excel and Jira's CSV importer both read it). */
export function downloadCsv(name: string, rows: Record<string, unknown>[]) {
  if (!rows.length) return;
  const cols = Object.keys(rows[0]);
  const cell = (v: unknown) => `"${String(v ?? "").replace(/"/g, '""')}"`;
  const text = [cols.map(cell).join(","), ...rows.map((r) => cols.map((c) => cell(r[c])).join(","))].join("\r\n");
  const a = Object.assign(document.createElement("a"), { href: URL.createObjectURL(new Blob([text], { type: "text/csv" })), download: name });
  a.click();
  URL.revokeObjectURL(a.href);
}

// Design tokens resolved from styles.css, because Cytoscape can't read CSS variables. Cached: the theme never changes at runtime.
const tokens: Record<string, string> = {};
export const tok = (name: string) => (tokens[name] ||= getComputedStyle(document.documentElement).getPropertyValue(name).trim());
export const reducedMotion = () => window.matchMedia("(prefers-reduced-motion: reduce)").matches;
export const riskColor = (p: number) => tok(p >= 0.3 ? "--route" : p >= 0.05 ? "--ochre" : "--safe");

export const FRAMEWORK: Record<string, string> = {
  nist_800_53: "NIST 800-53", attack: "ATT&CK mitigation", d3fend: "D3FEND", aws: "AWS", patch: "Patch", iam: "IAM", move: "Access route",
};
