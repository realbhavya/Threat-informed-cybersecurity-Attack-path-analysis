import { useEffect, useMemo, useState } from "react";
import { api, day, downloadCsv, pct, sourceUrl, TIER, type PageProps } from "../api";

export type Finding = {
  asset: string; owner: string | null; zone: string; cve: string; kev: boolean; kev_due: string | null; ransomware: boolean;
  epss: number | null; cvss: number | null; summary: string; ports: (number | null)[];
  packages: { package: string; installed: string; fixed: string | null }[]; first_seen: string;
  tier: number; reason: string; due: string; days_left: number; past_kev_due: boolean; on_route: boolean;
  status: "open" | "accepted" | "false_positive"; note: string | null; until: string | null;
  llm_exploitable: boolean | null; llm_reason: string | null;
};

type ComponentCheckResult = { exploitable: boolean | null; reason: string; provider: string | null; at: string; cached: boolean };

/** A suggestion, not a verdict: asks the LLM whether the vulnerable part looks actually in use, or whether
 * only an unrelated part of the same package matched (e.g. a client library when the CVE needs a server).
 * Never changes the attack graph by itself — it only pre-fills the existing false-positive reason field. */
export function ComponentHint({ f, onUse }: { f: Finding; onUse: (reason: string) => void }) {
  const [res, setRes] = useState<ComponentCheckResult | null>(
    f.llm_exploitable === null ? null : { exploitable: f.llm_exploitable, reason: f.llm_reason ?? "", provider: null, at: "", cached: true });
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState("");
  const ask = (force: boolean) => {
    setBusy(true); setErr("");
    api<ComponentCheckResult>("/worklist/component-check", { method: "POST", body: JSON.stringify({ asset: f.asset, cve: f.cve, force }) })
      .then(setRes).catch((e) => setErr(e.message)).finally(() => setBusy(false));
  };
  if (!res) return <button className="ghost small" onClick={() => ask(false)} disabled={busy}>{busy ? "Asking…" : "Ask AI: is this really exploitable?"}</button>;
  return (
    <div className="callout small" style={{ borderLeftColor: res.exploitable === false ? "var(--safe)" : undefined }}>
      <p style={{ margin: 0 }}>
        <strong>{res.exploitable === false ? "AI suggestion: probably not exploitable" : res.exploitable === true ? "AI suggestion: looks exploitable" : "AI: not sure"}</strong>
        {res.cached && <span className="muted"> (cached)</span>}
      </p>
      <p className="muted" style={{ margin: "0.25rem 0" }}>{res.reason}</p>
      <div className="row">
        {res.exploitable === false && <button className="linkish" onClick={() => onUse(`AI suggested (unconfirmed): ${res.reason}`)}>Use as false-positive reason</button>}
        <button className="linkish" onClick={() => ask(true)} disabled={busy}>{busy ? "Asking…" : "Ask again"}</button>
      </div>
      {err && <span className="error">{err}</span>}
    </div>
  );
}

const PAGE = 100;
const unowned = (o: string | null) => o ?? "Unassigned";

export const fixText = (f: Finding) =>
  f.packages.map((p) => (p.fixed ? `${p.package} ${p.installed} to ${p.fixed.split(",")[0]}` : `${p.package} ${p.installed} (no fix yet)`)).join("; ");

export function DueCell({ f }: { f: Finding }) {
  if (f.status !== "open") return <span className="muted">–</span>;
  const late = f.days_left < 0;
  return (
    <span className="due" style={{ color: late ? "var(--route)" : f.days_left <= 7 ? "var(--ochre)" : undefined, fontWeight: late ? 700 : 400 }}>
      {day(f.due)}<br /><span className="small">{late ? `${-f.days_left} days overdue` : f.days_left === 0 ? "due today" : `${f.days_left} days left`}</span>
    </span>
  );
}

/** Ticket rows for a CSV import into Jira, ServiceNow or a spreadsheet. */
export const ticket = (f: Finding) => ({
  Summary: `${f.cve} on ${f.asset}`, Priority: `P${f.tier} ${TIER[f.tier].label}`, "Due date": f.due,
  Assignee: unowned(f.owner), Asset: f.asset, CVE: f.cve, "Why it matters": f.reason,
  "Exploited in the wild": f.kev ? "yes" : "no", EPSS: f.epss ?? "", Fix: fixText(f),
  Description: f.summary, Link: sourceUrl(f.cve) ?? "",
});

export function StatusForm({ f, done, prefillReason }: { f: Finding; done: () => void; prefillReason?: string }) {
  const [status, setStatus] = useState<"accepted" | "false_positive">("accepted");
  const [note, setNote] = useState("");
  useEffect(() => { if (prefillReason) { setStatus("false_positive"); setNote(prefillReason); } }, [prefillReason]);
  const [until, setUntil] = useState(() => new Date(Date.now() + 90 * 864e5).toISOString().slice(0, 10));
  const [err, setErr] = useState("");
  const save = (s: string) => api("/findings/status", { method: "PUT", body: JSON.stringify({ asset: f.asset, cve: f.cve, status: s, note, until: s === "accepted" ? until : null }) })
    .then(done).catch((e) => setErr(e.message));
  if (f.status !== "open") return (
    <div className="row">
      <span>{f.status === "accepted" ? `Risk accepted until ${f.until ? day(f.until) : "further notice"}` : "Marked false positive"}: “{f.note}”</span>
      <button className="ghost small" onClick={() => save("open")}>Reopen</button>
    </div>
  );
  return (
    <form className="status-form" onSubmit={(e) => { e.preventDefault(); save(status); }}>
      <fieldset>
        <legend className="small muted">Take {f.cve} on {f.asset} off the queue</legend>
        <label><input type="radio" checked={status === "accepted"} onChange={() => setStatus("accepted")} /> Accept the risk</label>
        <label><input type="radio" checked={status === "false_positive"} onChange={() => setStatus("false_positive")} /> False positive (it isn't really there)</label>
      </fieldset>
      <label>Reason <input required value={note} onChange={(e) => setNote(e.target.value)} placeholder={status === "accepted" ? "e.g. WAF rule blocks this exploit; replacing host in Q1" : "e.g. package is installed but the service is disabled"} /></label>
      {status === "accepted" && <label>Review by <input type="date" value={until} onChange={(e) => setUntil(e.target.value)} /></label>}
      <button type="submit">{status === "accepted" ? "Accept risk" : "Mark false positive"}</button>
      {status === "false_positive" && <span className="small muted">False positives are removed from attack routes.</span>}
      {err && <span className="error">{err}</span>}
    </form>
  );
}

export default function Worklist({ arg, go }: PageProps) {
  const init = new URLSearchParams(arg);
  const [rows, setRows] = useState<Finding[] | null>(null);
  const [err, setErr] = useState("");
  const [q, setQ] = useState(init.get("q") ?? "");
  const [tier, setTier] = useState(init.get("tier") ?? "");
  const [owner, setOwner] = useState(init.get("owner") ?? "");
  const [status, setStatus] = useState("open");
  const [kevOnly, setKevOnly] = useState(false);
  const [shown, setShown] = useState(PAGE);
  const [editing, setEditing] = useState<string | null>(null);
  const [prefill, setPrefill] = useState<string>("");

  const load = () => api<Finding[]>("/worklist").then(setRows).catch((e) => setErr(`Couldn't load the worklist: ${e.message}`));
  useEffect(() => { load(); }, []);

  const filtered = useMemo(() => (rows ?? []).filter((f) =>
    (status === "all" || f.status === status) && (!tier || String(f.tier) === tier) && (!owner || unowned(f.owner) === owner) &&
    (!kevOnly || f.kev) &&
    (!q || `${f.cve} ${f.asset} ${f.packages.map((p) => p.package).join(" ")}`.toLowerCase().includes(q.toLowerCase()))), [rows, q, tier, owner, status, kevOnly]);

  const owners = useMemo(() => {
    const m = new Map<string, { p1: number; p2: number; overdue: number; open: number }>();
    for (const f of rows ?? []) {
      if (f.status !== "open") continue;
      const o = m.get(unowned(f.owner)) ?? { p1: 0, p2: 0, overdue: 0, open: 0 };
      o.open++; if (f.tier === 1) o.p1++; if (f.tier === 2) o.p2++; if (f.days_left < 0) o.overdue++;
      m.set(unowned(f.owner), o);
    }
    return [...m.entries()].sort((a, b) => b[1].p1 - a[1].p1 || b[1].p2 - a[1].p2);
  }, [rows]);

  if (err) return <p className="error">{err}</p>;
  if (!rows) return <p className="muted">Ranking findings against attack routes…</p>;
  const open = rows.filter((f) => f.status === "open");
  const p1 = open.filter((f) => f.tier === 1).length;

  return (
    <>
      <header className="page-head">
        <div>
          <h1>Worklist</h1>
          <p className="lede">
            {p1} of {open.length.toLocaleString()} open findings need fixing this week. Findings are ranked by what they do for an attacker’s
            route to your crown jewels, then by active exploitation and EPSS.
          </p>
        </div>
      </header>

      <section>
        <h2>By owner</h2>
        <table className="dense">
          <thead><tr><th>Owner</th><th className="num">Fix now</th><th className="num">This month</th><th className="num">Overdue</th><th className="num">Open</th><th /></tr></thead>
          <tbody>
            {owners.map(([o, c]) => (
              <tr key={o} className={owner === o ? "selected" : ""}>
                <td><button className="linkish" onClick={() => { setOwner(owner === o ? "" : o); setShown(PAGE); }}>{o}</button></td>
                <td className="num" style={{ color: c.p1 ? "var(--route)" : undefined, fontWeight: c.p1 ? 700 : 400 }}>{c.p1}</td>
                <td className="num">{c.p2}</td>
                <td className="num" style={{ color: c.overdue ? "var(--route)" : undefined }}>{c.overdue}</td>
                <td className="num">{c.open}</td>
                <td className="num"><button className="linkish small" onClick={() => downloadCsv(`worklist-${o}.csv`,
                  open.filter((f) => unowned(f.owner) === o && f.tier <= 2).map(ticket))}>Export tickets</button></td>
              </tr>
            ))}
          </tbody>
        </table>
        <p className="small muted">Exported tickets cover Fix now and This month findings, as CSV for Jira, ServiceNow or a spreadsheet.</p>
      </section>

      <section>
        <div className="filters">
          <input type="search" placeholder="CVE, asset or package" aria-label="Filter findings" value={q} onChange={(e) => { setQ(e.target.value); setShown(PAGE); }} />
          <select aria-label="Priority" value={tier} onChange={(e) => { setTier(e.target.value); setShown(PAGE); }}>
            <option value="">All priorities</option>
            {[1, 2, 3, 4].map((t) => <option key={t} value={t}>{TIER[t].label}</option>)}
          </select>
          <select aria-label="Owner" value={owner} onChange={(e) => { setOwner(e.target.value); setShown(PAGE); }}>
            <option value="">All owners</option>
            {owners.map(([o]) => <option key={o}>{o}</option>)}
          </select>
          <select aria-label="Status" value={status} onChange={(e) => { setStatus(e.target.value); setShown(PAGE); }}>
            <option value="open">Open</option><option value="accepted">Risk accepted</option><option value="false_positive">False positives</option><option value="all">All</option>
          </select>
          <label><input type="checkbox" checked={kevOnly} onChange={(e) => setKevOnly(e.target.checked)} /> Exploited now only</label>
          <span className="spacer" />
          <span className="muted small">{filtered.length.toLocaleString()} findings</span>
          <button className="ghost small" onClick={() => downloadCsv("worklist.csv", filtered.map(ticket))} disabled={!filtered.length}>Export CSV</button>
        </div>

        <table className="dense worklist">
          <thead><tr><th>Priority</th><th>Finding</th><th>Asset</th><th>Why it matters</th><th>Fix</th><th className="num">EPSS</th><th>Due</th><th /></tr></thead>
          <tbody>
            {filtered.slice(0, shown).map((f) => {
              const key = `${f.asset}|${f.cve}`;
              return [
                <tr key={key}>
                  <td><span className="tier" style={{ "--c": TIER[f.tier].color } as React.CSSProperties}>{TIER[f.tier].label}</span></td>
                  <td>
                    <a href={sourceUrl(f.cve)!} target="_blank" rel="noreferrer"><strong>{f.cve}</strong></a>
                    {f.kev && <span className="tag kev" title={f.kev_due ? `CISA deadline ${day(f.kev_due)}` : undefined}>exploited now</span>}
                    {f.ransomware && <span className="tag kev">ransomware</span>}
                  </td>
                  <td><a href={`#Asset/${encodeURIComponent(f.asset)}`}>{f.asset}</a><br /><span className="small muted">{unowned(f.owner)}</span></td>
                  <td className="why">{f.reason}</td>
                  <td className="fix small">{fixText(f) || <span className="muted">See advisory</span>}</td>
                  <td className="num">{pct(f.epss)}</td>
                  <td><DueCell f={f} /></td>
                  <td className="num"><button className="linkish small" aria-expanded={editing === key} onClick={() => { setPrefill(""); setEditing(editing === key ? null : key); }}>
                    {f.status === "open" ? "Triage" : "Details"}</button></td>
                </tr>,
                editing === key && (
                  <tr key={key + "-edit"} className="edit-row"><td colSpan={8}>
                    {f.summary && <p className="small" style={{ maxWidth: "80ch" }}>{f.summary}</p>}
                    {f.status === "open" && <ComponentHint f={f} onUse={setPrefill} />}
                    <StatusForm f={f} done={() => { setEditing(null); load(); }} prefillReason={prefill} />
                  </td></tr>
                ),
              ];
            })}
          </tbody>
        </table>
        {filtered.length === 0 && <p className="muted">No findings match. Clear a filter to see more.</p>}
        {filtered.length > shown && <button className="ghost" style={{ marginTop: "1rem" }} onClick={() => setShown(shown + PAGE)}>Show {Math.min(PAGE, filtered.length - shown)} more</button>}
        {tier === "" && status === "open" && (
          <p className="small muted">Fix now: best exploit on a route to a crown jewel, or exploited in the wild and reachable (7 days). This month: usable on a route, exploited, or likely to be exploited and reachable (30 days). This quarter: reachable (90 days). Backlog: no known route (180 days). Deadlines count from when a scanner first reported the finding.</p>
        )}
      </section>
      <p className="no-print"><button className="linkish" onClick={() => go("Controls")}>See which controls remove the most risk at once</button></p>
    </>
  );
}
