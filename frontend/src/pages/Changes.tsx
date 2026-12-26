import { useEffect, useState } from "react";
import { ago, api, day, pct, riskColor, sourceUrl, TIER, type PageProps } from "../api";

type Snap = { id: string; at: string; reason: string; org_exposure: number; findings: number; kev: number };
type Diff = {
  since: { id: string; at: string; reason: string } | null;
  exposure: { before: number; after: number };
  targets: { id: string; before: number; after: number }[];
  new_kev: { id: string; name?: string; added?: string; due?: string; ransomware?: boolean; assets: string[] }[];
  new_findings: { asset: string; cve: string; tier: number; reason: string; kev: boolean; epss: number | null; owner: string | null }[];
  fixed_findings: { asset: string; cve: string }[];
  new_routes: string[][]; closed_routes: string[][];
  epss_jumps: { cve: string; before: number; after: number; assets: string[] }[];
};

const route = (nodes: string[]) => nodes.map((n) => (n === "INTERNET" ? "Internet" : n)).join(" to ");
const CveLink = ({ id }: { id: string }) => <a href={sourceUrl(id)!} target="_blank" rel="noreferrer">{id}</a>;

/** Exposure over time: one series, so no legend; hover shows each snapshot. */
function Trend({ points }: { points: { at: string; v: number; label: string }[] }) {
  const [hover, setHover] = useState<number | null>(null);
  const W = 720, H = 200, L = 48, R = 16, T = 12, B = 28;
  const t0 = new Date(points[0].at).getTime(), t1 = new Date(points[points.length - 1].at).getTime();
  const max = Math.max(...points.map((p) => p.v), 0.01) * 1.25;
  const x = (at: string) => L + (t1 === t0 ? (W - L - R) / 2 : ((new Date(at).getTime() - t0) / (t1 - t0)) * (W - L - R));
  const y = (v: number) => T + (1 - v / max) * (H - T - B);
  const ticks = [0, max / 2, max];
  const near = (px: number) => points.reduce((best, p, i) => (Math.abs(x(p.at) - px) < Math.abs(x(points[best].at) - px) ? i : best), 0);
  const h = hover == null ? null : points[hover];
  return (
    <div className="trend">
      <svg viewBox={`0 0 ${W} ${H}`} role="img" aria-label={`Overall exposure over time, from ${pct(points[0].v)} to ${pct(points[points.length - 1].v)}. Table below.`}
        onMouseMove={(e) => { const r = e.currentTarget.getBoundingClientRect(); setHover(near(((e.clientX - r.left) / r.width) * W)); }}
        onMouseLeave={() => setHover(null)}>
        {ticks.map((v) => (
          <g key={v}><line x1={L} x2={W - R} y1={y(v)} y2={y(v)} className="grid" /><text x={L - 8} y={y(v) + 4} textAnchor="end" className="axis">{pct(v)}</text></g>
        ))}
        <text x={L} y={H - 8} className="axis">{day(points[0].at)}</text>
        <text x={W - R} y={H - 8} textAnchor="end" className="axis">now</text>
        <polyline fill="none" stroke="var(--ink)" strokeWidth={2} strokeLinejoin="round" points={points.map((p) => `${x(p.at)},${y(p.v)}`).join(" ")} />
        {h && <line x1={x(h.at)} x2={x(h.at)} y1={T} y2={H - B} className="crosshair" />}
        {points.map((p, i) => <circle key={i} cx={x(p.at)} cy={y(p.v)} r={i === hover ? 6 : 4} fill={riskColor(p.v)} stroke="var(--sheet)" strokeWidth={2} />)}
      </svg>
      {h && (
        <div className="tooltip" style={{ left: `${(x(h.at) / W) * 100}%` }}>
          <strong>{pct(h.v)}</strong><br /><span className="small">{h.label}</span><br /><span className="small muted">{new Date(h.at).toLocaleString()}</span>
        </div>
      )}
    </div>
  );
}

export default function Changes(_: PageProps) {
  const [snaps, setSnaps] = useState<Snap[] | null>(null);
  const [since, setSince] = useState("");
  const [d, setD] = useState<Diff | null>(null);
  const [err, setErr] = useState("");
  const [note, setNote] = useState("");

  const loadSnaps = () => api<Snap[]>("/history").then(setSnaps).catch((e) => setErr(e.message));
  useEffect(() => { loadSnaps(); }, []);
  useEffect(() => {
    setD(null);
    api<Diff>(`/changes${since ? `?since=${encodeURIComponent(since)}` : ""}`).then(setD).catch((e) => setErr(`Couldn't compare: ${e.message}`));
  }, [since]);

  const save = () => api("/history", { method: "POST" }).then((r) => { setNote(r.skipped ? "Nothing changed since the latest snapshot, so none was saved." : "Snapshot saved."); loadSnaps(); });

  if (err) return <p className="error">{err}</p>;
  if (!snaps || !d) return <p className="muted">Comparing with the last snapshot…</p>;
  if (!d.since) return (
    <>
      <header className="page-head"><div><h1>What changed</h1>
        <p className="lede">A snapshot is saved before every threat-data sync and every import, so this page can show what each one changed. There are none yet.</p></div></header>
      <button onClick={save}>Save a snapshot now</button> {note && <span className="muted">{note}</span>}
    </>
  );

  const up = d.exposure.after > d.exposure.before + 1e-9, down = d.exposure.after < d.exposure.before - 1e-9;
  const quiet = !d.new_kev.length && !d.new_findings.length && !d.fixed_findings.length && !d.new_routes.length && !d.closed_routes.length && !d.epss_jumps.length;
  const points = [...snaps.map((s) => ({ at: s.at, v: s.org_exposure, label: s.reason })), { at: new Date().toISOString(), v: d.exposure.after, label: "Now" }];
  const p1 = d.new_findings.filter((f) => f.tier === 1).length;

  return (
    <>
      <header className="page-head">
        <div>
          <h1>What changed</h1>
          <p className="lede">
            Since the snapshot taken {d.since.reason.toLowerCase()} {ago(d.since.at)}, overall exposure{" "}
            {up ? <>rose from {pct(d.exposure.before)} to <strong style={{ color: "var(--route)" }}>{pct(d.exposure.after)}</strong></>
              : down ? <>fell from {pct(d.exposure.before)} to <strong style={{ color: "var(--safe)" }}>{pct(d.exposure.after)}</strong></>
              : <>held at {pct(d.exposure.after)}</>}.
          </p>
        </div>
        <div className="actions">
          <label>Compare with <select value={since || d.since.id} onChange={(e) => setSince(e.target.value)}>
            {[...snaps].reverse().map((s) => <option key={s.id} value={s.id}>{day(s.at)}, {s.reason.toLowerCase()}</option>)}
          </select></label>
          <button className="ghost small" onClick={save}>Save a snapshot</button>
        </div>
      </header>
      {note && <p className="muted small">{note}</p>}

      {points.length >= 2 && (
        <section>
          <h2>Overall exposure over time</h2>
          <Trend points={points} />
          <details><summary className="small">Show as a table</summary>
            <table className="dense"><thead><tr><th>When</th><th>Saved</th><th className="num">Exposure</th><th className="num">Findings</th><th className="num">Exploited now</th></tr></thead>
              <tbody>{[...snaps].reverse().map((s) => <tr key={s.id}><td>{new Date(s.at).toLocaleString()}</td><td>{s.reason}</td><td className="num">{pct(s.org_exposure)}</td><td className="num">{s.findings.toLocaleString()}</td><td className="num">{s.kev}</td></tr>)}</tbody>
            </table>
          </details>
        </section>
      )}

      {quiet && <p>No new exploited vulnerabilities, findings, routes or EPSS jumps since then.</p>}

      {d.new_kev.length > 0 && (
        <section>
          <h2>Newly exploited in the wild</h2>
          <p className="muted">CISA added these to its Known Exploited Vulnerabilities catalog, or a scan found them, since the snapshot.</p>
          <table className="dense"><thead><tr><th>Vulnerability</th><th>Added by CISA</th><th>CISA deadline</th><th>On</th></tr></thead>
            <tbody>{d.new_kev.map((k) => (
              <tr key={k.id}><td><CveLink id={k.id} /> {k.ransomware && <span className="tag kev">ransomware</span>}<br /><span className="small muted">{k.name}</span></td>
                <td>{k.added ? day(k.added) : "–"}</td><td>{k.due ? day(k.due) : "–"}</td>
                <td>{k.assets.map((a, i) => <span key={a}>{i > 0 && ", "}<a href={`#Asset/${encodeURIComponent(a)}`}>{a}</a></span>)}</td></tr>
            ))}</tbody></table>
        </section>
      )}

      {(d.new_routes.length > 0 || d.closed_routes.length > 0) && (
        <section>
          <h2>Attack routes</h2>
          <ul className="plain">
            {d.new_routes.map((r) => <li key={"n" + r.join()}><span className="tag kev">new</span> {route(r)}</li>)}
            {d.closed_routes.map((r) => <li key={"c" + r.join()}><span className="tag fw">closed</span> {route(r)}</li>)}
          </ul>
          <table className="dense" style={{ maxWidth: 560 }}><thead><tr><th>Crown jewel</th><th className="num">Before</th><th className="num">Now</th></tr></thead>
            <tbody>{d.targets.map((t) => <tr key={t.id}><td>{t.id}</td><td className="num">{pct(t.before)}</td><td className="num" style={{ color: riskColor(t.after), fontWeight: 700 }}>{pct(t.after)}</td></tr>)}</tbody></table>
        </section>
      )}

      {d.epss_jumps.length > 0 && (
        <section>
          <h2>Became more likely to be exploited</h2>
          <table className="dense"><thead><tr><th>Vulnerability</th><th className="num">EPSS before</th><th className="num">Now</th><th>On</th></tr></thead>
            <tbody>{d.epss_jumps.slice(0, 20).map((j) => <tr key={j.cve}><td><CveLink id={j.cve} /></td><td className="num">{pct(j.before)}</td><td className="num"><strong>{pct(j.after)}</strong></td><td>{j.assets.join(", ")}</td></tr>)}</tbody></table>
        </section>
      )}

      {d.new_findings.length > 0 && (
        <section>
          <div className="section-head"><h2>{d.new_findings.length.toLocaleString()} new findings{p1 > 0 && `, ${p1} to fix now`}</h2><a href="#Worklist">Open the worklist</a></div>
          <table className="dense"><thead><tr><th>Priority</th><th>Finding</th><th>Asset</th><th>Why it matters</th></tr></thead>
            <tbody>{d.new_findings.slice(0, 15).map((f) => (
              <tr key={f.asset + f.cve}><td><span className="tier" style={{ "--c": TIER[f.tier].color } as React.CSSProperties}>{TIER[f.tier].label}</span></td>
                <td><CveLink id={f.cve} />{f.kev && <span className="tag kev">exploited now</span>}</td><td><a href={`#Asset/${encodeURIComponent(f.asset)}`}>{f.asset}</a></td><td className="why">{f.reason}</td></tr>
            ))}</tbody></table>
          {d.new_findings.length > 15 && <p className="small muted">The 15 most urgent are shown.</p>}
        </section>
      )}

      {d.fixed_findings.length > 0 && (
        <section>
          <h2>{d.fixed_findings.length.toLocaleString()} findings no longer reported</h2>
          <p className="muted">A rescan stopped reporting these, so they count as fixed: {d.fixed_findings.slice(0, 12).map((f) => `${f.cve} on ${f.asset}`).join(", ")}{d.fixed_findings.length > 12 && ", and more"}.</p>
        </section>
      )}
    </>
  );
}
