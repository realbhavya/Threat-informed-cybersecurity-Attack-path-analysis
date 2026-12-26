import { useEffect, useState } from "react";
import { api, pct, riskColor, sourceUrl, TIER, type PageProps } from "../api";
import Route, { type Leg } from "../Route";
import { DueCell, fixText, type Finding } from "./Worklist";

type Detail = {
  id: string; zone: string; ip: string | null; hostname: string | null; public_ip: string | null; image: string | null;
  owner: string | null; criticality: number; crown_jewel: boolean; cloud: string | null; imds_v2: boolean | null; roles: string[];
  inbound: { nodes: string[]; likelihood: number; hops: Leg[] }[];
  blast_radius: { id: string; p: number; path: string[]; crown_jewel: boolean; criticality: number }[];
  isolate: { before: number; after: number };
  findings: Finding[];
};

const name = (n: string) => (n === "INTERNET" ? "Internet" : n);

export default function Asset({ arg, go }: PageProps) {
  const [d, setD] = useState<Detail | null>(null);
  const [err, setErr] = useState("");
  useEffect(() => {
    api<Detail>(`/assets/${encodeURIComponent(arg)}`).then(setD).catch((e) => setErr(e.message.includes("404") || e.message.includes("unknown") ? `There is no asset called “${arg}”.` : e.message));
  }, [arg]);

  if (err) return <><p className="error">{err}</p><a href="#Assets">See all assets</a></>;
  if (!d) return <p className="muted">Tracing routes to and from {arg}…</p>;
  const jewels = d.blast_radius.filter((r) => r.crown_jewel);
  const open = d.findings.filter((f) => f.status === "open");
  const cut = d.isolate.before - d.isolate.after;

  return (
    <>
      <header className="page-head">
        <div>
          <p className="crumb"><a href="#Assets">Assets</a></p>
          <h1>{d.id} {d.crown_jewel && <span className="tag">crown jewel</span>}</h1>
          <dl className="facts-inline">
            <div><dt>Zone</dt><dd>{d.zone ?? "–"}</dd></div>
            <div><dt>Address</dt><dd>{[d.ip, d.public_ip, d.hostname].filter(Boolean).join(", ") || "–"}</dd></div>
            <div><dt>Owner</dt><dd>{d.owner ?? "Unassigned"}</dd></div>
            <div><dt>Criticality</dt><dd>{d.criticality} of 5</dd></div>
            {d.image && <div><dt>Image</dt><dd>{d.image}</dd></div>}
            {d.roles.length > 0 && <div><dt>Instance role</dt><dd>{d.roles.join(", ")}{d.imds_v2 === false && <span className="tag kev" title="Instance metadata v1 lets a web bug steal the role's credentials">IMDSv1</span>}</dd></div>}
          </dl>
        </div>
      </header>

      <section className="callout">
        <h2>If {d.id} is compromised</h2>
        <p>
          {d.blast_radius.length === 0 ? "An attacker on this host can't move further using known vulnerabilities or access."
            : <>An attacker on this host can reach {d.blast_radius.length} other asset{d.blast_radius.length === 1 ? "" : "s"}
              {jewels.length > 0 && <>, including {jewels.length === 1 ? "the crown jewel" : `${jewels.length} crown jewels`} {jewels.map((j) => j.id).join(", ")}</>}.</>}
          {cut > 1e-6 && <> Isolating it cuts overall exposure from <strong>{pct(d.isolate.before)}</strong> to <strong style={{ color: "var(--safe)" }}>{pct(d.isolate.after)}</strong>.</>}
        </p>
        {d.blast_radius.length > 0 && (
          <table className="dense">
            <thead><tr><th>Reachable asset</th><th>Likelihood</th><th>Route from {d.id}</th></tr></thead>
            <tbody>
              {d.blast_radius.map((r) => (
                <tr key={r.id}>
                  <td><a href={`#Asset/${encodeURIComponent(r.id)}`}>{r.id}</a> {r.crown_jewel && <span className="tag">crown jewel</span>}</td>
                  <td><div className="meter-row"><div className="meter"><span style={{ width: `${Math.max(2, r.p * 100)}%`, background: riskColor(r.p) }} /></div>{pct(r.p)}</div></td>
                  <td className="small">{r.path.join(" to ")}</td>
                </tr>
              ))}
            </tbody>
          </table>
        )}
      </section>

      <section>
        <h2>How an attacker gets here</h2>
        {d.inbound.length === 0 ? <p className="muted">No route from the internet reaches {d.id} with the vulnerabilities and access known today.</p> : (
          <div className="routes">
            {d.inbound.map((p, i) => (
              <div key={i}>
                <div className="route-head"><h3>{i === 0 ? "Most likely route" : `Route ${i + 1}`}</h3><span className="risk" style={{ color: riskColor(p.likelihood) }}>{pct(p.likelihood)}</span></div>
                <Route nodes={p.nodes} legs={p.hops} />
              </div>
            ))}
          </div>
        )}
        {d.crown_jewel && d.inbound.length > 0 && <button className="linkish" onClick={() => go("Attack paths", d.id)}>Inspect every route on the map</button>}
      </section>

      <section>
        <div className="section-head">
          <h2>Findings on {d.id}</h2>
          <a href={`#Worklist/q=${encodeURIComponent(d.id)}`}>Open in worklist</a>
        </div>
        <p className="muted">{open.filter((f) => f.tier === 1).length} to fix now, {open.filter((f) => f.tier === 2).length} this month, {open.length} open in all.</p>
        <table className="dense">
          <thead><tr><th>Priority</th><th>Finding</th><th>Why it matters</th><th>Fix</th><th>Due</th></tr></thead>
          <tbody>
            {open.slice(0, 25).map((f) => (
              <tr key={f.cve}>
                <td><span className="tier" style={{ "--c": TIER[f.tier].color } as React.CSSProperties}>{TIER[f.tier].label}</span></td>
                <td><a href={sourceUrl(f.cve)!} target="_blank" rel="noreferrer">{f.cve}</a>{f.kev && <span className="tag kev">exploited now</span>}</td>
                <td className="why">{f.reason}</td>
                <td className="fix small">{fixText(f) || <span className="muted">See advisory</span>}</td>
                <td><DueCell f={f} /></td>
              </tr>
            ))}
          </tbody>
        </table>
        {open.length > 25 && <p className="small muted">Showing the 25 most urgent of {open.length}.</p>}
      </section>
    </>
  );
}
