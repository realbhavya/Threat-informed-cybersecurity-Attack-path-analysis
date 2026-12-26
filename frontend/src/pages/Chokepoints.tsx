import { useEffect, useState } from "react";
import { api, moveName, pct, sourceUrl, type PageProps } from "../api";

type Row = { id: string; routes: number; share: number; centrality?: number; targets: string[]; exposure_after: number };
type Exploit = Row & { kev: boolean; tied: string[]; hops: { from: string; to: string }[]; exposure_after_with_tied: number };
type Cut = { target: string; exposure: number; routes: number; reachable: boolean; direct: boolean; cut: string[]; exposure_after: number };
type Data = { org_exposure: number; routes: number; assets: Row[]; exploits: Exploit[]; must_pass: Cut[] };

const list = (xs: string[]) => (xs.length < 2 ? xs.join("") : `${xs.slice(0, -1).join(", ")} and ${xs[xs.length - 1]}`);
const Asset = ({ id }: { id: string }) => <a href={`#Asset/${encodeURIComponent(id)}`}>{id}</a>;
const Cve = ({ id }: { id: string }) => {
  const url = sourceUrl(id);
  return id.startsWith("IAM:") ? <>instance role {id.split("/")[1].split("->")[0]} on {id.slice(4).split("/")[0]}</>
    : id.startsWith("MOVE:") ? <>{moveName(id)}</>
    : url ? <a href={url} target="_blank" rel="noreferrer">{id}</a> : <>{id}</>;
};
const Share = ({ v }: { v: number }) => (
  <div className="meter-row"><div className="meter" aria-hidden><span style={{ width: `${v * 100}%`, background: "var(--route)" }} /></div>{pct(v)}</div>
);

export default function Chokepoints(_: PageProps) {
  const [d, setD] = useState<Data | null>(null);
  const [err, setErr] = useState("");
  useEffect(() => { api<Data>("/chokepoints").then(setD).catch((e) => setErr(`Couldn't find chokepoints: ${e.message}`)); }, []);

  if (err) return <p className="error">{err}</p>;
  if (!d) return <p className="muted">Finding the assets every route depends on…</p>;
  if (!d.routes) return (
    <>
      <h1>Chokepoints</h1>
      <p className="lede">No route from the internet reaches a crown jewel, so nothing stands between them.</p>
    </>
  );

  const cuttable = d.must_pass.filter((c) => c.reachable && !c.direct);
  const direct = d.must_pass.filter((c) => c.direct);
  const all = [...new Set(cuttable.flatMap((c) => c.cut))].sort();
  const top = d.assets[0];

  return (
    <>
      <header className="page-head">
        <div>
          <h1 className="headline" style={{ maxWidth: "32ch" }}>
            {all.length && !direct.length
              ? `Locking down ${list(all)} cuts every route to every crown jewel.`
              : top ? `${pct(top.share)} of route risk runs through ${top.id}.` : "Every route goes straight from the internet to a crown jewel."}
          </h1>
          <p className="lede">A chokepoint is an asset or an exploit that many attack routes need. Fix it once and every route through it breaks.
            Locking an asset down means no attacker gets in or out of it: segment it, or fix every exploitable finding on it.</p>
        </div>
      </header>

      <section>
        <h2>Where every route to a crown jewel can be cut</h2>
        <p className="small muted">This uses the whole attack graph, not only the top routes, so it holds even for unlikely detours.</p>
        <table>
          <thead><tr><th>Crown jewel</th><th>Must pass through</th><th className="num">Exposure now</th><th className="num">After locking those down</th></tr></thead>
          <tbody>
            {d.must_pass.map((c) => (
              <tr key={c.target}>
                <td><Asset id={c.target} /></td>
                <td>{!c.reachable ? <span className="muted">No route from the internet</span>
                  : c.direct ? <span>Nothing: it is reachable straight from the internet, so only fixing {c.target} itself helps</span>
                  : <>{c.cut.length > 1 && "One of "}{c.cut.map((a, j) => <span key={a}>{j > 0 && ", "}<Asset id={a} /></span>)}</>}</td>
                <td className="num">{pct(c.exposure)}</td>
                <td className="num">{c.cut.length ? pct(c.exposure_after) : "–"}</td>
              </tr>
            ))}
          </tbody>
        </table>
      </section>

      <section style={{ marginTop: "2.5rem" }}>
        <h2>Assets the routes run through</h2>
        <p className="small muted">Share of route risk: how much of the likelihood of the {d.routes} top route{d.routes === 1 ? "" : "s"}, weighted by how critical each crown jewel is, passes through the asset. Betweenness: the share of the likeliest moves between any two assets in the whole graph that pass through it.</p>
        <table>
          <thead><tr><th>Asset</th><th>Share of route risk</th><th className="num">Routes</th><th className="num">Betweenness</th><th>Leads to</th><th className="num">Organisation exposure if locked down</th></tr></thead>
          <tbody>
            {d.assets.map((a) => (
              <tr key={a.id}>
                <td><Asset id={a.id} /></td>
                <td><Share v={a.share} /></td>
                <td className="num">{a.routes} of {d.routes}</td>
                <td className="num">{(a.centrality ?? 0).toFixed(2)}</td>
                <td>{a.targets.join(", ")}</td>
                <td className="num">{pct(d.org_exposure)} to <strong>{pct(a.exposure_after)}</strong></td>
              </tr>
            ))}
          </tbody>
        </table>
      </section>

      <section style={{ marginTop: "2.5rem" }}>
        <h2>Exploits the routes use</h2>
        <p className="small muted">The best exploit on each hop. When several are just as likely, patching one alone changes nothing, so both effects are shown.</p>
        <table>
          <thead><tr><th>Exploit</th><th>Share of route risk</th><th>Used on</th><th className="num">Organisation exposure if patched</th><th>Patched with the equally likely ones</th></tr></thead>
          <tbody>
            {d.exploits.map((e) => (
              <tr key={e.id}>
                <td><Cve id={e.id} /> {e.kev && <span className="tag kev">exploited now</span>}</td>
                <td><Share v={e.share} /></td>
                <td>{e.hops.map((h) => `${h.from === "INTERNET" ? "Internet" : h.from} to ${h.to}`).join("; ")}</td>
                <td className="num">{pct(d.org_exposure)} to <strong>{pct(e.exposure_after)}</strong></td>
                <td>{e.tied.length ? <>{pct(e.exposure_after_with_tied)} <span className="muted small">with {e.tied.map((t, j) => <span key={t}>{j > 0 && ", "}<Cve id={t} /></span>)}</span></> : <span className="muted">–</span>}</td>
              </tr>
            ))}
          </tbody>
        </table>
        <p className="small">To watch a route play out, <a href="#Replay">open the replay</a>.</p>
      </section>
    </>
  );
}
