import type cytoscape from "cytoscape";
import { useCallback, useEffect, useRef, useState } from "react";
import { api, FRAMEWORK, moveName, pct, riskColor, sourceUrl, type PageProps } from "../api";
import { createGraph, GraphBar, layered } from "../graph";
import Route from "../Route";

type Hop = { from: string; to: string; p: number; cve_count: number; cves: any[]; unimplemented_controls: { id: string; framework: string }[] };
type Actor = { id: string; name: string; url: string; aliases: string[]; hops_covered: number; hops_total: number; techniques: string[] };
type Path = { nodes: string[]; likelihood: number; hops: Hop[]; actors: Actor[] };

const via = (h: Hop) => moveName(h.cves[0]?.id ?? "", "instance role");

const Ref = ({ id }: { id: string }) => {
  if (id.startsWith("MOVE:")) return <>{moveName(id)}</>;
  const url = sourceUrl(id);
  return url ? <a href={url} target="_blank" rel="noreferrer">{id}</a> : <span>{id}</span>;
};

export default function AttackPaths({ arg }: PageProps) {
  const [targets, setTargets] = useState<string[]>([]);
  const [target, setTarget] = useState(arg);
  const [k, setK] = useState(5);
  const [paths, setPaths] = useState<Path[]>([]);
  const [hop, setHop] = useState<Hop | null>(null);
  const [err, setErr] = useState("");
  const [loading, setLoading] = useState(false);
  const cyRef = useRef<HTMLDivElement>(null);
  const graph = useRef<cytoscape.Core | null>(null);

  useEffect(() => {
    api("/exposure").then((e) => {
      const ids = e.targets.map((t: any) => t.id);
      setTargets(ids);
      if (!target && ids.length) setTarget(ids[0]);
    }).catch((e) => setErr(e.message));
  }, []);

  const load = useCallback(() => {
    if (!target) return;
    setLoading(true);
    setErr("");
    api<Path[]>(`/paths?target=${encodeURIComponent(target)}&k=${k}`)
      .then((p) => { setPaths(p); setHop(null); })
      .catch((e) => setErr(e.message))
      .finally(() => setLoading(false));
  }, [target, k]);
  useEffect(load, [load]);

  useEffect(() => {
    if (!cyRef.current) return;
    const nodes = new Set<string>();
    const edges = new Map<string, Hop>();
    paths.forEach((p) => { p.nodes.forEach((n) => nodes.add(n)); p.hops.forEach((h) => edges.set(`${h.from}->${h.to}`, h)); });
    const cy = createGraph(cyRef.current, [
      ...[...nodes].map((id) => ({ data: { id, label: id === "INTERNET" ? "Internet" : id }, classes: id === target ? "jewel" : "" })),
      ...[...edges].map(([id, h]) => ({ data: { id, source: h.from, target: h.to, label: `${via(h)}\n${pct(h.p)}`, color: riskColor(h.p), width: 1.5 + h.p * 5 } })),
    ]);
    if (nodes.size) layered(cy);
    cy.on("tap", "edge", (e) => setHop(edges.get(e.target.id()) ?? null));
    graph.current = cy;
    return () => { graph.current = null; cy.destroy(); };
  }, [paths, target]);

  const implement = async (id: string) => {
    try {
      await api(`/controls/${encodeURIComponent(id)}`, { method: "PUT", body: JSON.stringify({ implemented: true }) });
      load();
    } catch (e: any) { setErr(e.message); }
  };

  return (
    <>
      <header className="page-head">
        <div>
          <h1>Attack paths</h1>
          <p className="lede">The most likely routes from the internet to a crown jewel. Pick a hop to see what gets an attacker through and what would stop them.</p>
        </div>
        <div className="actions">
          <label>Crown jewel <select value={target} onChange={(e) => setTarget(e.target.value)}>
            {targets.map((t) => <option key={t}>{t}</option>)}
          </select></label>
          <label>Routes to show <input type="number" min={1} max={20} value={k} onChange={(e) => setK(+e.target.value)} style={{ width: 72 }} /></label>
        </div>
      </header>
      {err && <p className="error">{err}</p>}
      {!loading && paths.length === 0 && target && <p className="lede">No route from the internet reaches {target}.</p>}
      <div className="graph">
        <GraphBar cy={graph} />
        <div id="cy" ref={cyRef} role="img" aria-label={`Attack graph to ${target}. The same routes are listed below.`} />
      </div>
      <div className="split">
        <div>
          <section>
            <h2>{loading ? "Tracing routes…" : "Routes, most likely first"}</h2>
            <div className="routes">
              {paths.map((p, i) => (
                <div key={i}>
                  <div className="route-head">
                    <h3>Route {i + 1}</h3>
                    <span className="risk" style={{ color: riskColor(p.likelihood) }}>{pct(p.likelihood)}</span>
                  </div>
                  <Route nodes={p.nodes} legs={p.hops.map((h) => ({ p: h.p, via: via(h) }))} />
                  <div className="row small" style={{ gap: "0.5rem" }}>
                    <span className="muted">Inspect a hop:</span>
                    {p.hops.map((h, j) => <button key={j} className="linkish" onClick={() => setHop(h)}>{h.to}</button>)}
                    <a href={`#Replay/${encodeURIComponent(target)}/${i}`} style={{ marginLeft: "auto" }}>Replay this route</a>
                  </div>
                  {p.actors.length > 0 && (
                    <p className="small" style={{ margin: 0 }}>
                      <span className="muted">Groups known to use these techniques: </span>
                      {p.actors.map((a, i) => (
                        <span key={a.id}>{i > 0 && ", "}<a href={a.url} target="_blank" rel="noreferrer"
                           title={`${a.aliases.join(", ")}. Uses ${a.techniques.join(", ")}`}>{a.name}</a>
                          {a.hops_covered < a.hops_total && <span className="muted"> ({a.hops_covered} of {a.hops_total} hops)</span>}</span>
                      ))}
                    </p>
                  )}
                </div>
              ))}
            </div>
          </section>
        </div>
        <aside className="panel">
          {!hop ? <p className="muted">Pick a hop, on the map or under a route, to see the vulnerabilities an attacker would use there and the controls that would stop them.</p> : (
            <>
              <h2>{hop.from === "INTERNET" ? "Internet" : hop.from} to {hop.to}</h2>
              <p className="small"><a href={`#Asset/${encodeURIComponent(hop.to)}`}>Open {hop.to}: findings and blast radius</a></p>
              <p>An attacker gets through with likelihood <strong style={{ color: riskColor(hop.p) }}>{pct(hop.p)}</strong>, using any of {hop.cve_count} reachable vulnerabilities.</p>
              <table><thead><tr><th>Vulnerability</th><th className="num">EPSS</th><th>Techniques</th></tr></thead><tbody>
                {hop.cves.map((c) => (
                  <tr key={c.id}><td><Ref id={c.id} /> {c.kev && <span className="tag kev">exploited now</span>}</td><td className="num">{pct(c.epss)}</td>
                    <td>{c.techniques.map((t: string) => <span className="tag" key={t}><Ref id={t} /></span>)}</td></tr>
                ))}
              </tbody></table>
              <h2 style={{ marginTop: "1.75rem" }}>Controls that would weaken this hop</h2>
              {hop.unimplemented_controls.length === 0 && <p className="muted">No mapped control covers these techniques. Patch the vulnerabilities instead.</p>}
              <table><tbody>
                {hop.unimplemented_controls.map((c) => (
                  <tr key={c.id}><td><Ref id={c.id} /></td><td><span className="tag fw">{FRAMEWORK[c.framework] ?? c.framework}</span></td>
                    <td className="num"><button className="ghost small" onClick={() => implement(c.id)}>Mark implemented</button></td></tr>
                ))}
              </tbody></table>
            </>
          )}
        </aside>
      </div>
    </>
  );
}
