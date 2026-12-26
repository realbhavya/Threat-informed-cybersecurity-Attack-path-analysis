import type cytoscape from "cytoscape";
import { useEffect, useRef, useState } from "react";
import { api, FRAMEWORK, pct, riskColor, tok, reducedMotion } from "../api";
import { createGraph, GraphBar, layered } from "../graph";

type Lever = { id: string; framework: string; risk_reduction: number };
type Edge = { from: string; to: string; p_before: number; p_after: number };
type Sim = { before: number; after: number; targets: { id: string; before: number; after: number; paths_after: number }[]; edges: Edge[] };

const leverName = (id: string) => id.replace(/^patch:MOVE:[^#]*#/, "Close ").replace(/^patch:IAM:/, "Revoke ").replace(/^patch:/, "Patch ").replaceAll(",", ", ");

// Counts from the previous value to the new one, so a toggle visibly moves the number.
function useTween(value: number, ms = 650) {
  const [shown, setShown] = useState(value);
  const from = useRef(value);
  useEffect(() => {
    if (reducedMotion()) { setShown(value); from.current = value; return; }
    const start = performance.now(), a = from.current;
    let raf = 0;
    const step = (t: number) => {
      const k = Math.min(1, (t - start) / ms);
      setShown(a + (value - a) * (1 - (1 - k) ** 3));
      if (k < 1) raf = requestAnimationFrame(step); else from.current = value;
    };
    raf = requestAnimationFrame(step);
    return () => { cancelAnimationFrame(raf); from.current = value; };
  }, [value, ms]);
  return shown;
}

export default function Simulator() {
  const [levers, setLevers] = useState<Lever[]>([]);
  const [on, setOn] = useState<string[]>([]);
  const [sim, setSim] = useState<Sim | null>(null);
  const [err, setErr] = useState("");
  const [busy, setBusy] = useState(true);
  const box = useRef<HTMLDivElement>(null);
  const cy = useRef<cytoscape.Core | null>(null);

  useEffect(() => { api<Lever[]>("/simulate/levers").then(setLevers).catch((e) => setErr(`Couldn't score fixes: ${e.message}`)); }, []);

  useEffect(() => {  // re-simulate shortly after the last toggle
    setBusy(true);
    const t = setTimeout(() => {
      api<Sim>("/simulate", { method: "POST", body: JSON.stringify({ levers: on }) })
        .then((s) => { setSim(s); setErr(""); }).catch((e) => setErr(`Couldn't run the simulation: ${e.message}`)).finally(() => setBusy(false));
    }, 250);
    return () => clearTimeout(t);
  }, [on]);

  useEffect(() => {  // one graph, edge data updated in place so nothing jumps around
    if (!sim || !box.current) return;
    if (!cy.current) {
      cy.current = createGraph(box.current);
    }
    const g = cy.current;
    let added = false;
    const ensure = (id: string) => { if (g.getElementById(id).empty()) { g.add({ data: { id, label: id === "INTERNET" ? "Internet" : id } }); added = true; } };
    sim.edges.forEach((e) => {
      ensure(e.from); ensure(e.to);
      const id = `${e.from}->${e.to}`;
      if (g.getElementById(id).empty()) { g.add({ data: { id, source: e.from, target: e.to } }); added = true; }
      const blocked = e.p_after === 0, changed = Math.abs(e.p_after - e.p_before) > 1e-9;
      g.getElementById(id).data({
        color: blocked ? tok("--defence") : riskColor(e.p_after), width: blocked ? 2 : 1.5 + e.p_after * 5,
        label: blocked ? "blocked" : changed ? `${pct(e.p_before)} to ${pct(e.p_after)}` : pct(e.p_after),
      }).toggleClass("blocked", blocked);
    });
    sim.targets.forEach((t) => g.getElementById(t.id).addClass("jewel").toggleClass("safe", t.paths_after === 0));
    if (added) layered(g);
  }, [sim]);

  useEffect(() => () => { cy.current?.destroy(); cy.current = null; }, []);

  const before = useTween(sim?.before ?? 0), after = useTween(sim?.after ?? 0);
  const cut = sim && sim.before > 0 ? 1 - sim.after / sim.before : 0;
  const toggle = (id: string) => setOn(on.includes(id) ? on.filter((x) => x !== id) : [...on, id]);

  return (
    <>
      <header className="page-head"><div>
        <h1>What-if</h1>
        <p className="lede">Toggle fixes and watch the attack graph react. Nothing is saved.</p>
      </div></header>
      <section aria-live="polite">
        {on.length === 0 ? (
          <p className="sentence">Today's exposure is <span className="from">{pct(before)}</span>. Pick fixes to see what changes.</p>
        ) : (
          <p className="sentence">
            {on.length} fix{on.length > 1 ? "es" : ""} take exposure from <span className="from">{pct(before)}</span> to <span className="to">{pct(after)}</span>.
          </p>
        )}
        <p className="lede">
          {on.length === 0 ? "A blocked hop turns blue and dashed in the graph."
            : `That cuts risk by ${(cut * 100).toFixed(0)}%.${busy ? " Recalculating…" : ""} Nothing is saved until you mark controls as implemented in the fix plan.`}
        </p>
        <div className="jewels">
          {sim?.targets.map((t) => (
            <div key={t.id} className="jewel-stat">
              <h3>{t.id}</h3>
              <div className="meter" aria-hidden><span style={{ width: `${Math.min(100, t.after / Math.max(t.before, 1e-9) * 100)}%`, background: riskColor(t.after) }} /></div>
              <span style={{ color: t.paths_after === 0 ? "var(--safe)" : undefined, fontWeight: t.paths_after === 0 ? 700 : 400 }}>
                {t.paths_after === 0 ? "Unreachable" : t.after === t.before ? pct(t.before) : `${pct(t.before)} to ${pct(t.after)}`}
              </span>
            </div>
          ))}
        </div>
      </section>
      {err && <p className="error">{err}</p>}
      <div className="graph">
        <GraphBar cy={cy} blocked />
        <div id="cy" ref={box} role="img" aria-label="Attack graph. Blocked hops are dashed blue; the crown jewel results are listed above." />
      </div>
      <section className="levers">
          <div className="row" style={{ justifyContent: "space-between", marginBottom: 0 }}>
            <h2 style={{ margin: 0 }}>Fixes</h2>
            <span className="row" style={{ margin: 0, gap: "0.5rem" }}>
              <button className="ghost small" onClick={() => setOn(levers.slice(0, 3).map((l) => l.id))} disabled={!levers.length}>Try the top 3</button>
              <button className="ghost small" onClick={() => setOn([])} disabled={!on.length}>Clear</button>
            </span>
          </div>
          {!levers.length && !err && <p className="muted">Scoring every fix…</p>}
          <ul>
            {levers.map((l) => (
              <li key={l.id}>
                <label className={on.includes(l.id) ? "on" : ""}>
                  <input type="checkbox" checked={on.includes(l.id)} onChange={() => toggle(l.id)} />
                  <span className="lever-name" title={leverName(l.id)}>{leverName(l.id)}</span>
                  <span className="tag fw">{FRAMEWORK[l.framework] ?? l.framework}</span>
                  <span className="gain">{l.risk_reduction > 0 ? `−${pct(l.risk_reduction)}` : "with others"}</span>
                </label>
              </li>
            ))}
          </ul>
          <p className="muted small">Each number is what that fix does on its own. Some fixes only help in combination.</p>
      </section>
    </>
  );
}
