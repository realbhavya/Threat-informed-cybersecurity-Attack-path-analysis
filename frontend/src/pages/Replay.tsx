import { useEffect, useState } from "react";
import { api, FRAMEWORK, pct, riskColor, sourceUrl, type PageProps } from "../api";
import Route, { type Leg } from "../Route";
import { GRADE } from "./Detection";

type Rule = { id: string; title: string; logsource: string; url: string; kind: string; collected: boolean };
type Step = {
  from: string; to: string; p: number; reached: number; alternatives: number; tied: string[]; p_if_patched: number;
  exploit: { id: string; iam: boolean; move: string | null; description: string; epss: number | null; kev: boolean; cvss: number | null;
             kev_name?: string | null; kev_added?: string | null; kev_ransomware?: boolean; port: number | null };
  techniques: { id: string; name: string; tactics: string[] }[];
  detection: { grade: keyof typeof GRADE; rules: Rule[] };
  stops: { id: string; framework: string }[]; controls_total: number;
};
type Replay = { target: string; route: number; routes: number; nodes: string[]; likelihood: number; steps: Step[] };

const name = (n: string) => (n === "INTERNET" ? "Internet" : n);
const tactic = (t: string) => t[0].toUpperCase() + t.slice(1).replace(/-/g, " ");
const Ref = ({ id }: { id: string }) => {
  const url = sourceUrl(id);
  return url ? <a href={url} target="_blank" rel="noreferrer">{id}</a> : <>{id}</>;
};
const STEP_MS = 5000;

function What({ s }: { s: Step }) {
  const e = s.exploit;
  const from = s.from === "INTERNET" ? "the internet" : s.from;
  if (e.move) return (
    <p>From {from}, the attacker gets into {s.to} without a CVE: <strong>{e.move}</strong>. This route and its odds come from your inventory.</p>
  );
  if (e.iam) return (
    <p>From {from}, the attacker takes the instance role's credentials from the metadata service and uses them on {s.to}. {e.description}.
      No CVE is needed: the role is allowed to do this.</p>
  );
  return (
    <>
      <p>From {from}, the attacker exploits <strong><Ref id={e.id} /></strong> {e.port ? `on port ${e.port}` : "in a package"} on {s.to}.{" "}
        {e.kev && <>CISA lists it as exploited in the wild{e.kev_name ? ` (${e.kev_name})` : ""}{e.kev_added ? `, since ${e.kev_added}` : ""}. </>}
        {e.kev_ransomware && "Ransomware crews use it. "}
        {e.epss != null && `EPSS gives it a ${pct(e.epss)} chance of exploitation activity in the next 30 days.`}</p>
      {e.description && <p className="small muted">{e.description}{e.description.length >= 400 ? "…" : ""}</p>}
    </>
  );
}

export default function ReplayPage({ arg, go }: PageProps) {
  const parts = arg.split("/");
  const route = /^\d+$/.test(parts[parts.length - 1]) && parts.length > 1 ? +parts.pop()! : 0;
  const [target, setTarget] = useState(parts.join("/"));
  const [targets, setTargets] = useState<string[]>([]);
  const [r, setR] = useState<Replay | null>(null);
  const [i, setI] = useState(0);
  const [playing, setPlaying] = useState(false);
  const [err, setErr] = useState("");

  useEffect(() => {
    api("/exposure").then((e) => {
      const ids = e.targets.filter((t: any) => t.path_count > 0).map((t: any) => t.id);
      setTargets(ids);
      if (!target && ids.length) setTarget(ids[0]);
    }).catch((e) => setErr(e.message));
  }, []);
  useEffect(() => {
    if (!target) return;
    api<Replay>(`/replay?target=${encodeURIComponent(target)}&route=${route}`)
      .then((x) => { setR(x); setI(0); }).catch((e) => setErr(e.message));
  }, [target, route]);

  const n = r?.steps.length ?? 0;
  useEffect(() => {
    if (!playing) return;
    if (i >= n) { setPlaying(false); return; }
    const t = setTimeout(() => setI((x) => x + 1), STEP_MS);
    return () => clearTimeout(t);
  }, [playing, i, n]);
  useEffect(() => {
    const key = (e: KeyboardEvent) => {
      if ((e.target as HTMLElement).closest("input, select, textarea")) return;
      if (e.key === "ArrowRight") { setPlaying(false); setI((x) => Math.min(x + 1, n)); }
      if (e.key === "ArrowLeft") { setPlaying(false); setI((x) => Math.max(x - 1, 0)); }
    };
    addEventListener("keydown", key);
    return () => removeEventListener("keydown", key);
  }, [n]);

  if (err) return <p className="error">{err}</p>;
  if (!targets.length && !target) return <p className="lede">No route from the internet reaches a crown jewel, so there is nothing to replay.</p>;
  if (!r) return <p className="muted">Loading the route…</p>;

  const legs: Leg[] = r.steps.map((s, j) => ({
    p: s.p, note: j < i || i >= n ? s.exploit.iam ? s.exploit.move ?? "role credentials" : s.exploit.id : j === i ? `now: ${s.exploit.iam ? s.exploit.move ?? "role credentials" : s.exploit.id}` : pct(s.p),
    tone: i >= n || j < i ? undefined : j === i ? "current" : "ahead",
  }));
  const s = r.steps[Math.min(i, n - 1)];
  // The best single fix on this route: the step whose exploits, patched, leave the route least likely.
  const fixes = r.steps.map((x, j) => ({ j, after: (r.likelihood / x.p) * x.p_if_patched, x }));
  const best = fixes.reduce((a, b) => (b.after < a.after ? b : a));

  return (
    <>
      <header className="page-head">
        <div>
          <h1 className="headline">Replay: {name(r.nodes[0])} to {r.target}</h1>
          <p className="lede">Watch the most likely attack on {r.target}, one hop at a time. Every step uses a real finding in your environment (a CVE from your scans, a cloud permission or a move you declared), with the ATT&CK technique for that move and the public detection rules for it.</p>
        </div>
        <div className="actions">
          <label>Crown jewel <select value={target} onChange={(e) => go("Replay", e.target.value)}>
            {targets.map((t) => <option key={t}>{t}</option>)}
          </select></label>
          {r.routes > 1 && <label>Route <select value={route} onChange={(e) => go("Replay", `${target}/${e.target.value}`)}>
            {Array.from({ length: r.routes }, (_, j) => <option key={j} value={j}>{j + 1} of {r.routes}</option>)}
          </select></label>}
        </div>
      </header>

      <Route nodes={r.nodes} legs={legs} reached={Math.min(i + 1, n)} />
      <div className="player">
        <button className="ghost" onClick={() => { setPlaying(false); setI(Math.max(i - 1, 0)); }} disabled={i === 0}>Previous step</button>
        <button onClick={() => { if (i >= n) setI(0); setPlaying(!playing); }}>{playing ? "Pause" : i >= n ? "Replay again" : "Play"}</button>
        <button className="ghost" onClick={() => { setPlaying(false); setI(Math.min(i + 1, n)); }} disabled={i >= n}>Next step</button>
        <span className="muted small" aria-live="polite">{i < n ? `Step ${i + 1} of ${n}` : "Route complete"}. Arrow keys step too.</span>
      </div>

      {i < n ? (
        <section className="replay-step" key={i}>
          <div>
            <h2>Step {i + 1}: into {s.to}</h2>
            <What s={s} />
            {s.techniques.length > 0 && (
              <p className="small">ATT&CK: {s.techniques.map((t, j) => (
                <span key={t.id}>{j > 0 && ", "}<Ref id={t.id} /> {t.name} <span className="muted">({t.tactics.map(tactic).join(", ")})</span></span>
              ))}</p>
            )}
            <dl className="facts-inline">
              <div><dt>This step works</dt><dd style={{ color: riskColor(s.p) }}>{pct(s.p)}</dd></div>
              <div><dt>Odds the attacker has got this far</dt><dd style={{ color: riskColor(s.reached) }}>{pct(s.reached)}</dd></div>
              {!s.exploit.iam && <div><dt>Other exploits that work here</dt><dd>{s.alternatives.toLocaleString()}</dd></div>}
              <div><dt>{s.exploit.iam ? (s.exploit.move ? "If this route is closed" : "If the role loses this access") : `This step after patching ${[s.exploit.id, ...s.tied].length > 1 ? "them" : "it"}`}</dt>
                <dd style={{ color: riskColor(s.p_if_patched) }}>{pct(s.p_if_patched)}</dd></div>
            </dl>
            {s.tied.length > 0 && <p className="small muted">Just as likely to work: {s.tied.map((c, j) => <span key={c}>{j > 0 && ", "}<Ref id={c} /></span>)}. Patching only one changes nothing.</p>}
          </div>
          <aside className="panel">
            <h3>Would you see it?</h3>
            <p><strong>{GRADE[s.detection.grade].label}.</strong>{" "}
              {s.detection.grade === "logs" && `The rules need ${[...new Set(s.detection.rules.map((x) => x.logsource))].join(" or ")} logs, which you don't collect.`}
              {s.detection.grade === "blind" && "No public Sigma rule covers this move."}</p>
            {s.detection.rules.length > 0 && <ul className="small">{s.detection.rules.map((x) => <li key={x.id}><a href={x.url} target="_blank" rel="noreferrer">{x.title}</a></li>)}</ul>}
            <p className="small"><a href="#Detection">Choose the logs you collect</a></p>
            <h3>What would weaken it</h3>
            {s.stops.length === 0 ? <p className="muted small">No mapped control covers this move. Patch instead.</p> : (
              <ul className="small">{s.stops.map((c) => <li key={c.id}><Ref id={c.id} /> <span className="tag fw">{FRAMEWORK[c.framework] ?? c.framework}</span></li>)}</ul>
            )}
            {s.controls_total > s.stops.length && <p className="small muted">{s.controls_total - s.stops.length} more on the <a href={`#Attack paths/${encodeURIComponent(r.target)}`}>Attack paths</a> page.</p>}
          </aside>
        </section>
      ) : (
        <section className="replay-step" key="end">
          <div>
            <h2>{r.target} reached</h2>
            <p>End to end, this route works <strong style={{ color: riskColor(r.likelihood) }}>{pct(r.likelihood)}</strong> of the time: {r.steps.map((x) => pct(x.p)).join(" × ")}.</p>
            <p>The strongest single fix on this route is step {best.j + 1}: {best.x.exploit.move ? `close "${best.x.exploit.move}" into ${best.x.to}` : best.x.exploit.iam ? `remove the instance role's access to ${best.x.to}` : `patch ${[best.x.exploit.id, ...best.x.tied].join(" and ")} on ${best.x.to}`}.
              That takes the route to {pct(best.after)}. The attacker may switch to another route, so check the whole picture.</p>
            <p><a href="#Chokepoints">See which fixes cut every route</a> or <a href="#Controls">open the fix plan</a>.</p>
          </div>
        </section>
      )}
    </>
  );
}
