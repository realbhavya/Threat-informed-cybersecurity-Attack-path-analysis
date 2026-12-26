import { useState } from "react";
import { api, FRAMEWORK, moveName, pct, sourceUrl, downloadCsv } from "../api";

const FRAMEWORKS = [["patch", "Patches"], ["nist_800_53", "NIST 800-53"], ["attack", "ATT&CK mitigations"], ["d3fend", "D3FEND"], ["aws", "AWS"]];
type Step = { equal?: string[]; id: string; framework: string; risk_reduction: number; exposure_after: number; paths_broken: number; targets_affected: string[];
              owners?: string[]; hours: number; hours_total: number; basis: string; estimate_is_yours: boolean };
type Plan = { exposure_before: number; exposure_after: number; plan: Step[]; rank: "risk" | "hour"; budget: number | null };

type Run = { assumption: string; exposure: number; fixes: string[]; same_first_fix?: boolean; shared?: number };
type Sensitivity = { base: Run; variants: Run[]; stable: number; total: number };

// Validated against the page surface (dataviz validator): the recommended order in blue, the comparison as dashed context grey.
const SERIES = { hour: { name: "Most risk per hour first", color: "var(--defence)", dash: undefined }, risk: { name: "Most risk first", color: "var(--ink-2)", dash: "6 4" } };
const hrs = (h: number) => `${Number.isInteger(h) ? h : h.toFixed(1)} h`;
const VERB: Record<string, string> = { patch: "Patch ", iam: "Revoke ", move: "Close " };
const action = (s: Step) => (VERB[s.framework] ?? "") + moveName(s.id.replace(/^patch:/, ""), s.id.replace(/^patch:IAM:/, ""));

function Burndown({ plans, budget }: { plans: Record<"hour" | "risk", Plan>; budget: number | null }) {
  const [hover, setHover] = useState<{ k: "hour" | "risk"; i: number } | null>(null);
  const W = 760, H = 250, L = 52, R = 160, T = 26, B = 30;
  const series = (["risk", "hour"] as const).map((k) => ({ k, ...SERIES[k],
    pts: [{ h: 0, v: plans[k].exposure_before, label: "Today" }, ...plans[k].plan.map((s) => ({ h: s.hours_total, v: s.exposure_after, label: action(s) }))] }));
  const maxH = Math.max(...series.flatMap((s) => s.pts.map((p) => p.h)), budget ?? 0, 1);
  // Log scale: the first fixes take exposure down by orders of magnitude, and a linear axis flattens the rest.
  const vs = series.flatMap((s) => s.pts.map((p) => p.v)).filter((v) => v > 0);
  const lo = Math.log10(Math.min(...vs) / 1.5), hi = Math.log10(Math.max(...vs) * 1.5);
  const x = (h: number) => L + (h / maxH) * (W - L - R);
  const y = (v: number) => T + ((hi - Math.log10(Math.max(v, 10 ** lo))) / (hi - lo)) * (H - T - B);
  const ticks = Array.from({ length: Math.floor(hi) - Math.ceil(lo) + 1 }, (_, i) => 10 ** (Math.ceil(lo) + i));
  const step = (pts: { h: number; v: number }[]) => pts.map((p, i) => (i ? `H${x(p.h)}V${y(p.v)}` : `M${x(p.h)},${y(p.v)}`)).join("");
  // Direct labels at the line ends, nudged apart when the two plans finish close together.
  const last = series.map((s) => s.pts[s.pts.length - 1]);
  const ends = last.map((p) => y(p.v));
  const short = last[0].h < last[1].h ? 0 : 1;  // same level: the shorter line's label would sit on the longer line
  if (Math.abs(ends[0] - ends[1]) < 16) ends[short] = ends[1 - short] - 16;
  const h = hover && series.find((s) => s.k === hover.k)!.pts[hover.i];
  return (
    <div className="trend" style={{ maxWidth: 900 }}>
      <div className="legend small" aria-hidden>
        {series.slice().reverse().map((s) => <span key={s.k}><svg width="26" height="10"><line x1="1" x2="25" y1="5" y2="5" stroke={s.color} strokeWidth="2" strokeDasharray={s.dash} /></svg> {s.name}</span>)}
      </div>
      <svg viewBox={`0 0 ${W} ${H}`} role="img"
        aria-label={`Exposure against engineering hours. ${series.map((s) => `${s.name}: ${pct(s.pts[s.pts.length - 1].v)} after ${hrs(s.pts[s.pts.length - 1].h)}`).join(". ")}. Steps are in the table below.`}
        onMouseLeave={() => setHover(null)}>
        {ticks.map((v) => (
          <g key={v}><line x1={L} x2={W - R} y1={y(v)} y2={y(v)} className="grid" /><text x={L - 8} y={y(v) + 4} textAnchor="end" className="axis">{pct(v)}</text></g>
        ))}
        <text x={L} y={T - 2} className="axis">Exposure, log scale</text>
        {[0, maxH / 2, maxH].map((t) => <text key={t} x={x(t)} y={H - 8} textAnchor="middle" className="axis">{hrs(Math.round(t))}</text>)}
        {budget != null && <g><line x1={x(budget)} x2={x(budget)} y1={T} y2={H - B} className="crosshair" />
          <text x={x(budget) + 4} y={T + 10} className="axis">{hrs(budget)} available</text></g>}
        {series.map((s, si) => (
          <g key={s.k}>
            <path d={step(s.pts)} fill="none" stroke={s.color} strokeWidth={2} strokeDasharray={s.dash} strokeLinejoin="round" />
            <text x={x(last[si].h) + 10} y={ends[si] + 4} className="axis" style={{ fill: "var(--ink)" }}>{s.name}</text>
            {s.pts.map((p, i) => (
              <g key={i} onMouseEnter={() => setHover({ k: s.k, i })}>
                <circle cx={x(p.h)} cy={y(p.v)} r={12} fill="transparent" />
                <circle cx={x(p.h)} cy={y(p.v)} r={hover?.k === s.k && hover.i === i ? 6 : 4} fill={s.color} stroke="var(--paper)" strokeWidth={2} />
              </g>
            ))}
          </g>
        ))}
      </svg>
      {h && (
        <div className="tooltip" style={{ left: `${(x(h.h) / W) * 100}%`, top: `${(y(h.v) / H) * 100}%`, marginTop: 14 }}>
          <strong>{pct(h.v)}</strong> after {hrs(h.h)}<br /><span className="small">{h.label}</span><br /><span className="small muted">{SERIES[hover!.k].name}</span>
        </div>
      )}
    </div>
  );
}

export default function Controls() {
  const [fws, setFws] = useState<string[]>(["patch", "nist_800_53"]);
  const [steps, setSteps] = useState(12);
  const [rank, setRank] = useState<"hour" | "risk">("hour");
  const [budget, setBudget] = useState("");
  const [plans, setPlans] = useState<Record<"hour" | "risk", Plan> | null>(null);
  const [editing, setEditing] = useState<{ id: string; v: string } | null>(null);
  const [err, setErr] = useState("");
  const [loading, setLoading] = useState(false);
  const [check, setCheck] = useState<Sensitivity | "running" | null>(null);

  const stress = () => {
    setCheck("running");
    api<Sensitivity>("/sensitivity").then(setCheck).catch((e) => { setCheck(null); setErr(e.message); });
  };

  const run = () => {
    setLoading(true);
    setErr("");
    const q = (r: string) => api<Plan>(`/controls?steps=${steps}&framework=${fws.join(",")}&rank=${r}${+budget > 0 ? `&budget=${+budget}` : ""}`);
    Promise.all([q("hour"), q("risk")]).then(([hour, risk]) => setPlans({ hour, risk }))
      .catch((e) => setErr(e.message)).finally(() => setLoading(false));
  };
  const implement = async (id: string) => {
    try {
      await api(`/controls/${encodeURIComponent(id)}`, { method: "PUT", body: JSON.stringify({ implemented: true }) });
      run();
    } catch (e: any) { setErr(e.message); }
  };
  const saveHours = async (id: string, hours: number | null) => {
    try {
      await api(`/effort/${encodeURIComponent(id)}`, { method: "PUT", body: JSON.stringify({ hours }) });
      setEditing(null);
      run();
    } catch (e: any) { setErr(`Couldn't save the estimate: ${e.message}`); }
  };

  const res = plans?.[rank];
  const other = plans?.[rank === "hour" ? "risk" : "hour"];
  const otherName = rank === "hour" ? "risk alone" : "risk per hour";
  const total = res?.plan.at(-1)?.hours_total ?? 0;
  // How long the other order takes to get as low as this plan ends.
  const same = res && other && res.plan.map((s) => s.id).join() === other.plan.map((s) => s.id).join();
  const match = res && other?.plan.find((s) => s.exposure_after <= res.exposure_after + 1e-9);

  return (
    <>
      <div>
        <header className="page-head"><div>
          <h1>Fix plan</h1>
          <p className="lede">Each step is the fix that cuts the most risk per engineering hour, given the steps before it. Hours are rough defaults until you enter your own: click an estimate to change it.</p>
        </div></header>
        <div className="row">
          {FRAMEWORKS.map(([id, label]) => (
            <label key={id}><input type="checkbox" checked={fws.includes(id)}
              onChange={(e) => setFws(e.target.checked ? [...fws, id] : fws.filter((f) => f !== id))} /> {label}</label>
          ))}
        </div>
        <div className="row">
          <label>Order by <select value={rank} onChange={(e) => setRank(e.target.value as "hour" | "risk")}>
            <option value="hour">Most risk cut per hour</option><option value="risk">Most risk cut</option>
          </select></label>
          <label>Hours available <input type="number" min={1} placeholder="no limit" value={budget} onChange={(e) => setBudget(e.target.value)} style={{ width: 96 }} /></label>
          <label>Steps <input type="number" min={1} max={50} value={steps} onChange={(e) => setSteps(+e.target.value)} style={{ width: 60 }} /></label>
          <button onClick={run} disabled={loading || fws.length === 0}>{loading ? "Building plan…" : "Build fix plan"}</button>
          <button className="ghost" onClick={stress} disabled={check === "running"}>{check === "running" ? "Checking…" : "Test the assumptions"}</button>
          {err && <span className="error">{err}</span>}
        </div>
      </div>
      {check && check !== "running" && (
        <div>
          <h2>Does the advice survive other assumptions?</h2>
          {check.base.fixes.length === 0 ? <p className="muted">No fix lowers exposure right now, so there is nothing to compare.</p> : (
            <>
              <p className="sentence">The first fix stays the same in {check.stable} of {check.total} variations.</p>
              <p className="muted small">Each row changes one setting and rebuilds the first three fixes, across all kinds of fix. Trust the order where the rows agree.</p>
              <table className="dense">
                <thead><tr><th>Assumption</th><th className="num">Exposure</th><th>First three fixes</th><th>Same first fix</th></tr></thead>
                <tbody>
                  {[check.base, ...check.variants].map((r) => (
                    <tr key={r.assumption}>
                      <td>{r.assumption}</td><td className="num">{pct(r.exposure)}</td>
                      <td className="small">{r.fixes.map((f) => action({ id: f, framework: f.startsWith("patch:IAM:") ? "iam" : f.startsWith("patch:MOVE:") ? "move" : f.startsWith("patch:") ? "patch" : "" } as Step).replace(/,/g, ", ")).join("; ") || "–"}</td>
                      <td>{r.same_first_fix === undefined ? "–" : r.same_first_fix ? "Yes" : <strong>No</strong>}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </>
          )}
        </div>
      )}
      {res && other && plans && (
        <div>
          <p className="sentence">{res.budget ? `With ${hrs(res.budget)}, ` : ""}{res.plan.length} fix{res.plan.length === 1 ? "" : "es"} take exposure from <span className="from">{pct(res.exposure_before)}</span> to <span className="to">{pct(res.exposure_after)}</span>{res.budget && total >= res.budget - 1e-9 ? "" : ` in ${hrs(total)}`}.</p>
          {res.plan.length > 0 && (
            <p className="lede" style={{ marginBottom: "1.25rem" }}>
              {same ? `Ordering by ${otherName} picks the same fixes${res.budget ? " in these hours" : ""}.`
                : match ? `Ordering by ${otherName} ${match.hours_total > total + 1e-9 ? "needs" : "gets as low in"} ${hrs(match.hours_total)}${match.hours_total > total + 1e-9 ? " to get as low" : ""}.`
                : `Ordering by ${otherName} only reaches ${pct(other.exposure_after)} in its ${other.plan.length} steps (${hrs(other.plan.at(-1)?.hours_total ?? 0)}).`}
            </p>
          )}
          {res.plan.length === 0 && <p className="muted">{res.budget ? "No fix that lowers exposure fits in those hours. Raise the hours or add another kind of fix." : "None of the selected kinds of fix lowers exposure further. Try adding patches or another framework."}</p>}
          {res.plan.length > 0 && <Burndown plans={plans} budget={res.budget} />}
          <p><button className="ghost small" disabled={!res.plan.length} onClick={() => downloadCsv("fix-plan.csv", res.plan.map((s, i) => ({
            Step: i + 1, Action: action(s), Type: FRAMEWORK[s.framework] ?? s.framework, Hours: s.hours, "Estimate basis": s.basis,
            "Hours so far": s.hours_total, "Risk cut": pct(s.risk_reduction), "Exposure after": pct(s.exposure_after),
            "Crown jewels cut off": s.targets_affected.join(", "), Owner: s.owners?.join(", ") ?? "" })))}>Export plan as CSV</button></p>
          <table className="dense">
            <thead><tr><th>#</th><th>Action</th><th>Type</th><th className="num">Hours</th><th className="num">Hours so far</th><th className="num">Risk cut</th><th className="num">Exposure after</th><th>Crown jewels cut off</th><th>Owner</th><th></th></tr></thead>
            <tbody>
              {res.plan.map((s, i) => {
                const ids: string[] = s.id.replace(/^patch:/, "").split(",");
                return (
                  <tr key={s.id}>
                    <td>{i + 1}</td>
                    <td>{VERB[s.framework] ?? ""}{ids.map((id, j) => {
                      const url = sourceUrl(id);
                      return <span key={id}>{j > 0 && ", "}{url ? <a href={url} target="_blank" rel="noreferrer">{id}</a> : moveName(id, id.replace(/^IAM:/, ""))}</span>;
                    })}<div className="small muted">{s.basis}</div>
                      {!!s.equal?.length && <div className="small muted" title={s.equal.join(", ")}>Scores the same as {s.equal.length} other fix{s.equal.length === 1 ? "" : "es"}, such as {s.equal.slice(0, 3).map((e) => e.replace(/^patch:/, "")).join(", ")}. Pick whichever suits you.</div>}</td>
                    <td><span className="tag fw">{FRAMEWORK[s.framework] ?? s.framework}</span></td>
                    <td className="num">{editing?.id === s.id ? (
                      <form onSubmit={(e) => { e.preventDefault(); if (+editing.v > 0) saveHours(s.id, +editing.v); }} style={{ display: "flex", gap: "0.3rem", justifyContent: "flex-end" }}>
                        <input type="number" min={0.5} step={0.5} autoFocus aria-label={`Hours for ${action(s)}`} value={editing.v}
                          onChange={(e) => setEditing({ id: s.id, v: e.target.value })} onKeyDown={(e) => e.key === "Escape" && setEditing(null)} style={{ width: 70 }} />
                        <button className="small">Save</button>
                        {s.estimate_is_yours && <button type="button" className="ghost small" onClick={() => saveHours(s.id, null)}>Use default</button>}
                      </form>
                    ) : <button className="linkish" title="Change this estimate" onClick={() => setEditing({ id: s.id, v: String(s.hours) })}>{hrs(s.hours)}</button>}</td>
                    <td className="num">{hrs(s.hours_total)}</td>
                    <td className="num">{pct(s.risk_reduction)}</td><td className="num">{pct(s.exposure_after)}</td>
                    <td>{s.targets_affected.join(", ") || "–"}</td><td>{s.owners?.join(", ") || "–"}</td>
                    <td>{!["patch", "iam", "move"].includes(s.framework) && <button className="ghost small" onClick={() => implement(s.id)}>Mark implemented</button>}</td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        </div>
      )}
    </>
  );
}
