import { useEffect, useState } from "react";
import { api, moveName, pct, riskColor, type PageProps } from "../api";
import Route, { type Leg } from "../Route";

type Grade = "cve" | "technique" | "logs" | "blind";
type Rule = { id: string; title: string; level: string; logsource: string; url: string; kind: "cve" | "technique"; collected: boolean };
type Hop = { from: string; to: string; p: number; cves: string[]; techniques: string[]; grade: Grade; rule_count: number; cve_rule_count: number; rules: Rule[] };
type Coverage = {
  rules_loaded: number; collected: string[];
  sources: { logsource: string; matches: number }[];
  hops: Hop[];
  routes: { target: string; nodes: string[]; likelihood: number; grades: Grade[]; unseen: boolean }[];
  suggestions: { logsource: string; hops: number; routes: number; rules: number; cve_rules: number }[];
  summary: { routes: number; unseen: number; hops: number } & Record<Grade, number>;
};

export const GRADE: Record<Grade, { label: string; short: string; tone?: Leg["tone"] }> = {
  cve: { label: "Rule for the exact exploit", short: "watched", tone: "seen" },
  technique: { label: "Generic rules only", short: "generic rules", tone: "partial" },
  logs: { label: "Rules exist, logs not collected", short: "logs missing" },
  blind: { label: "No public rule", short: "blind" },
};
const name = (n: string) => (n === "INTERNET" ? "Internet" : n);

export default function Detection(_: PageProps) {
  const [d, setD] = useState<Coverage | null>(null);
  const [err, setErr] = useState("");
  const [saving, setSaving] = useState(false);
  const load = () => api<Coverage>("/detection").then(setD).catch((e) => setErr(`Couldn't load detection coverage: ${e.message}`));
  useEffect(() => { load(); }, []);

  const setSources = async (keys: string[]) => {
    setSaving(true);
    try { await api("/detection/logsources", { method: "PUT", body: JSON.stringify({ logsources: keys }) }); await load(); }
    catch (e: any) { setErr(`Couldn't save log sources: ${e.message}`); }
    finally { setSaving(false); }
  };

  if (err) return <p className="error">{err}</p>;
  if (!d) return <p className="muted">Checking every hop against public detection rules…</p>;
  if (!d.rules_loaded) return (
    <>
      <header className="page-head"><h1>Detection coverage</h1></header>
      <p>Detection rules aren't loaded yet. On the <a href="#Import">Data page</a>, run "Sync all threat data" to pull the SigmaHQ rule set.</p>
    </>
  );

  const hop = (a: string, b: string) => d.hops.find((h) => h.from === a && h.to === b)!;
  const collected = new Set(d.collected);
  const shownSources = [...new Set([...d.collected, ...d.sources.slice(0, 14).map((s) => s.logsource)])];
  const toggle = (k: string) => setSources(collected.has(k) ? d.collected.filter((x) => x !== k) : [...d.collected, k]);

  return (
    <>
      <header className="page-head">
        <div>
          <h1 className="headline" style={{ maxWidth: "30ch" }}>
            {d.summary.unseen === 0 ? "Every route to a crown jewel would trip at least one alert."
              : `${d.summary.unseen} of ${d.summary.routes} routes to crown jewels could run end to end without one alert.`}
          </h1>
          <p className="lede">Each hop is checked against {d.rules_loaded.toLocaleString()} public SigmaHQ rules, for the exact CVE the attacker would use and for the ATT&CK techniques of that move. Tick the logs your SIEM collects.</p>
        </div>
      </header>

      <div className="kpis" style={{ gridTemplateColumns: "repeat(4, minmax(0, 1fr))" }}>
        {(Object.keys(GRADE) as Grade[]).map((g) => (
          <a key={g} href="#Detection" onClick={(e) => { e.preventDefault(); document.getElementById(`hops`)?.scrollIntoView(); }}>
            <strong style={{ color: g === "cve" ? "var(--defence)" : g === "technique" ? "var(--ochre)" : "var(--route)" }}>{d.summary[g]}</strong>
            <span>{GRADE[g].label}</span>
          </a>
        ))}
      </div>

      <div className="overview-grid">
        <section>
          <h2>Routes, as your SIEM would see them</h2>
          <div className="routes">
            {d.routes.map((r, i) => (
              <div key={i}>
                <div className="route-head">
                  <h3>To {r.target} {r.unseen && <span className="tag kev">no alert on any hop</span>}</h3>
                  <span className="risk" style={{ color: riskColor(r.likelihood) }}>{pct(r.likelihood)}</span>
                </div>
                <Route nodes={r.nodes} legs={r.nodes.slice(1).map((n, j) => {
                  const h = hop(r.nodes[j], n);
                  return { p: h.p, via: `${moveName(h.cves[0])}: ${GRADE[h.grade].label}`, tone: GRADE[h.grade].tone, note: `${moveName(h.cves[0], "role credentials")}, ${GRADE[h.grade].short}` };
                })} />
              </div>
            ))}
          </div>
          <p className="small muted">Blue: a rule written for that exact CVE would fire on logs you collect. Ochre: only generic rules for the technique, which may not catch this exploit. Red: nothing you collect would alert.</p>
        </section>

        <aside>
          <h2>Turn on next</h2>
          {d.suggestions.length === 0 ? <p className="muted">Collecting more logs wouldn't light up any further hop with today's public rules.</p> : (
            <ol className="fix-first">
              {d.suggestions.slice(0, 4).map((s) => (
                <li key={s.logsource}>
                  <strong>{s.logsource}</strong>
                  <span className="small muted">
                    {s.routes ? `Makes ${s.routes} silent route${s.routes === 1 ? "" : "s"} visible. ` : ""}Watches {s.hops} more hop{s.hops === 1 ? "" : "s"} with {s.rules} rule{s.rules === 1 ? "" : "s"}{s.cve_rules ? `, ${s.cve_rules} for the exact CVE` : ""}.
                  </span>
                  <button className="linkish small" disabled={saving} onClick={() => setSources([...d.collected, s.logsource])}>We collect this</button>
                </li>
              ))}
            </ol>
          )}
          <h2 style={{ marginTop: "1.75rem" }}>Logs you collect</h2>
          <ul className="plain">
            {shownSources.map((k) => (
              <li key={k}>
                <label className="row" style={{ margin: 0, gap: "0.5rem", color: "var(--ink)" }}>
                  <input type="checkbox" checked={collected.has(k)} disabled={saving} onChange={() => toggle(k)} />
                  {k} <span className="small muted">{d.sources.find((s) => s.logsource === k)?.matches ?? 0} relevant rules</span>
                </label>
              </li>
            ))}
          </ul>
        </aside>
      </div>

      <section id="hops" style={{ marginTop: "2.5rem" }}>
        <h2>Every hop</h2>
        <table className="dense">
          <thead><tr><th>Hop</th><th>Attacker uses</th><th>Coverage</th><th>Best rules</th><th className="num">Rules</th></tr></thead>
          <tbody>
            {d.hops.map((h) => (
              <tr key={h.from + h.to}>
                <td><strong>{name(h.from)}</strong> to <strong>{name(h.to)}</strong></td>
                <td className="small">{h.cves[0].startsWith("IAM:") ? "Stolen instance-role credentials" : h.cves.map((c) => moveName(c)).join(", ")}<br /><span className="muted">{h.techniques.join(", ")}</span></td>
                <td><span className="tier" style={{ "--c": h.grade === "cve" ? "var(--defence)" : h.grade === "technique" ? "var(--ochre)" : "var(--route)" } as React.CSSProperties}>{GRADE[h.grade].label}</span></td>
                <td className="small" style={{ maxWidth: "44ch" }}>
                  {h.rules.slice(0, 3).map((r) => (
                    <div key={r.id}>
                      <a href={r.url} target="_blank" rel="noreferrer">{r.title}</a>{" "}
                      <span className={r.collected ? "" : "muted"}>{r.logsource}{r.collected ? "" : ", not collected"}</span>
                      {r.kind === "cve" && <span className="tag fw">this CVE</span>}
                    </div>
                  ))}
                  {!h.rules.length && <span className="muted">None in SigmaHQ. Write one, or watch the next hop.</span>}
                </td>
                <td className="num">{h.rule_count}</td>
              </tr>
            ))}
          </tbody>
        </table>
      </section>
    </>
  );
}
