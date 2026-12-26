import { useEffect, useState } from "react";
import { ago, api, pct, riskColor, type PageProps } from "../api";
import Route from "../Route";
import type { Finding } from "./Worklist";

type Target = { id: string; exposure: number; criticality: number; path_count: number; top_path: string[] | null;
  top_hops: { p: number; via: string; kev: boolean }[] };

export default function Overview({ go }: PageProps) {
  const [exp, setExp] = useState<{ org_exposure: number; targets: Target[] } | null>(null);
  const [work, setWork] = useState<Finding[]>([]);
  const [chg, setChg] = useState<any>(null);
  const [gaps, setGaps] = useState<{ level: string; title: string; detail: string; count: number; items: string[] }[]>([]);
  const [err, setErr] = useState("");

  useEffect(() => {
    api("/exposure").then(setExp).catch((e) => setErr(`Couldn't load the overview: ${e.message}.${e.message.includes("API key") ? "" : " Check that the API is running."}`));
    api<Finding[]>("/worklist").then(setWork).catch(() => {});
    api("/changes").then(setChg).catch(() => {});
    api("/data-health").then(setGaps).catch(() => {});
  }, []);

  if (err) return <p className="error">{err}</p>;
  if (!exp) return <p className="muted">Tracing attack paths…</p>;
  const reachable = exp.targets.filter((t) => t.top_path);
  const open = work.filter((f) => f.status === "open");
  const now = open.filter((f) => f.tier === 1);
  const byCve = new Map<string, Finding[]>();  // one fix (an upgrade) usually clears a CVE on every host
  now.forEach((f) => byCve.set(f.cve, [...(byCve.get(f.cve) ?? []), f]));
  const overdue = open.filter((f) => f.days_left < 0).length;
  const kev = new Set(open.filter((f) => f.kev).map((f) => f.cve)).size;
  const changes = chg?.since ? chg.new_kev.length + chg.new_routes.length + chg.new_findings.length + chg.epss_jumps.length : null;

  return (
    <>
      <header className="page-head">
        <div>
          {exp.targets.length === 0 ? (
            <>
              <h1>Mark your crown jewels to see who can reach them.</h1>
              <p className="lede">Set <code>crown_jewel: true</code> on your most valuable assets in assets.yaml, then <a href="#Import">upload it</a>.</p>
            </>
          ) : (
            <h1>
              {reachable.length === 0 ? "No crown jewel can be reached from the internet."
                : `An attacker can reach ${reachable.length} of ${exp.targets.length} crown jewels from the internet.`}
            </h1>
          )}
        </div>
        <div className="kpis" role="list">
          <a role="listitem" href="#Attack paths"><strong>{pct(exp.org_exposure)}</strong><span title="Chance an attacker reaches at least one crown jewel; less critical ones count for less">overall exposure</span></a>
          <a role="listitem" href="#Worklist/tier=1"><strong style={{ color: now.length ? "var(--route)" : undefined }}>{now.length}</strong><span>findings to fix now, of {open.length.toLocaleString()}</span></a>
          <a role="listitem" href="#Worklist"><strong style={{ color: overdue ? "var(--route)" : undefined }}>{overdue}</strong><span>past their deadline</span></a>
          <a role="listitem" href="#Worklist"><strong>{kev}</strong><span>exploited-in-the-wild CVEs on your assets</span></a>
          <a role="listitem" href="#Changes"><strong>{changes ?? "–"}</strong><span>{chg?.since ? `changes since ${ago(chg.since.at)}` : chg ? "no snapshot yet" : "checking for changes"}</span></a>
        </div>
      </header>

      <div className="overview-grid">
        <section className="card">
          <h2>Most likely route to each crown jewel</h2>
          <p className="muted small">Each hop shows the weakness used and how likely it is to work.</p>
          <div className="routes">
            {exp.targets.map((t) => (
              <div key={t.id}>
                <div className="route-head">
                  <h3><a href={`#Asset/${encodeURIComponent(t.id)}`}>{t.id}</a> <span className="muted small">criticality {t.criticality} of 5</span></h3>
                  <span className="risk" style={{ color: riskColor(t.exposure) }}>{pct(t.exposure)}</span>
                </div>
                {t.top_path ? <Route nodes={t.top_path} legs={t.top_hops} /> : <p className="muted">No route from the internet.</p>}
                {t.top_path && (
                  <button className="linkish small" onClick={() => go("Attack paths", t.id)}>
                    Inspect {t.path_count > 1 ? `all ${t.path_count} routes` : "this route"}
                  </button>
                )}
              </div>
            ))}
          </div>
        </section>

        <aside>
          <section className="card">
            <h2>Fix first</h2>
            {now.length === 0 ? <p className="muted">Nothing needs fixing this week.</p> : (
              <ol className="fix-first">
                {[...byCve.entries()].slice(0, 6).map(([cve, fs]) => (
                  <li key={cve}>
                    <a href={`#Worklist/q=${cve}`}><strong>{cve}</strong></a>{fs[0].kev && <span className="tag kev">exploited now</span>}
                    <span className="small">on {fs.map((f, i) => <span key={f.asset}>{i > 0 && ", "}<a href={`#Asset/${encodeURIComponent(f.asset)}`}>{f.asset}</a></span>)}</span>
                    <span className="small muted">{fs[0].reason}. {[...new Set(fs.map((f) => f.owner ?? "No owner"))].join(", ")}.</span>
                  </li>
                ))}
              </ol>
            )}
            {byCve.size > 6 && <a href="#Worklist/tier=1">All {now.length} in the worklist</a>}
          </section>
          {gaps.length > 0 && (
            <section className="card">
              <h2>What these numbers can't see</h2>
              <ul className="plain small">
                {gaps.map((g) => (
                  <li key={g.title}>
                    <strong>{g.title}{g.count > 0 && ` (${g.count})`}</strong><br />
                    <span className="muted">{g.detail}{g.items.length > 0 && ` ${g.items.slice(0, 4).join(", ")}${g.count > 4 ? "…" : ""}`}</span>
                  </li>
                ))}
              </ul>
            </section>
          )}
          {chg?.since && (
            <section className="card">
              <h2>Since {chg.since.reason.toLowerCase()}</h2>
              <ul className="plain small">
                <li>{chg.new_kev.length} newly exploited vulnerabilit{chg.new_kev.length === 1 ? "y" : "ies"} on your assets</li>
                <li>{chg.new_routes.length} new and {chg.closed_routes.length} closed attack routes</li>
                <li>{chg.new_findings.length} new and {chg.fixed_findings.length} fixed findings</li>
                <li>{chg.epss_jumps.length} sharp rise{chg.epss_jumps.length === 1 ? "" : "s"} in exploit likelihood</li>
              </ul>
              <a href="#Changes">See what changed</a>
            </section>
          )}
        </aside>
      </div>
    </>
  );
}
