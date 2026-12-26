import { useEffect, useState } from "react";
import { api, FRAMEWORK, moveName, pct, riskColor } from "../api";
import Route from "../Route";

const rating = (x: number) => (x >= 0.3 ? "Critical" : x >= 0.1 ? "High" : x >= 0.03 ? "Medium" : "Low");
const action = (id: string, fw: string) =>
  fw === "patch" ? `Patch ${id.replace(/^patch:/, "").split(",").join(", ")}` :
  fw === "iam" ? `Revoke ${id.replace(/^patch:IAM:/, "")}` : fw === "move" ? `Close "${moveName(id.slice(6))}"` : `Implement ${id} (${FRAMEWORK[fw] ?? fw})`;

export default function Report() {
  const [r, setR] = useState<any>(null);
  const [err, setErr] = useState("");
  useEffect(() => { api("/report").then(setR).catch((e) => setErr(`Couldn't build the report: ${e.message}`)); }, []);

  if (err) return <p className="error">{err}</p>;
  if (!r) return <p className="muted">Building the report: scoring every route and fix…</p>;
  const plan = r.plan;
  const cut = plan.exposure_before > 0 ? 1 - plan.exposure_after / plan.exposure_before : 0;
  const reachable = r.targets.filter((t: any) => t.path).length;

  return (
    <>
    <header className="page-head no-print">
      <div>
        <h1>Report</h1>
        <p className="lede">A one-page summary for leadership.</p>
      </div>
      <div className="actions"><button onClick={() => window.print()}>Print or save as PDF</button></div>
    </header>
    <article className="report">
      <header className="report-head">
        <div>
          <h2>Attack-path exposure</h2>
          <p className="muted small" style={{ margin: "0.4rem 0 0" }}>
            Generated {r.generated_at.replace("T", " ").replace("+00:00", "")} UTC from CISA KEV, FIRST EPSS ({r.stats.epss_date ?? "n/a"}), MITRE ATT&CK, D3FEND and NIST NVD.
          </p>
        </div>
        <div className="verdict">
          <div className="v" style={{ color: riskColor(r.org_exposure) }}>{pct(r.org_exposure)}</div>
          <div className="muted">{rating(r.org_exposure)} exposure</div>
        </div>
      </header>

      <section>
        <p style={{ fontSize: "1.15rem", maxWidth: "65ch" }}>
          {reachable} of {r.targets.length} crown jewels can be reached from the internet. Across {r.stats.assets} assets there are{" "}
          {r.stats.cves.toLocaleString()} known vulnerabilities; <strong>{r.stats.kev} are being exploited by attackers now</strong>
          {r.stats.ransomware > 0 && <>, {r.stats.ransomware} of them by ransomware groups</>}.{" "}
          The five actions below cut exposure by <strong>{(cut * 100).toFixed(0)}%</strong>, from {pct(plan.exposure_before)} to {pct(plan.exposure_after)}.
        </p>
      </section>

      <section>
        <h2>Do these first, in this order</h2>
        <table>
          <thead><tr><th>Step</th><th>Action</th><th className="num">Risk removed</th><th className="num">Exposure after</th><th>Effect</th><th>Owner</th></tr></thead>
          <tbody>
            {plan.plan.map((s: any, i: number) => (
              <tr key={s.id}><td>{i + 1}</td><td><strong>{action(s.id, s.framework)}</strong></td><td className="num">{pct(s.risk_reduction)}</td>
                <td className="num">{pct(s.exposure_after)}</td>
                <td>{s.targets_affected.length ? `Cuts off ${s.targets_affected.join(", ")}` : "Lowers attack likelihood"}</td>
                <td>{s.owners?.join(", ") || "–"}</td></tr>
            ))}
          </tbody>
        </table>
      </section>

      {r.targets.map((t: any) => (
        <section key={t.id} className="target">
          <div className="route-head">
            <h2 style={{ margin: 0 }}>{t.id}</h2>
            <span className="risk" style={{ color: riskColor(t.exposure) }}>{pct(t.exposure)}</span>
          </div>
          {!t.path ? <p>Not reachable from the internet.</p> : (
            <>
              <p className="muted small">Most likely of {t.path_count} route{t.path_count > 1 ? "s" : ""}. Criticality {t.criticality} of 5.</p>
              <Route nodes={t.path.nodes} legs={t.path.hops.map((h: any) => ({ p: h.p, via: moveName(h.cves[0]?.id ?? "") }))} />
              <p className="small">
                Exploited now on this route: {t.path.hops.flatMap((h: any) => h.cves.filter((c: any) => c.kev).map((c: any) => c.id)).join(", ") || "none"}.
              </p>
              {t.actors.length > 0 && (
                <p className="small">Groups documented to use these techniques:{" "}
                  {t.actors.map((a: any, i: number) => <span key={a.id}>{i > 0 && ", "}<a href={a.url}>{a.name}</a></span>)}.
                </p>
              )}
            </>
          )}
        </section>
      ))}

      <footer className="muted small" style={{ borderTop: "1px solid var(--rule)", paddingTop: "1rem", maxWidth: "75ch" }}>
        How this is scored: a vulnerability's likelihood is its EPSS score (at least 90% if CISA lists it as exploited), adjusted for attack
        complexity and for implemented controls mapped through MITRE ATT&CK. A route's likelihood is the product of its hops. The numbers
        rank risk against each other; they are not calibrated probabilities.
      </footer>
    </article>
    </>
  );
}
