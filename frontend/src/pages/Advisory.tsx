import { useState } from "react";
import { api, downloadCsv, pct, sourceUrl, TIER, type PageProps } from "../api";
import { DueCell, fixText, ticket, type Finding } from "./Worklist";

type Cve = { id: string; known: boolean; kev?: boolean; name?: string; kev_due?: string; ransomware?: boolean; epss?: number | null; summary?: string; assets: string[]; on_route: boolean };
type Result = {
  cves: Cve[]; findings: Finding[]; products: string[];
  product_matches: { name: string; asset: string; owner: string | null; evidence: string[] }[];
  provider: string | null; note: string | null;
  exposure: { before: number; after: number; targets: { id: string; before: number; after: number }[] } | null;
};

// Real public text (CISA's Log4Shell alert, shortened), so the example shows a true match on the demo data.
const EXAMPLE = `CISA urges organizations to patch CVE-2021-44228, a critical remote code execution vulnerability in Apache Log4j 2 (log4j-core versions 2.0-beta9 through 2.14.1), known as Log4Shell. Products that bundle log4j-core, including Apache Solr, are affected. Follow-up fixes address CVE-2021-45046 and CVE-2021-45105. Upgrade to Log4j 2.17.1 or later.`;

const asLink = (a: string) => <a key={a} href={`#Asset/${encodeURIComponent(a)}`}>{a}</a>;
const join = (xs: React.ReactNode[]) => xs.flatMap((x, i) => (i ? [", ", x] : [x]));

export default function Advisory(_: PageProps) {
  const [text, setText] = useState("");
  const [llm, setLlm] = useState(false);
  const [res, setRes] = useState<Result | null>(null);
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState("");

  const check = async () => {
    setBusy(true); setErr("");
    try { setRes(await api<Result>("/advisory", { method: "POST", body: JSON.stringify({ text, use_llm: llm }) })); }
    catch (e: any) { setErr(`Couldn't check the advisory: ${e.message}`); }
    finally { setBusy(false); }
  };

  const open = res?.findings.filter((f) => f.status === "open") ?? [];
  const assets = [...new Set([...(res?.findings.map((f) => f.asset) ?? []), ...(res?.product_matches.map((m) => m.asset) ?? [])])];
  const owners = [...new Set(res?.findings.map((f) => f.owner ?? "unassigned") ?? [])];
  const onRoute = res?.cves.filter((c) => c.on_route).length ?? 0;
  const cut = res?.exposure ? res.exposure.before - res.exposure.after : 0;

  return (
    <>
      <header className="page-head">
        <div>
          <h1>Advisory check</h1>
          <p className="lede">Paste a vendor advisory, a CISA alert or a news article. See whether it affects you, who owns the fix and what patching buys.</p>
        </div>
      </header>

      <section>
        <label htmlFor="adv" className="small">Advisory text</label>
        <textarea id="adv" rows={7} value={text} onChange={(e) => setText(e.target.value)}
          placeholder="Paste the advisory here. CVE ids are matched exactly; product names are matched against the packages and images you run." />
        <div className="row" style={{ marginTop: "0.75rem" }}>
          <button onClick={check} disabled={busy || text.trim().length < 10}>{busy ? "Checking…" : "Check impact"}</button>
          <label className="row" style={{ margin: 0, gap: "0.4rem" }}>
            <input type="checkbox" checked={llm} onChange={(e) => setLlm(e.target.checked)} />
            Also ask the LLM for product names (slower)
          </label>
          <button className="linkish" onClick={() => { setText(EXAMPLE); setRes(null); }}>Use an example</button>
        </div>
        {err && <p className="error">{err}</p>}
      </section>

      {res && (
        <>
          <section className={assets.length ? "callout" : ""}>
            <p className="sentence" style={{ color: assets.length ? "var(--route)" : "var(--safe)" }}>
              {assets.length ? `Affects ${assets.length} asset${assets.length === 1 ? "" : "s"}${onRoute ? `, on attack routes to crown jewels` : ""}.`
                : "Nothing you run matches this advisory."}
            </p>
            {assets.length > 0 && <p>{join(assets.map(asLink))}. {owners.length > 0 && <>Owners: {owners.join(", ")}.</>}</p>}
            {res.exposure && (cut > 0.001
              ? <p>Patching them takes overall exposure from <strong>{pct(res.exposure.before)}</strong> to <strong style={{ color: "var(--safe)" }}>{pct(res.exposure.after)}</strong>.</p>
              : <p>Patching only these barely changes exposure ({pct(res.exposure.before)} to {pct(res.exposure.after)}): the same hops have other exploits that work as well. The <a href="#Controls">fix plan</a> shows what breaks the routes.</p>)}
            {!assets.length && <p className="muted">Checked {res.cves.length} CVE{res.cves.length === 1 ? "" : "s"}{res.products.length ? ` and ${res.products.length} product names` : ""} against your last scans. A host that was never scanned can't match.</p>}
          </section>

          {res.cves.length > 0 && (
            <section>
              <h2>CVEs named</h2>
              <table className="dense">
                <thead><tr><th>CVE</th><th>Exploited in the wild</th><th className="num">EPSS</th><th>In your environment</th><th>What it is</th></tr></thead>
                <tbody>
                  {res.cves.map((c) => (
                    <tr key={c.id}>
                      <td><a href={sourceUrl(c.id)!} target="_blank" rel="noreferrer">{c.id}</a></td>
                      <td>{!c.known ? <span className="muted">Not in the threat data</span> : c.kev
                        ? <><span className="tag kev">yes</span>{c.ransomware && <span className="tag kev">ransomware</span>}{c.kev_due && <span className="small muted"> CISA deadline {c.kev_due}</span>}</>
                        : "no"}</td>
                      <td className="num">{pct(c.epss)}</td>
                      <td>{c.assets.length ? <>{join(c.assets.map(asLink))}{c.on_route && <span className="tag kev">on a route</span>}</> : <span className="muted">Not found</span>}</td>
                      <td className="small why">{c.name ?? c.summary ?? ""}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </section>
          )}

          {open.length > 0 && (
            <section>
              <div className="section-head">
                <h2>What to fix</h2>
                <button className="linkish" onClick={() => downloadCsv("advisory-tickets.csv", open.map(ticket))}>Export tickets</button>
              </div>
              <table className="dense">
                <thead><tr><th>Priority</th><th>Finding</th><th>Owner</th><th>Fix</th><th>Due</th></tr></thead>
                <tbody>
                  {open.map((f) => (
                    <tr key={f.asset + f.cve}>
                      <td><span className="tier" style={{ "--c": TIER[f.tier].color } as React.CSSProperties}>{TIER[f.tier].label}</span></td>
                      <td>{f.cve} on {asLink(f.asset)}</td>
                      <td>{f.owner ?? <span className="muted">Unassigned</span>}</td>
                      <td className="fix small">{fixText(f) || <span className="muted">See advisory</span>}</td>
                      <td><DueCell f={f} /></td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </section>
          )}

          {res.product_matches.length > 0 && (
            <section>
              <h2>Products named that you run</h2>
              <p className="muted">Matched by name, not version: check whether the installed version is in the affected range.</p>
              <table className="dense">
                <thead><tr><th>Product</th><th>Asset</th><th>Owner</th><th>Installed</th></tr></thead>
                <tbody>
                  {res.product_matches.map((m) => (
                    <tr key={m.name + m.asset}><td><strong>{m.name}</strong></td><td>{asLink(m.asset)}</td><td>{m.owner ?? "–"}</td><td className="small">{m.evidence.join("; ")}</td></tr>
                  ))}
                </tbody>
              </table>
            </section>
          )}
          {res.note && <p className="small muted">{res.note}</p>}
        </>
      )}
    </>
  );
}
