import { useEffect, useState } from "react";
import { ago, api, pct } from "../api";

function Upload({ label, path, help, withAsset, needsAsset }: { label: string; path: string; help: string; withAsset?: boolean; needsAsset?: boolean }) {
  const [file, setFile] = useState<File | null>(null);
  const [asset, setAsset] = useState("");
  const [out, setOut] = useState("");
  const send = async () => {
    if (!file) return;
    const fd = new FormData();
    fd.append("file", file);
    setOut("Uploading…");
    try {
      const q = withAsset && asset ? `?asset=${encodeURIComponent(asset)}` : "";
      setOut(JSON.stringify(await api(path + q, { method: "POST", body: fd })));
    } catch (e: any) { setOut(`Error: ${e.message}`); }
  };
  const id = path.replace(/\W/g, "");
  return (
    <section>
      <h2><label htmlFor={id}>{label}</label></h2>
      <p className="muted">{help}</p>
      <div className="row">
        <input id={id} type="file" onChange={(e) => setFile(e.target.files?.[0] ?? null)} />
        {withAsset && <input placeholder={needsAsset ? "asset id" : "asset id (optional)"} aria-label="Asset id" value={asset} onChange={(e) => setAsset(e.target.value)} />}
        <button onClick={send} disabled={!file || (needsAsset && !asset)}>Upload</button>
      </div>
      {out && <code className={out.startsWith("Error") ? "error" : "muted"}>{out}</code>}
    </section>
  );
}

type Gate = { verdict: "pass" | "fail"; reasons: string[]; before: number; after: number; artifact: string | null; assets: string[];
  new_routes: { route: string; likelihood: number }[]; closed_routes: string[]; added: number; removed: number; markdown: string };

/** Dry run of the CI gate: would deploying this image open attack routes? Nothing is imported. */
function DeployCheck() {
  const [file, setFile] = useState<File | null>(null);
  const [asset, setAsset] = useState("");
  const [res, setRes] = useState<Gate | null>(null);
  const [err, setErr] = useState("");
  const [copied, setCopied] = useState(false);
  const send = async () => {
    if (!file) return;
    const fd = new FormData();
    fd.append("file", file);
    setErr(""); setRes(null); setCopied(false);
    try { setRes(await api<Gate>(`/gate/trivy${asset ? `?asset=${encodeURIComponent(asset)}` : ""}`, { method: "POST", body: fd })); }
    catch (e: any) { setErr(`Couldn't check the deploy: ${e.message}`); }
  };
  const ok = res?.verdict === "pass";
  return (
    <section>
      <h2><label htmlFor="gate-file">Check a deploy</label></h2>
      <p className="muted">Upload the Trivy scan of an image you're about to ship. It is scored against today's attack graph and nothing is saved. CI runs the same check with scripts/gate.sh.</p>
      <div className="row">
        <input id="gate-file" type="file" accept=".json" onChange={(e) => setFile(e.target.files?.[0] ?? null)} />
        <input placeholder="asset it will run as (optional)" aria-label="Asset id for the deploy check" value={asset} onChange={(e) => setAsset(e.target.value)} />
        <button onClick={send} disabled={!file}>Check deploy</button>
      </div>
      {err && <p className="error">{err}</p>}
      {res && (
        <div className="callout" style={{ borderLeftColor: ok ? "var(--safe)" : "var(--route)" }}>
          <p className="sentence" style={{ color: ok ? "var(--safe)" : "var(--route)" }}>{ok ? "Safe to ship" : "Don't ship this image"}</p>
          <p>{res.artifact ?? "The image"} on {res.assets.join(", ")}: overall exposure {pct(res.before)} to <strong>{pct(res.after)}</strong>. {res.added} CVE{res.added === 1 ? "" : "s"} added, {res.removed} fixed.</p>
          {res.reasons.length > 0 && <ul>{res.reasons.map((r) => <li key={r}>{r}</li>)}</ul>}
          {res.new_routes.length > 0 && <p>New routes: {res.new_routes.slice(0, 3).map((r) => `${r.route.replace("INTERNET", "Internet")} (${pct(r.likelihood)})`).join("; ")}.</p>}
          {res.closed_routes.length > 0 && <p style={{ color: "var(--safe)" }}>Closes: {res.closed_routes.slice(0, 3).map((r) => r.replace("INTERNET", "Internet")).join("; ")}.</p>}
          <button className="linkish" onClick={() => navigator.clipboard.writeText(res.markdown).then(() => setCopied(true))}>{copied ? "Copied" : "Copy as a PR comment"}</button>
        </div>
      )}
    </section>
  );
}

type Alert = { title: string; sections: { heading: string; lines: string[] }[] };
type Delivery = { kind: string; host: string; ok: boolean; status?: number; error?: string };
type AlertStatus = { webhooks: { kind: string; host: string }[]; invalid: number; min_rise: number; link: boolean;
  last: { at: string; title: string; results: Delivery[] } | null; preview: Alert | null };
const KIND: Record<string, string> = { slack: "Slack", teams: "Teams", json: "JSON webhook" };
const delivered = (rs: Delivery[]) => rs.map((r) => `${KIND[r.kind]} (${r.host}): ${r.ok ? "delivered" : `failed, ${r.error ?? `HTTP ${r.status}`}`}`).join("; ");

/** Where sync alerts go, what the next one would say, and a test send. Webhooks are configured in .env (they are secrets). */
function Alerts() {
  const [s, setS] = useState<AlertStatus | null>(null);
  const [out, setOut] = useState("");
  const [err, setErr] = useState("");
  const load = () => api<AlertStatus>("/alerts").then(setS).catch((e) => setErr(`Couldn't load alert settings: ${e.message}`));
  useEffect(() => { load(); }, []);
  const test = async () => {
    setOut("Sending…"); setErr("");
    try { const r = await api<{ results: Delivery[] }>("/alerts/test", { method: "POST" }); setOut(delivered(r.results)); load(); }
    catch (e: any) { setOut(""); setErr(`Couldn't send: ${e.message}`); }
  };
  return (
    <section>
      <h2>Alerts to Slack or Teams</h2>
      <p className="muted">After each sync, an alert goes out when something needs a person: a CVE on your assets newly listed as exploited, a new attack route to a crown jewel, exposure up by {(s?.min_rise ?? 0.001) * 100} percentage points or more, or a new fix-now finding. A quiet sync sends nothing.</p>
      {err && <p className="error">{err}</p>}
      {s && (s.webhooks.length === 0 ? (
        <p>No webhook set. Add a Slack incoming webhook or a Teams Workflows webhook to <code>ALERT_WEBHOOKS</code> in .env, then restart the API.
          {s.invalid > 0 && <span className="error"> {s.invalid} entr{s.invalid === 1 ? "y" : "ies"} there {s.invalid === 1 ? "isn't a" : "aren't"} valid URL{s.invalid === 1 ? "" : "s"}.</span>}</p>
      ) : (
        <>
          <p>Alerts go to {s.webhooks.map((w) => `${KIND[w.kind]} (${w.host})`).join(", ")}.
            {!s.link && " Set PUBLIC_UI_URL so each alert links back to this dashboard."}</p>
          <div className="row"><button className="ghost" onClick={test}>Send a test alert</button>{out && <span className="muted small">{out}</span>}</div>
        </>
      ))}
      {s?.last && <p className="small">Last alert {ago(s.last.at)}: {s.last.title}. {delivered(s.last.results)}.</p>}
      {s && (s.preview ? (
        <div className="callout">
          <p className="small muted" style={{ margin: 0 }}>If a sync ran now, the alert would say:</p>
          <p><strong>{s.preview.title}</strong></p>
          {s.preview.sections.map((x) => <div key={x.heading}><p className="small" style={{ margin: "0.5rem 0 0" }}><strong>{x.heading}</strong></p>
            <ul className="small">{x.lines.map((l) => <li key={l}>{l}</li>)}</ul></div>)}
        </div>
      ) : <p className="small muted">Nothing has changed since the last sync that would need an alert.</p>)}
    </section>
  );
}

export default function Import() {
  const [job, setJob] = useState<any>(null);
  const ingest = async (steps: string[]) => {
    try {
      const { job: id } = await api("/ingest", { method: "POST", body: JSON.stringify({ steps }) });
      setJob({ status: "running", steps });
      const poll = setInterval(async () => {
        const s = await api(`/jobs/${id}`).catch((e) => ({ status: "failed", error: e.message }));
        setJob(s);
        if (s.status !== "running") clearInterval(poll);
      }, 3000);
    } catch (e: any) { setJob({ status: "failed", error: e.message }); }
  };
  return (
    <>
      <header className="page-head">
        <div>
          <h1>Data</h1>
          <p className="lede">Keep threat intelligence current, and upload your inventory and scans. Upload the inventory first.</p>
        </div>
      </header>
      <section>
        <h2>Threat intelligence</h2>
        <p className="muted">Pulls ATT&CK, D3FEND, SigmaHQ detection rules, CISA KEV, CTID mappings, CWE/CAPEC, NVD and EPSS, then rebuilds the RAG index. The first full run takes several minutes.</p>
        <div className="row">
          <button onClick={() => ingest(["all"])} disabled={job?.status === "running"}>Sync all threat data</button>
          <button onClick={() => ingest(["kev", "nvd", "fallback", "epss", "rag"])} disabled={job?.status === "running"}>Refresh vulnerability data</button>
        </div>
        {job && <pre className="muted">{JSON.stringify(job, null, 2)}</pre>}
      </section>
      <Alerts />
      <Upload label="Asset inventory (assets.yaml)" path="/import/inventory"
        help="Zones, zone-to-zone reachability, assets, crown jewels and implemented controls. Import this first." />
      <Upload label="Nessus scan (.nessus)" path="/import/nessus" help="Hosts are matched to inventory assets by IP or hostname." />
      <Upload label="Trivy scan (JSON)" path="/import/trivy" withAsset
        help="trivy image --format json <image>. Matched to the asset whose image: field equals the scanned image, or to the asset id you enter." />
      <Upload label="Running software (text)" path="/import/runtime" withAsset needsAsset
        help="The output of scripts/running-packages.sh run on the asset. Flaws in operating-system packages that nothing runs stop forming attack routes. Upload it after that asset's scan." />
      <p className="muted">After importing scans, run "Refresh vulnerability data" so new CVEs get NVD, EPSS and technique data.</p>
      <DeployCheck />
    </>
  );
}
