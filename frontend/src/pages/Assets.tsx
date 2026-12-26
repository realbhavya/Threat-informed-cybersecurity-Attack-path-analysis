import { useEffect, useMemo, useState } from "react";
import { api, pct, type PageProps } from "../api";

type Row = { id: string; zone: string | null; ip: string | null; owner: string | null; criticality: number; crown_jewel: boolean; cves: number; kev_cves: number; max_epss: number | null };

export default function Assets(_: PageProps) {
  const [rows, setRows] = useState<Row[] | null>(null);
  const [err, setErr] = useState("");
  const [q, setQ] = useState("");
  useEffect(() => { api<Row[]>("/assets").then(setRows).catch((e) => setErr(`Couldn't load assets: ${e.message}`)); }, []);
  const shown = useMemo(() => (rows ?? []).filter((a) => !q || `${a.id} ${a.ip} ${a.owner} ${a.zone}`.toLowerCase().includes(q.toLowerCase())), [rows, q]);
  if (err) return <p className="error">{err}</p>;
  if (!rows) return <p className="muted">Loading assets…</p>;
  return (
    <>
      <header className="page-head">
        <div>
          <h1>Assets</h1>
          <p className="lede">Open an asset to see how attackers reach it and what they could reach from it.</p>
        </div>
      </header>
      <div className="filters">
        <input type="search" placeholder="Name, IP, owner or zone" aria-label="Filter assets" value={q} onChange={(e) => setQ(e.target.value)} />
        <span className="spacer" /><span className="muted small">{shown.length} assets</span>
      </div>
      {rows.length === 0 ? <p>No assets yet. <a href="#Import">Upload your inventory</a> to start.</p> : (
        <table className="dense">
          <thead><tr><th>Asset</th><th>Owner</th><th>Zone</th><th>IP</th><th className="num">Criticality</th><th className="num">Vulnerabilities</th><th className="num">Exploited now</th><th className="num">Highest EPSS</th></tr></thead>
          <tbody>
            {shown.map((a) => (
              <tr key={a.id}>
                <td><a href={`#Asset/${encodeURIComponent(a.id)}`}><strong>{a.id}</strong></a> {a.crown_jewel && <span className="tag">crown jewel</span>}</td>
                <td>{a.owner ?? <span className="muted">Unassigned</span>}</td><td>{a.zone}</td><td>{a.ip ?? "–"}</td>
                <td className="num">{a.criticality}</td><td className="num">{a.cves.toLocaleString()}</td>
                <td className="num" style={{ color: a.kev_cves ? "var(--route)" : undefined, fontWeight: a.kev_cves ? 700 : 400 }}>{a.kev_cves}</td>
                <td className="num">{pct(a.max_epss)}</td>
              </tr>
            ))}
          </tbody>
        </table>
      )}
    </>
  );
}
