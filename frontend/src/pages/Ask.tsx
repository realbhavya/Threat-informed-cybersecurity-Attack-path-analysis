import { useState } from "react";
import { api } from "../api";

export default function Ask() {
  const [q, setQ] = useState("How can an attacker reach my crown jewels, and what should I fix first?");
  const [res, setRes] = useState<any>(null);
  const [err, setErr] = useState("");
  const [loading, setLoading] = useState(false);

  const ask = () => {
    setLoading(true);
    setErr("");
    api("/ask", { method: "POST", body: JSON.stringify({ question: q }) })
      .then(setRes).catch((e) => setErr(e.message)).finally(() => setLoading(false));
  };
  const byId = Object.fromEntries((res?.sources ?? []).map((s: any) => [s.id, s]));

  // Render [ID, ID] citations as links to the source list.
  const render = (text: string) =>
    text.split(/(\[[^\]]+\])/g).map((part, i) => {
      const m = part.match(/^\[(.+)\]$/);
      if (!m) return part;
      return <sup key={i}>{m[1].split(",").map((id) => id.trim()).map((id) => (
        <a key={id} href={`#src-${id}`} className="tag fw" title={byId[id]?.text}>{id}</a>
      ))}</sup>;
    });

  return (
    <>
      <header className="page-head"><h1>Ask about your attack paths</h1></header>
      <div className="card">
        <label htmlFor="q" className="muted">Every claim in the answer must cite an ATT&CK, D3FEND, NVD, KEV or attack-path record. Citations the model invents are removed.</label>
        <textarea id="q" value={q} onChange={(e) => setQ(e.target.value)} />
        <div className="row" style={{ marginTop: 8 }}>
          <button onClick={ask} disabled={loading || q.trim().length < 3}>{loading ? "Thinking…" : "Ask"}</button>
          {err && <span className="error">{err}</span>}
        </div>
      </div>
      {res && (
        <div className="card">
          <p className="muted">Answered by {res.provider}</p>
          <div className="answer">{render(res.answer)}</div>
          {res.invalid.length > 0 && <p className="error">Removed citations not in the retrieved records: {res.invalid.join(", ")}</p>}
          {res.uncited_sentences.length > 0 && (
            <details><summary className="muted">{res.uncited_sentences.length} sentence(s) without a citation; verify them before acting</summary>
              <ul>{res.uncited_sentences.map((s: string, i: number) => <li key={i}>{s}</li>)}</ul></details>
          )}
          <h2 style={{ marginTop: 16 }}>Sources</h2>
          <ul>{res.sources.map((s: any) => (
            <li key={s.id} id={`src-${s.id}`}>
              <strong>{s.url ? <a href={s.url} target="_blank" rel="noreferrer">{s.id}</a> : s.id}</strong>{" "}
              <span className="muted">{s.text}</span>
            </li>
          ))}</ul>
        </div>
      )}
    </>
  );
}
