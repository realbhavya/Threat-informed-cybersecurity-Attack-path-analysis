import { StrictMode, useEffect, useState, type FC } from "react";
import { createRoot } from "react-dom/client";
import "@fontsource-variable/ibm-plex-sans";
import "./design-tokens.css";
import "./styles.css";
import { ago, api, type PageProps } from "./api";
import Overview from "./pages/Overview";
import Changes from "./pages/Changes";
import Worklist from "./pages/Worklist";
import AttackPaths from "./pages/AttackPaths";
import Assets from "./pages/Assets";
import Asset from "./pages/Asset";
import Simulator from "./pages/Simulator";
import Controls from "./pages/Controls";
import Report from "./pages/Report";
import Ask from "./pages/Ask";
import Import from "./pages/Import";
import Advisory from "./pages/Advisory";
import Detection from "./pages/Detection";
import Replay from "./pages/Replay";
import Chokepoints from "./pages/Chokepoints";

// Hash keys stay stable for #links; labels are in the user's words.
const PAGES: Record<string, FC<PageProps>> = { Overview, Changes, Worklist, Advisory, Detection, "Attack paths": AttackPaths, Replay, Chokepoints, Assets, Asset, Simulator, Controls, Report, Ask, Import };
const NAV: { group: string; pages: [string, string][] }[] = [
  { group: "Today", pages: [["Overview", "Overview"], ["Changes", "What changed"], ["Worklist", "Worklist"], ["Advisory", "Advisory check"]] },
  { group: "Investigate", pages: [["Attack paths", "Attack paths"], ["Replay", "Replay"], ["Chokepoints", "Chokepoints"], ["Assets", "Assets"], ["Detection", "Detection"], ["Simulator", "What-if"]] },
  { group: "Act", pages: [["Controls", "Fix plan"], ["Report", "Report"]] },
  { group: "Tools", pages: [["Ask", "Ask"], ["Import", "Data"]] },
];

const ICONS: Record<string, string> = {  // 24px stroke paths
  Overview: "M3 11.5 12 4l9 7.5M5.5 9.5V20h13V9.5",
  Changes: "M3.5 12a8.5 8.5 0 1 0 2.5-6L3.5 8.5M3.5 4v4.5H8M12 7.5V12l3 2",
  Worklist: "M10 6h11M10 12h11M10 18h11M3 6l1.5 1.5L7 5M3 12l1.5 1.5L7 11M3 18l1.5 1.5L7 17",
  Advisory: "M6 3h8l5 5v13H6zM14 3v5h5M9 13h7M9 17h7",
  "Attack paths": "M7 5h8.5a3.5 3.5 0 0 1 0 7h-7a3.5 3.5 0 0 0 0 7H17M3 5a2 2 0 1 0 4 0 2 2 0 1 0-4 0M17 19a2 2 0 1 0 4 0 2 2 0 1 0-4 0",
  Replay: "M7 4.5v15l12-7.5z",
  Chokepoints: "M3 4.5h18l-7 8.5v7l-4-2v-5z",
  Assets: "M4 4h16v7H4zM4 13h16v7H4zM8 7.5h.01M8 16.5h.01",
  Detection: "M2.5 12S6 5.5 12 5.5 21.5 12 21.5 12 18 18.5 12 18.5 2.5 12 2.5 12M9 12a3 3 0 1 0 6 0 3 3 0 1 0-6 0",
  Simulator: "M3 7h9M18 7h3M3 17h3M12 17h9M12 7a3 3 0 1 0 6 0 3 3 0 1 0-6 0M6 17a3 3 0 1 0 6 0 3 3 0 1 0-6 0",
  Controls: "M12 3l8 3v6c0 5-3.5 8-8 9-4.5-1-8-4-8-9V6zM8.5 12l2.5 2.5 4.5-5",
  Report: "M5 20v-9M12 20V4M19 20v-6M3 20h18",
  Ask: "M4 4.5h16v12H10l-5 4v-4H4z",
  Import: "M4 6c0-1.7 3.6-3 8-3s8 1.3 8 3-3.6 3-8 3-8-1.3-8-3zM4 6v12c0 1.7 3.6 3 8 3s8-1.3 8-3V6M4 12c0 1.7 3.6 3 8 3s8-1.3 8-3",
};

const parse = () => {
  const [p, ...rest] = decodeURIComponent(location.hash.slice(1)).split("/");
  return { page: p in PAGES ? p : "Overview", arg: rest.join("/") };
};
const go = (page: string, arg = "") => { location.hash = arg ? `${page}/${arg}` : page; };

function Search() {
  const [q, setQ] = useState("");
  const [res, setRes] = useState<{ assets: { id: string; owner: string | null }[]; cves: { id: string; kev: boolean; assets: number }[] } | null>(null);
  useEffect(() => {
    if (q.trim().length < 2) { setRes(null); return; }
    const t = setTimeout(() => api(`/search?q=${encodeURIComponent(q.trim())}`).then(setRes).catch(() => setRes(null)), 200);
    return () => clearTimeout(t);
  }, [q]);
  useEffect(() => {
    const close = () => setQ("");
    addEventListener("hashchange", close);
    return () => removeEventListener("hashchange", close);
  }, []);
  const pick = (page: string, arg: string) => { go(page, arg); setQ(""); };
  const empty = res && !res.assets.length && !res.cves.length;
  return (
    <div className="search" onKeyDown={(e) => e.key === "Escape" && setQ("")}
      onBlur={(e) => { if (!e.currentTarget.contains(e.relatedTarget as Node)) setRes(null); }}>
      <input type="search" placeholder="Find an asset, IP, owner or CVE" aria-label="Search" value={q} onChange={(e) => setQ(e.target.value)} />
      {res && (
        <div className="results">
          {empty && <p className="muted small">Nothing matches “{q}”.</p>}
          {res.assets.map((a) => <button key={a.id} onClick={() => pick("Asset", a.id)}><strong>{a.id}</strong> <span className="muted">{a.owner ?? "no owner"}</span></button>)}
          {res.cves.map((c) => <button key={c.id} onClick={() => pick("Worklist", `q=${c.id}`)}><strong>{c.id}</strong> <span className="muted">on {c.assets} asset{c.assets === 1 ? "" : "s"}{c.kev ? ", exploited now" : ""}</span></button>)}
        </div>
      )}
    </div>
  );
}

function SyncStatus() {
  const [s, setS] = useState<{ last: string | null; running: unknown[] } | null>(null);
  useEffect(() => {
    const load = () => api("/sync").then(setS).catch(() => {});
    load();
    const t = setInterval(load, 60_000);
    return () => clearInterval(t);
  }, []);
  if (!s) return null;
  return (
    <a className="sync" href="#Import" title="Threat intelligence: CISA KEV, NVD and EPSS">
      {s.running.length ? "Syncing threat data…" : `Threat data updated ${ago(s.last)}`}
    </a>
  );
}

function App() {
  const [{ page, arg }, setRoute] = useState(parse);
  useEffect(() => {
    const on = () => { setRoute(parse()); window.scrollTo(0, 0); };
    addEventListener("hashchange", on);
    return () => removeEventListener("hashchange", on);
  }, []);
  const Current = PAGES[page];
  const current = page === "Asset" ? "Assets" : page;
  return (
    <div className="console">
      {/* A button, not href="#main": the hash is the router */}
      <button className="skip" onClick={() => document.getElementById("main")?.focus()}>Skip to content</button>
      <aside className="side">
        <a className="wordmark" href="#Overview">Threat paths</a>
        <nav aria-label="Main">
          {NAV.map((g) => (
            <div className="nav-group" key={g.group}>
              <span className="group">{g.group}</span>
              {g.pages.map(([key, label]) => (
                <a key={key} href={`#${key}`} aria-current={key === current ? "page" : undefined}>
                  <svg viewBox="0 0 24 24" aria-hidden><path d={ICONS[key]} /></svg>{label}
                </a>
              ))}
            </div>
          ))}
        </nav>
      </aside>
      <div className="work">
        <div className="topbar">
          <Search />
          <SyncStatus />
          <button className="linkish" onClick={() => {
            const k = prompt("API key (leave empty if the API has none)", localStorage.getItem("apiKey") ?? "");
            if (k !== null) { localStorage.setItem("apiKey", k.trim()); location.reload(); }
          }}>API key</button>
        </div>
        <main id="main" tabIndex={-1}><Current key={page + "/" + arg} arg={arg} go={go} /></main>
      </div>
    </div>
  );
}

createRoot(document.getElementById("root")!).render(<StrictMode><App /></StrictMode>);
