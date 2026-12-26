import cytoscape from "cytoscape";
import type { RefObject } from "react";
import { reducedMotion, tok } from "./api";

const ICON = {
  internet: "M12 3a9 9 0 1 0 0 18 9 9 0 0 0 0-18M3 12h18M12 3c3 3 3 15 0 18M12 3c-3 3-3 15 0 18",
  server: "M4 4h16v7H4zM4 13h16v7H4zM8 7.5h.01M8 16.5h.01",
  store: "M4 6c0-1.7 3.6-3 8-3s8 1.3 8 3-3.6 3-8 3-8-1.3-8-3zM4 6v12c0 1.7 3.6 3 8 3s8-1.3 8-3V6M4 12c0 1.7 3.6 3 8 3s8-1.3 8-3",
};
const icon = (kind: keyof typeof ICON, color: string) => "data:image/svg+xml;utf8," + encodeURIComponent(
  `<svg xmlns="http://www.w3.org/2000/svg" width="24" height="24" viewBox="0 0 24 24" fill="none" stroke="${color}" stroke-width="1.75" stroke-linecap="round" stroke-linejoin="round"><path d="${ICON[kind]}"/></svg>`);

/** Shared look of both attack graphs. Classes: jewel (crown jewel), safe (no route left), blocked and skip (edges). */
export const createGraph = (container: HTMLElement, elements: cytoscape.ElementDefinition[] = []) => {
  const font = tok("--font-sans"), white = tok("--sheet"), ink = tok("--ink");
  return cytoscape({
    container, elements, maxZoom: 2, minZoom: 0.2,
    userZoomingEnabled: false,  // the wheel scrolls the page; GraphBar has zoom buttons
    autoungrabify: true,
    style: [
      { selector: "node", style: { shape: "rectangle", width: 192, height: 48, "background-color": white, "border-width": 1.5, "border-color": tok("--color-ink-subtle"),
          label: "data(label)", color: ink, "font-family": font, "font-size": 15, "font-weight": 600, "text-valign": "center", "text-halign": "center",
          "text-margin-x": 14, "text-wrap": "ellipsis", "text-max-width": "140px",
          "background-image": icon("server", tok("--ink-2")), "background-width": "20px", "background-height": "20px", "background-position-x": "12px", "background-position-y": "50%" } },
      { selector: 'node[id="INTERNET"]', style: { "background-color": ink, "border-color": ink, color: white, "background-image": icon("internet", white) } },
      { selector: "node.jewel", style: { "background-color": tok("--route"), "border-color": tok("--route"), color: white, "background-image": icon("store", white) } },
      { selector: "node.safe", style: { "background-color": tok("--safe"), "border-color": tok("--safe") } },
      { selector: "edge", style: { "curve-style": "round-taxi", "taxi-direction": "rightward", "taxi-turn": "20px", "taxi-radius": 8,
          "line-color": "data(color)", "target-arrow-color": "data(color)", "target-arrow-shape": "triangle", "arrow-scale": 1, width: "data(width)", "target-distance-from-node": 2,
          "target-label": "data(label)", "target-text-offset": 68, "target-text-margin-y": -24, "font-family": font, "font-size": 13, "font-weight": 500, color: ink, "text-wrap": "wrap", "line-height": 1.25,
          "text-background-color": white, "text-background-opacity": 1, "text-background-padding": "2px",
          "transition-property": "line-color, target-arrow-color, width", "transition-duration": reducedMotion() ? 0 : 450 } },
      { selector: "edge.skip", style: { "curve-style": "unbundled-bezier", "control-point-distances": -110, "control-point-weights": 0.5 } },
      { selector: "edge.blocked", style: { "line-style": "dashed", "line-dash-pattern": [8, 5], color: tok("--defence") } },
      { selector: "edge:selected", style: { "underlay-color": tok("--defence"), "underlay-opacity": 0.2, "underlay-padding": 7 } },
    ],
  });
};

const fit = (cy: cytoscape.Core) => { cy.fit(undefined, 32); if (cy.zoom() > 1) { cy.zoom(1); cy.center(); } };

/** First view: everything if it stays readable, otherwise the internet end at a readable size (drag for the rest). */
const open = (cy: cytoscape.Core) => {
  fit(cy);
  if (cy.zoom() >= 0.65) return;
  cy.zoom(0.75); cy.center();
  cy.pan({ x: 24 - cy.elements().boundingBox().x1 * 0.75, y: cy.pan().y });
};

/** Left to right: a node sits one column after its furthest predecessor, so arrows point right. */
export function layered(cy: cytoscape.Core) {
  const nodes = cy.nodes(), edges = cy.edges();
  let depth = new Map(nodes.map((n) => [n.id(), 0]));
  let moved = true;
  for (let pass = 0; moved && pass <= nodes.length; pass++) {
    moved = false;
    edges.forEach((e) => {
      const d = depth.get(e.source().id())! + 1;
      if (depth.get(e.target().id())! < d) { depth.set(e.target().id(), d); moved = true; }
    });
  }
  if (moved) {  // routes that loop back have no furthest predecessor: fall back to hops from the internet
    depth = new Map(nodes.map((n) => [n.id(), 0]));
    cy.elements().bfs({ roots: cy.getElementById("INTERNET"), directed: true, visit: (v, _e, _u, _i, d) => { depth.set(v.id(), d); } });
  }
  const columns: cytoscape.NodeSingular[][] = [];
  nodes.forEach((n) => { (columns[depth.get(n.id())!] ??= []).push(n); });
  const y = new Map<string, number>();
  columns.forEach((col, x) => {
    const pull = (n: cytoscape.NodeSingular) => {  // keep a node level with whatever leads to it
      const from = n.incomers("node").map((m) => y.get(m.id()) ?? 0);
      return from.length ? from.reduce((a, b) => a + b, 0) / from.length : 0;
    };
    col.map((n) => [n, pull(n)] as const).sort((a, b) => a[1] - b[1]).forEach(([n], i) => {
      y.set(n.id(), (i - (col.length - 1) / 2) * 92);
      n.position({ x: x * 340, y: y.get(n.id())! });
    });
  });
  edges.forEach((e) => { e.toggleClass("skip", depth.get(e.target().id())! - depth.get(e.source().id())! !== 1); });
  const rows = Math.max(1, ...columns.map((c) => c?.length ?? 0));
  cy.container()!.style.height = `${Math.min(600, 120 + rows * 92)}px`;
  cy.resize();
  open(cy);
}

/** Legend and zoom buttons above a graph. */
export function GraphBar({ cy, blocked }: { cy: RefObject<cytoscape.Core | null>; blocked?: boolean }) {
  const zoom = (by: number) => { const g = cy.current; g?.zoom({ level: g.zoom() * by, renderedPosition: { x: g.width() / 2, y: g.height() / 2 } }); };
  const key: [string, string][] = [["--route", "30% or more"], ["--ochre", "5 to 30%"], ["--safe", "under 5%"]];
  return (
    <div className="graph-bar">
      <span>Chance each hop works:</span>
      {key.map(([c, text]) => <span key={c} className="key" style={{ color: `var(${c})` }}><i /><span>{text}</span></span>)}
      {blocked && <span className="key dashed" style={{ color: "var(--defence)" }}><i /><span>blocked</span></span>}
      <span className="spacer" />
      <span className="zoom">
      <button className="ghost" aria-label="Zoom out" onClick={() => zoom(1 / 1.25)}>−</button>
      <button className="ghost" aria-label="Zoom in" onClick={() => zoom(1.25)}>+</button>
      <button className="ghost" onClick={() => cy.current && fit(cy.current)}>Fit</button>
      </span>
    </div>
  );
}
