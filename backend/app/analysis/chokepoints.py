"""Chokepoints: the assets and exploits that the attack routes depend on, and what fixing each one buys.

Two views:
  on routes  how much of the top-k route risk passes through an asset / uses an exploit (weighted by the
             route's likelihood and the crown jewel's criticality), and the exposure after fixing it
  centrality betweenness over the whole compromise graph (cost = -ln p, so shortest = most likely): how
             many of the likeliest asset-to-asset moves an asset brokers
  must-pass  per crown jewel, the fewest assets whose isolation cuts EVERY route (minimum vertex cut on
             the whole compromise graph, not only the top-k routes)
"""
import networkx as nx

from .. import config
from ..importers.inventory import INTERNET
from .edges import build_graph
from .paths import exposure


def isolate(G: nx.DiGraph, nodes) -> nx.DiGraph:
    G2 = G.copy()
    G2.remove_edges_from([e for n in nodes if n in G2 for e in [*G2.in_edges(n), *G2.out_edges(n)]])
    return G2


def must_pass(G: nx.DiGraph, target: str) -> dict:
    if target not in G or INTERNET not in G or not nx.has_path(G, INTERNET, target):
        return {"reachable": False, "direct": False, "cut": []}
    if G.has_edge(INTERNET, target):  # no asset sits between: only the target itself can be fixed
        return {"reachable": True, "direct": True, "cut": []}
    return {"reachable": True, "direct": False, "cut": sorted(nx.minimum_node_cut(G, INTERNET, target))}


def analyse(m, G: nx.DiGraph, exp: dict, k: int = config.PATHS_K, limit: int = 15) -> dict:
    routes = [(t, p, p["likelihood"] * v["criticality"]) for t, v in exp["targets"].items() for p in v["paths"]]
    total = sum(w for *_, w in routes) or 1.0
    base = exp["org_exposure"]

    assets, exploits = {}, {}
    for t, p, w in routes:
        for n in p["nodes"][1:-1]:  # stations in between: the internet and the crown jewel itself don't count
            a = assets.setdefault(n, {"id": n, "routes": 0, "share": 0.0, "targets": set()})
            a["routes"] += 1; a["share"] += w / total; a["targets"].add(t)
        for c in {c for h in p["hops"] for c in h["top"]}:  # the exploit an attacker would use on some hop
            e = exploits.setdefault(c, {"id": c, "routes": 0, "share": 0.0, "targets": set(), "tied": set(), "hops": set()})
            e["routes"] += 1; e["share"] += w / total; e["targets"].add(t)
            for h in p["hops"]:
                if c in h["top"]:
                    e["tied"] |= set(h["top"]) - {c}
                    e["hops"].add((h["from"], h["to"]))

    bc = nx.betweenness_centrality(G, weight="cost")
    for a in assets.values():
        a["centrality"] = bc.get(a["id"], 0.0)
        a["exposure_after"] = exposure(isolate(G, [a["id"]]), m, k)["org_exposure"]
    for e in exploits.values():
        # Patching one of several tied exploits changes nothing, so it is scored alone and with its ties.
        e["exposure_after"] = exposure(build_graph(m, patched={e["id"]}), m, k)["org_exposure"]
        e["exposure_after_with_tied"] = (exposure(build_graph(m, patched={e["id"], *e["tied"]}), m, k)["org_exposure"]
                                         if e["tied"] else e["exposure_after"])
        e["kev"] = m.cves[e["id"]]["kev"]

    def rows(d):
        out = sorted(d.values(), key=lambda r: (-r["share"], r["exposure_after"], r["id"]))[:limit]
        return [{**r, **{s: sorted(r[s]) for s in ("targets", "tied") if s in r},
                 **({"hops": [{"from": f, "to": t} for f, t in sorted(r["hops"])]} if "hops" in r else {})} for r in out]

    cuts = []
    for t, v in sorted(exp["targets"].items(), key=lambda x: -x[1]["exposure"]):
        mp = must_pass(G, t)
        after = exposure(isolate(G, mp["cut"]), m, k)["targets"][t]["exposure"] if mp["cut"] else v["exposure"]
        cuts.append({"target": t, "exposure": v["exposure"], "routes": len(v["paths"]), **mp, "exposure_after": after})

    return {"org_exposure": base, "routes": len(routes), "assets": rows(assets), "exploits": rows(exploits), "must_pass": cuts}
