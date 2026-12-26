"""What-if simulation: apply controls / patches in memory (nothing is saved) and compare with today."""
from .. import config
from .controls import apply_lever, candidates
from .edges import Model, build_graph
from .paths import exposure


def levers(m: Model, k: int = config.PATHS_K, limit: int = 40) -> list[dict]:
    """Everything that can lower exposure, each scored on its own (combinations can do more)."""
    G = build_graph(m)
    base = exposure(G, m, k)
    out = []
    for cand, fw in candidates(m, base, set(m.implemented), set(), None).items():
        impl, patched = apply_lever(cand, set(m.implemented), set())
        out.append({"id": cand, "framework": fw,
                    "risk_reduction": base["org_exposure"] - exposure(build_graph(m, impl, patched), m, k)["org_exposure"]})
    out.sort(key=lambda r: (-r["risk_reduction"], r["id"]))
    return out[:limit]


def simulate(m: Model, chosen: list[str], k: int = config.PATHS_K) -> dict:
    impl, patched = set(m.implemented), set()
    for lever in chosen:
        impl, patched = apply_lever(lever, impl, patched)
    G0, G1 = build_graph(m), build_graph(m, impl, patched)
    base, sim = exposure(G0, m, k), exposure(G1, m, k)
    p = lambda G, a, b: G[a][b]["p"] if G.has_edge(a, b) else 0.0
    edges = {}
    for exp in (base, sim):  # today's paths plus any new route the attacker would switch to
        for t in exp["targets"].values():
            for path in t["paths"]:
                for h in path["hops"]:
                    a, b = h["from"], h["to"]
                    edges[(a, b)] = {"from": a, "to": b, "p_before": p(G0, a, b), "p_after": p(G1, a, b)}
    return {
        "before": base["org_exposure"], "after": sim["org_exposure"],
        "targets": [{"id": t, "criticality": v["criticality"], "before": v["exposure"],
                     "after": sim["targets"][t]["exposure"], "paths_after": len(sim["targets"][t]["paths"])}
                    for t, v in base["targets"].items()],
        "edges": list(edges.values()),
    }
