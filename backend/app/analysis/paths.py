"""Top-k most likely attack paths (Yen's k-shortest simple paths on cost = -ln p)."""
import math
import random
from functools import lru_cache
from itertools import islice

import networkx as nx

from .. import config
from ..importers.inventory import INTERNET


def top_paths(G: nx.DiGraph, target: str, k: int = config.PATHS_K, source: str = INTERNET) -> list[dict]:
    if source not in G or target not in G:
        return []
    try:
        raw = list(islice(nx.shortest_simple_paths(G, source, target, weight="cost"), k))
    except nx.NetworkXNoPath:
        return []
    out = []
    for nodes in raw:
        hops = [{"from": a, "to": b, "p": G[a][b]["p"], "cves": G[a][b]["cves"], "top": G[a][b]["top"]}
                for a, b in zip(nodes, nodes[1:])]
        out.append({"nodes": nodes, "likelihood": math.prod(h["p"] for h in hops), "hops": hops})
    return out


MAX_EXACT_EDGES = 24  # above this the exact calculation can blow up, so sample instead
SAMPLES = 20000


@lru_cache(maxsize=4096)
def _mask(edge, p: float) -> int:
    """One bit per sampled world: is this edge open? Seeded by the edge, so before/after comparisons share worlds."""
    r = random.Random(repr(edge))
    return int("".join("1" if r.random() < p else "0" for _ in range(SAMPLES)), 2)


def any_path(paths: list[list[tuple]], prob: dict) -> float:
    """Chance that at least one path is fully open. Paths share hops, so they are not independent chances."""
    paths = frozenset(frozenset(p) for p in paths)
    edges = set().union(*paths) if paths else set()
    if len(edges) > MAX_EXACT_EDGES:
        hit = 0
        for path in paths:
            world = (1 << SAMPLES) - 1
            for e in path:
                world &= _mask(e, prob[e])
            hit |= world
        return bin(hit).count("1") / SAMPLES

    @lru_cache(maxsize=None)
    def solve(ps: frozenset) -> float:
        if not ps:
            return 0.0
        if frozenset() in ps:
            return 1.0
        if len(ps) == 1:
            return math.prod(prob[e] for e in next(iter(ps)))
        # Condition on the most shared edge: open, or closed.
        count = {}
        for path in ps:
            for e in path:
                count[e] = count.get(e, 0) + 1
        e = max(count, key=lambda x: (count[x], repr(x)))
        return (prob[e] * solve(frozenset(path - {e} for path in ps))
                + (1 - prob[e]) * solve(frozenset(path for path in ps if e not in path)))

    return solve(paths)


def exposure(G: nx.DiGraph, m, k: int = config.PATHS_K) -> dict:
    """Per crown jewel: chance that any of its top-k paths works. Org score: chance the attacker gets at least one
    crown jewel, counting a jewel of criticality c as c/5 of a loss. Adding a jewel can never lower it."""
    targets, prob, weighted = {}, {}, []
    for aid, a in m.assets.items():
        if a["crown_jewel"]:
            paths = top_paths(G, aid, k)
            routes = [[(h["from"], h["to"]) for h in p["hops"]] for p in paths]
            prob.update({(h["from"], h["to"]): h["p"] for p in paths for h in p["hops"]})
            targets[aid] = {"exposure": any_path(routes, prob), "criticality": a["criticality"], "paths": paths}
            loss = (aid, "lost")
            prob[loss] = a["criticality"] / 5
            weighted += [r + [loss] for r in routes]
    return {"org_exposure": any_path(weighted, prob), "targets": targets}
