"""Control prioritization: greedily pick the control / patch that cuts organisation exposure most, repeat."""
from .. import config
from .edges import Model, build_graph
from .paths import exposure


# Edge likelihood is the best exploit, so only the strongest few CVEs per hop can move it.
TOP_CVES = 5


def _broken(exp: dict, G2) -> list[tuple]:
    """Paths from `exp` that no longer exist in G2 (some hop lost every exploitable CVE)."""
    return [(t, p["nodes"]) for t, v in exp["targets"].items() for p in v["paths"]
            if any(not G2.has_edge(h["from"], h["to"]) for h in p["hops"])]


def candidates(m: Model, exp: dict, implemented: set, patched: set, frameworks: set | None) -> dict:
    """Only things touching CVEs on current top paths can lower exposure; that keeps the search small."""
    out = {}
    for t in exp["targets"].values():
        for path in t["paths"]:
            for hop in path["hops"]:
                # Patching one of several equally exploitable CVEs changes nothing (edge = best exploit),
                # so the tied group is also offered as a single patch step.
                if len(hop["top"]) > 1 and (not frameworks or "patch" in frameworks):
                    out["patch:" + ",".join(sorted(hop["top"]))] = "patch"
                for cid in hop["cves"][:TOP_CVES]:
                    if cid not in patched and (not frameworks or "patch" in frameworks):
                        out[f"patch:{cid}"] = "iam" if cid.startswith("IAM:") else "move" if cid.startswith("MOVE:") else "patch"
                    for tech in m.cves[cid]["techniques"]:
                        for ctl in m.tech_controls.get(tech, ()):
                            fw = m.control_kind.get(ctl)
                            if ctl not in implemented and (not frameworks or fw in frameworks):
                                out[ctl] = fw
    return out


def apply_lever(cand: str, implemented: set, patched: set):
    if cand.startswith("patch:"):
        return implemented, patched | set(cand[6:].split(","))
    return implemented | {cand}, patched


def prioritize(m: Model, steps: int = 10, frameworks: set | None = None, k: int = config.PATHS_K,
               hours=None, budget: float | None = None, per_hour: bool = True) -> dict:
    """hours(cand, framework) -> engineering hours. Given, every step is costed and must fit the budget, and
    (per_hour) each step is the fix that cuts the most risk per hour; otherwise the one that cuts the most risk."""
    implemented, patched = set(m.implemented), set()
    spent = 0.0
    exp = exposure(build_graph(m, implemented, patched), m, k)
    start = exp["org_exposure"]
    plan = []
    for _ in range(steps):
        best, scored = None, []
        # Sorted, so equally good fixes come out the same on every run (candidates are gathered from sets).
        for cand, fw in sorted(candidates(m, exp, implemented, patched, frameworks).items()):
            h = hours(cand, fw) if hours else 1.0
            if budget is not None and spent + h > budget + 1e-9:
                continue
            impl2, patch2 = apply_lever(cand, implemented, patched)
            G2 = build_graph(m, impl2, patch2)
            exp2 = exposure(G2, m, k)
            gain = exp["org_exposure"] - exp2["org_exposure"]
            score = gain / max(h, 1e-9) if per_hour else gain
            if gain > 1e-6:
                scored.append((score, cand))
            if gain > 1e-6 and (best is None or score > best[0] * (1 + 1e-9)):
                best = (score, gain, h, cand, fw, impl2, patch2, exp2, G2)
        if best is None:
            break
        top, gain, h, cand, fw, implemented, patched, exp2, G2 = best
        equal = [c for s, c in scored if c != cand and s >= top * (1 - 1e-9)]
        spent += h
        broken = _broken(exp, G2)
        plan.append({
            "id": cand, "framework": fw, "equal": equal, "risk_reduction": gain, "exposure_after": exp2["org_exposure"],
            "paths_broken": len(broken), "targets_affected": sorted({t for t, _ in broken}),
            **({"hours": h, "hours_total": spent} if hours else {}),
        })
        exp = exp2
    return {"exposure_before": start, "exposure_after": exp["org_exposure"], "plan": plan}
