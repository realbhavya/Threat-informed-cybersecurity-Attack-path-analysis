"""Risk model: loads the environment from Neo4j and builds the asset-to-asset compromise graph.

Edge src -> dst exists when src's zone can reach dst on a port where dst exposes a network-exploitable CVE.
Edge likelihood p = the best single exploit (max over reachable CVEs): an attacker needs one that works, and
summing hundreds of package CVEs as independent chances would saturate every edge at ~1.
cost = -ln(p), so the cheapest path is the most likely path.
The graph is built in memory (networkx) because control prioritization re-runs it once per candidate.
"""
import math
import re
from dataclasses import dataclass, field

import networkx as nx

from .. import config, db
from ..importers.inventory import INTERNET

MAX_CONTROLS_COUNTED = 3  # diminishing returns: stacking controls past 3 adds no further reduction
# shortcut: a vuln with no known port (Trivy package, Nessus port 0) may not be on a listening process;
# its likelihood is scaled by this. Upgrade by mapping packages to listening processes (runtime data).
WILDCARD_FACTOR = 0.5


@dataclass
class Model:
    assets: dict  # id -> {zone, criticality, crown_jewel}
    reach: dict  # (from_zone, to_zone) -> None (any port) | frozenset(ports)
    services: dict  # asset id -> list of (port|None, [cve ids])
    cves: dict  # cve id -> {epss, kev, cvss, av, ac, pr, ui, techniques: set}
    tech_controls: dict  # technique id -> set of control ids (Control / Mitigation / D3fend)
    control_kind: dict  # control id -> framework
    implemented: set = field(default_factory=set)
    access: list = field(default_factory=list)  # (src, dst, pseudo-CVE id) from cloud IAM
    effect: dict = field(default_factory=dict)  # control id -> likelihood cut, where it differs from control_effect
    asset_controls: dict = field(default_factory=dict)  # asset id -> controls protecting only that asset
    control_effect: float = config.CONTROL_EFFECT
    wildcard: float = WILDCARD_FACTOR
    extra_exploits: float = config.EXTRA_EXPLOIT_WEIGHT
    confirmed: set = field(default_factory=set)  # (asset, cve) a pentest or incident proved exploitable here
    branch_mismatch: set = field(default_factory=set)  # (asset, cve): installed version matches no fixed branch
    branch_factor: float = config.BRANCH_MISMATCH_FACTOR


# Exploiting a CVE on a reachable network service is, by ATT&CK's definition, one of these two;
# added to every network CVE so controls apply even when CTID / CAPEC have no mapping for it.
NETWORK_EXPLOIT_TECHNIQUES = {"T1190", "T1210"}  # Exploit Public-Facing Application, Exploitation of Remote Services

# Stealing an instance role's credentials and using them on the data store.
IAM_TECHNIQUES = {"T1552.005", "T1078.004", "T1530"}  # Cloud Instance Metadata API, Cloud Accounts, Data from Cloud Storage


def cve_likelihood(c: dict) -> float:
    """Probability an attacker who can reach the service exploits this CVE (before controls)."""
    if c.get("av") in ("LOCAL", "PHYSICAL"):
        return 0.0  # needs a foothold on the same host: not a lateral-movement edge
    if c.get("dos_only"):
        return 0.0  # no confidentiality or integrity impact: it crashes the service, it doesn't hand it over
    p = c.get("epss")
    if p is None:
        p = (c.get("cvss") or 5.0) / 10 * 0.1  # unscored CVE: weak prior from severity
    if c.get("kev"):
        p = max(p, 0.9)  # known exploited in the wild
    if c.get("epss") is None:  # EPSS already reflects how hard the exploit is; only the CVSS stand-in doesn't
        p *= {"HIGH": 0.5}.get(c.get("ac"), 1.0)
    p *= {"HIGH": 0.5, "LOW": 0.8}.get(c.get("pr"), 1.0)
    p *= {"REQUIRED": 0.5}.get(c.get("ui"), 1.0)
    return min(p, 0.99)


def apply_controls(p: float, effects: list[float]) -> float:
    """The strongest few controls count; each removes its share of what the others leave."""
    return p * math.prod(1 - e for e in sorted(effects, reverse=True)[:MAX_CONTROLS_COUNTED])


CONFIRMED_LIKELIHOOD = 0.95
# Ways in or across that are not a CVE (stolen password, phishing, misconfiguration), declared in the inventory.
MOVE_TECHNIQUE = "T1078"  # Valid Accounts, when the inventory names none
PSEUDO = ("IAM:", "MOVE:")  # edge ids that are not CVEs


def edge_label(cid: str) -> str:
    return "instance role credentials" if cid.startswith("IAM:") else cid.split("#", 1)[-1]


def combine(ranked: list[float], weight: float) -> float:
    """The best exploit, plus a shrinking bonus for each further one: more ways in are some help, not independent tries."""
    if not ranked:
        return 0.0
    if weight == 0 or len(ranked) == 1:
        return ranked[0]
    miss = math.prod(1 - p * weight ** i for i, p in enumerate(ranked[:5]))
    return min(1 - miss, max(ranked[0], 0.99))


# A finding nothing running uses: every package carrying the CVE is an OS package absent from the asset's list of
# running software. No list, or a language package (we can't tell if it is loaded), means it counts.
# Needs a (Asset), c (CVE) and vs (its HAS_VULN relationships on a).
IDLE = """(a.running IS NOT NULL AND NOT c.id IN coalesce(a.confirmed, [])
          AND all(x IN vs WHERE x.os_packages IS NOT NULL AND none(p IN x.os_packages WHERE p IN a.running)))"""


def _major(version: str) -> str | None:
    m = re.match(r"\d+", version.strip())
    return m.group() if m else None


def branch_ok(installed: str | None, fixed: str | None) -> bool:
    """A single fixed version carries no branch information. Several (e.g. Tomcat's "11.0.3, 10.1.35,
    9.0.99", one per maintained line) do: an installed version matching none of their major versions may
    be on a branch the advisory never covers, so it is not auto-confirmed vulnerable."""
    if not installed or not fixed or "," not in fixed:
        return True
    inst = _major(installed)
    return inst is None or any(_major(f) == inst for f in fixed.split(","))


def load_model(use_running: bool = True) -> Model:
    assets = {r["id"]: r for r in db.run("""
        MATCH (a:Asset) OPTIONAL MATCH (a)-[:IN_ZONE]->(z:Zone)
        RETURN a.id AS id, z.id AS zone, coalesce(a.criticality, 3) AS criticality,
               coalesce(a.crown_jewel, false) AS crown_jewel, coalesce(a.controls, []) AS controls,
               coalesce(a.confirmed, []) AS confirmed""")}
    reach = {(r["f"], r["t"]): None if r["any"] else frozenset(r["ports"] or []) for r in db.run(
        "MATCH (f:Zone)-[r:CAN_REACH]->(t:Zone) RETURN f.id AS f, t.id AS t, r.any AS any, r.ports AS ports")}
    services = {}
    # Findings marked false positive are not real, so they never become attack edges.
    for r in db.run("""MATCH (a:Asset)-[:EXPOSES]->(s:Service) OPTIONAL MATCH (s)-[v:HAS_VULN]->(c:CVE)
                       WHERE NOT EXISTS { MATCH (:Suppression {id: a.id + '|' + c.id, status: 'false_positive'}) }
                       WITH a, s, c, collect(v) AS vs
                       WITH a, s, CASE WHEN $use AND c IS NOT NULL AND """ + IDLE + """ THEN null ELSE c.id END AS cid
                       RETURN a.id AS a, s.port AS port, collect(DISTINCT cid) AS cves""", use=use_running):
        services.setdefault(r["a"], []).append((r["port"], r["cves"]))
    cves = cve_facts("MATCH (:Service)-[:HAS_VULN]->(c:CVE) WITH DISTINCT c")
    access = []
    for r in db.run("""MATCH (a:Asset)-[:HAS_ROLE]->(role:IAMRole)-[:CAN_ACCESS]->(b:Asset)
                       RETURN a.id AS src, b.id AS dst, role.id AS role"""):
        pid = f"IAM:{r['src']}/{r['role']}->{r['dst']}"
        # The model's attacker already runs code on the source host, where IMDSv2 does not stop credential theft.
        cves[pid] = {"id": pid, "epss": 0.9, "kev": False, "cvss": None, "av": "NETWORK",
                     "ac": None, "pr": None, "ui": None, "techniques": set(IAM_TECHNIQUES),
                     "description": f"Instance role {r['role']} on {r['src']} can read {r['dst']}"}
        access.append((r["src"], r["dst"], pid))
    for r in db.run("MATCH (m:Move) RETURN m.src AS src, m.dst AS dst, m.how AS how, m.likelihood AS p, m.technique AS t"):
        if r["src"] in assets and r["dst"] in assets:
            pid = f"MOVE:{r['src']}->{r['dst']}#{r['how']}"
            cves[pid] = {"id": pid, "epss": r["p"], "kev": False, "cvss": None, "av": "NETWORK", "ac": None, "pr": None,
                         "ui": None, "techniques": {r["t"] or MOVE_TECHNIQUE}, "description": r["how"]}
            access.append((r["src"], r["dst"], pid))
    tech_controls, kind = controls_for({t for c in cves.values() for t in c["techniques"]})
    implemented = {r["id"] for r in db.run(
        "MATCH (n) WHERE (n:Control OR n:Mitigation OR n:D3fend) AND n.implemented RETURN n.id AS id")}
    effect = {r["id"]: r["e"] for r in db.run(
        "MATCH (n) WHERE (n:Control OR n:Mitigation OR n:D3fend) AND n.effect IS NOT NULL RETURN n.id AS id, n.effect AS e")}
    return Model(assets, reach, services, cves, tech_controls, kind, implemented, access, effect,
                 {a: set(v["controls"]) for a, v in assets.items() if v["controls"]},
                 confirmed={(a, c) for a, v in assets.items() for c in v["confirmed"]},
                 branch_mismatch=fetch_branch_mismatches())


def fetch_branch_mismatches() -> set:
    """(asset, CVE) pairs where the installed version matches none of several fixed-version branches: see branch_ok."""
    by_pair = {}
    for r in db.run("""MATCH (a:Asset)-[:EXPOSES]->(:Service)-[v:HAS_VULN]->(c:CVE)
                       WHERE NOT EXISTS { MATCH (:Suppression {id: a.id + '|' + c.id, status: 'false_positive'}) }
                       RETURN a.id AS a, c.id AS c, v.installed AS installed, v.fixed AS fixed"""):
        by_pair.setdefault((r["a"], r["c"]), []).append((r["installed"], r["fixed"]))
    return {k for k, vs in by_pair.items() if vs and all(not branch_ok(i, f) for i, f in vs)}


def cve_facts(match: str, **params) -> dict:
    """CVE id -> risk facts, for the CVEs `match` binds to c (ends in WITH ... c)."""
    cves = {r["id"]: {**r, "techniques": set(r["techniques"])} for r in db.run(match + """
        OPTIONAL MATCH (c)-[:ENABLES]->(t:Technique)
        RETURN c.id AS id, c.epss AS epss, coalesce(c.kev, false) AS kev, c.cvss AS cvss, c.av AS av,
               c.ac AS ac, c.pr AS pr, c.ui AS ui, coalesce(c.dos_only, false) AS dos_only,
               coalesce(c.info_only, false) AS info_only,
               c.description AS description, collect(t.id) AS techniques""", **params)}
    for c in cves.values():
        if c["av"] not in ("LOCAL", "PHYSICAL"):
            c["techniques"] |= NETWORK_EXPLOIT_TECHNIQUES
    return cves


def controls_for(tids: set) -> tuple[dict, dict]:
    """technique -> control ids that cut it, and control id -> framework."""
    tech_controls, kind = {}, {}
    for r in db.run("""
        UNWIND $tids AS tid MATCH (t:Technique {id: tid})
        MATCH (t)-[:SUBTECHNIQUE_OF*0..1]->(x:Technique)
        CALL (x) {
            MATCH (x)<-[:MITIGATES]-(c:Control) RETURN c.id AS cid, c.framework AS fw
            UNION MATCH (x)-[:MITIGATED_BY]->(m:Mitigation) RETURN m.id AS cid, 'attack' AS fw
            UNION MATCH (x)-[r:COUNTERED_BY]->(d:D3fend) WHERE NOT coalesce(r.tactic, '') IN ['Detect', 'Model']
                  RETURN d.id AS cid, 'd3fend' AS fw
        }
        RETURN tid, collect(DISTINCT [cid, fw]) AS ctl""", tids=sorted(tids)):
        tech_controls[r["tid"]] = {c for c, _ in r["ctl"]}
        kind.update({c: fw for c, fw in r["ctl"]})
    return tech_controls, kind


def cve_probabilities(m: Model, implemented: set, patched: set) -> dict:
    out, cuts = {}, {}  # thousands of CVEs share a few technique sets: look each set's controls up once
    for cid, c in m.cves.items():
        if cid in patched:
            continue
        p = cve_likelihood(c)
        if p > 0:
            key = frozenset(c["techniques"])
            if key not in cuts:
                on = set().union(*(m.tech_controls.get(t, set()) for t in key)) & implemented
                cuts[key] = apply_controls(1.0, [m.effect.get(x, m.control_effect) for x in on])
            out[cid] = p * cuts[key]
    return out


def _reachable_cves(ports_allowed, services, wildcard: float = WILDCARD_FACTOR) -> dict:
    """CVE -> reachability factor for dst services a source with `ports_allowed` (None = any) can reach."""
    known_ports = {p for p, _ in services if p is not None}
    hit = {}
    for port, cves in services:
        if port is None:  # wildcard (package / host-level) vuln: reachable via any reachable port
            ok, factor = ports_allowed is None or not known_ports or bool(ports_allowed & known_ports), wildcard
        else:
            ok, factor = ports_allowed is None or port in ports_allowed, 1.0
        if ok:
            for c in cves:
                hit[c] = max(hit.get(c, 0.0), factor)
    return hit


def build_graph(m: Model, implemented: set | None = None, patched: set | None = None) -> nx.DiGraph:
    implemented = m.implemented if implemented is None else implemented
    by_controls = {}  # assets with their own controls need their own likelihoods

    def likelihoods(asset):
        on = frozenset(implemented | m.asset_controls.get(asset, set()))
        if on not in by_controls:
            by_controls[on] = cve_probabilities(m, on, patched or set())
        return by_controls[on]
    G = nx.DiGraph()
    G.add_nodes_from(m.assets)
    # shortcut: O(assets^2) pairs; fine to a few thousand assets, upgrade to zone-level aggregation beyond that.
    for src, s in m.assets.items():
        for dst, d in m.assets.items():
            if dst == src or dst == INTERNET or dst not in m.services:
                continue
            if s["zone"] == d["zone"] and s["zone"] != "internet":
                allowed = None  # flat network inside a zone
            elif (s["zone"], d["zone"]) in m.reach:
                allowed = m.reach[(s["zone"], d["zone"])]
            else:
                continue
            p_cve = likelihoods(dst)
            hit = _reachable_cves(allowed, m.services[dst], m.wildcard)
            # A read-only leak gets nobody a foothold, so it only matters on the asset the attacker is after.
            # Leaks exploited in the wild stay: they tend to spill credentials or sessions.
            if not d["crown_jewel"]:
                hit = {c: f for c, f in hit.items() if not m.cves.get(c, {}).get("info_only") or m.cves[c]["kev"]}
            # Equally likely exploits: known-exploited first, then by EPSS, so ties don't fall to the CVE number.
            ranked = [(p, c) for p, _, _, c in sorted(
                ((CONFIRMED_LIKELIHOOD if (dst, c) in m.confirmed
                  else p_cve[c] * f * (m.branch_factor if (dst, c) in m.branch_mismatch else 1.0),
                  bool(m.cves[c]["kev"]), m.cves[c]["epss"] or 0, c) for c, f in hit.items() if c in p_cve),
                reverse=True)]
            if not ranked:
                continue
            best = ranked[0][0]
            p = combine([p for p, _ in ranked], m.extra_exploits)
            G.add_edge(src, dst, p=p, cost=-math.log(p), cves=[c for _, c in ranked],
                       top=[c for p, c in ranked if p >= best - 1e-12])  # tied best exploits: patch together
    for src, dst, pid in m.access:  # IAM and declared moves need no network reachability
        p_cve = likelihoods(dst)
        if pid not in p_cve:
            continue
        old = G.get_edge_data(src, dst)
        if old and old["p"] >= p_cve[pid]:
            old["cves"].append(pid)
        else:
            G.add_edge(src, dst, p=p_cve[pid], cost=-math.log(p_cve[pid]), cves=[pid] + (old["cves"] if old else []), top=[pid])
    return G


def materialize(G: nx.DiGraph) -> int:
    """Write CAN_COMPROMISE edges to Neo4j so they can be explored in Neo4j Browser / Bloom."""
    db.run("MATCH ()-[r:CAN_COMPROMISE]->() DELETE r")
    rows = [{"s": s, "d": d, "p": e["p"], "cost": e["cost"], "cves": e["cves"][:20]} for s, d, e in G.edges(data=True)]
    db.batched("""UNWIND $rows AS r MATCH (a:Asset {id: r.s}), (b:Asset {id: r.d})
                  MERGE (a)-[e:CAN_COMPROMISE]->(b) SET e.p = r.p, e.cost = r.cost, e.cves = r.cves""", rows)
    return len(rows)
