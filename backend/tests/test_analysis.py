import pytest

from app import config
from app.analysis import controls, edges, paths
from app.rag.answer import check_citations


def cve(epss, kev=False, av="NETWORK", techniques=()):
    return {"epss": epss, "kev": kev, "cvss": 9.8, "av": av, "ac": "LOW", "pr": "NONE", "ui": "NONE",
            "techniques": set(techniques)}


def model(**over):
    """INTERNET -> web (dmz, port 443) -> db (data, port 5432). Crown jewel: db."""
    m = edges.Model(
        assets={"INTERNET": {"zone": "internet", "criticality": 0, "crown_jewel": False},
                "web": {"zone": "dmz", "criticality": 3, "crown_jewel": False},
                "db": {"zone": "data", "criticality": 5, "crown_jewel": True}},
        reach={("internet", "dmz"): frozenset({443}), ("dmz", "data"): frozenset({5432})},
        services={"web": [(443, ["CVE-A"]), (22, ["CVE-SSH"])], "db": [(None, ["CVE-B", "CVE-LOCAL"])]},
        cves={"CVE-A": cve(0.5, techniques={"T1190"}), "CVE-SSH": cve(0.9),
              "CVE-B": cve(0.2, techniques={"T1210"}), "CVE-LOCAL": cve(0.9, av="LOCAL")},
        tech_controls={"T1190": {"SI-2", "M1051"}, "T1210": {"AC-4"}},
        control_kind={"SI-2": "nist_800_53", "M1051": "attack", "AC-4": "nist_800_53"},
    )
    for k, v in over.items():
        setattr(m, k, v)
    return m


def test_likelihood_rules():
    assert edges.cve_likelihood(cve(0.01, kev=True)) == 0.9
    assert edges.cve_likelihood(cve(0.9, av="LOCAL")) == 0.0
    assert edges.cve_likelihood({**cve(0.9, kev=True), "dos_only": True}) == 0.0  # availability-only: no foothold
    assert edges.cve_likelihood({**cve(0.4), "ac": "HIGH", "ui": "REQUIRED"}) == pytest.approx(0.2)  # EPSS covers difficulty
    assert edges.cve_likelihood({**cve(None), "ac": "HIGH"}) == pytest.approx(0.049)  # CVSS stand-in doesn't
    assert edges.apply_controls(1.0, [0.3] * 5) == pytest.approx(0.7 ** 3)  # capped at 3
    assert edges.apply_controls(1.0, [0.1, 0.5]) == pytest.approx(0.45)


def test_graph_respects_ports_and_attack_vector():
    G = edges.build_graph(model())
    assert G["INTERNET"]["web"]["cves"] == ["CVE-A"]  # port 22 not reachable from internet
    assert G["web"]["db"]["cves"] == ["CVE-B"]  # local-only CVE never forms an edge
    assert not G.has_edge("INTERNET", "db")


def test_path_likelihood_and_exposure_hand_computed():
    m = model()
    exp = paths.exposure(edges.build_graph(m), m)
    p = exp["targets"]["db"]["paths"][0]
    assert p["nodes"] == ["INTERNET", "web", "db"]
    assert p["likelihood"] == pytest.approx(0.5 * 0.2 * edges.WILDCARD_FACTOR)  # db CVE has no known port
    assert exp["org_exposure"] == pytest.approx(0.05)  # single target, single path


def test_implemented_control_lowers_exposure():
    m = model(implemented={"SI-2"})
    exp = paths.exposure(edges.build_graph(m), m)
    assert exp["org_exposure"] == pytest.approx(0.5 * (1 - config.CONTROL_EFFECT) * 0.2 * edges.WILDCARD_FACTOR)


def test_prioritize_patch_breaks_path():
    res = controls.prioritize(model(), steps=3)
    first = res["plan"][0]
    assert first["id"] in ("patch:CVE-A", "patch:CVE-B")  # patching either removes the only path
    assert first["paths_broken"] == 1 and first["targets_affected"] == ["db"]
    assert res["exposure_after"] == 0


def test_prioritize_framework_filter():
    res = controls.prioritize(model(), steps=2, frameworks={"nist_800_53"})
    assert all(p["framework"] == "nist_800_53" for p in res["plan"])
    assert res["exposure_after"] < res["exposure_before"]


def test_edge_is_best_exploit_and_wildcards_discounted():
    m = model()
    m.services["web"].append((None, ["CVE-PKG"]))
    m.cves["CVE-PKG"] = cve(0.8)
    G = edges.build_graph(m)
    # best is max(0.5, 0.8 * WILDCARD_FACTOR=0.4); the second adds its share at a quarter weight
    assert G["INTERNET"]["web"]["p"] == pytest.approx(1 - 0.5 * (1 - 0.4 * config.EXTRA_EXPLOIT_WEIGHT))
    assert G["INTERNET"]["web"]["cves"] == ["CVE-A", "CVE-PKG"]


def test_citation_checker():
    allowed = {"T1190", "CVE-2021-44228", "PATH-db-1"}
    r = check_citations("Log4Shell is exploited remotely [CVE-2021-44228, CVE-9999-0001]. "
                        "It is reached via the web tier [PATH-db-1]. Attackers also love this unrelated made-up claim here.", allowed)
    assert r["invalid"] == ["CVE-9999-0001"]
    assert r["cited"] == ["CVE-2021-44228", "PATH-db-1"]
    assert "CVE-9999-0001" not in r["answer"]
    assert r["uncited_sentences"] == ["Attackers also love this unrelated made-up claim here."]


def test_iam_access_edge_bypasses_network_and_honours_patch():
    pid = "IAM:web/role->bucket"
    m = model()
    m.assets["bucket"] = {"zone": "aws:s3", "criticality": 5, "crown_jewel": True}
    m.cves[pid] = cve(0.9, techniques={"T1552.005"})
    m.access = [("web", "bucket", pid)]
    G = edges.build_graph(m)
    assert G["web"]["bucket"]["cves"] == [pid]  # no zone reachability needed
    assert paths.top_paths(G, "bucket")[0]["nodes"] == ["INTERNET", "web", "bucket"]
    assert not edges.build_graph(m, patched={pid}).has_edge("web", "bucket")


def test_prioritize_patches_tied_cves_together():
    m = model()
    m.services["web"] = [(443, ["CVE-A", "CVE-A2"])]
    m.cves["CVE-A2"] = cve(0.5)  # ties CVE-A: patching either alone leaves the edge unchanged
    res = controls.prioritize(m, steps=1, frameworks={"patch"})
    assert res["plan"][0]["id"] in ("patch:CVE-A,CVE-A2", "patch:CVE-B")
    assert res["exposure_after"] == 0


def test_simulate_reports_broken_edges_without_saving():
    from app.analysis import simulate
    m = model()
    res = simulate.simulate(m, ["patch:CVE-A"])
    assert res["after"] == 0 and res["before"] > 0
    web = next(e for e in res["edges"] if e["to"] == "web")
    assert web["p_before"] == pytest.approx(0.5) and web["p_after"] == 0.0
    assert m.implemented == set()  # model untouched
    lv = simulate.levers(m)
    assert lv[0]["risk_reduction"] == pytest.approx(res["before"])  # either patch removes the only path


def test_actor_rank_parent_matching_and_order():
    from app.analysis import actors
    hops = [{"T1190"}, {"T1210", "T1059"}]
    groups = [{"id": "G1", "name": "Both", "url": None, "aliases": None, "techs": ["T1190", "T1059.001"]},
              {"id": "G2", "name": "One", "url": None, "aliases": [], "techs": ["T1190"]},
              {"id": "G3", "name": "None", "url": None, "aliases": [], "techs": ["T1003"]}]
    r = actors.rank(hops, groups)
    assert [g["id"] for g in r] == ["G1", "G2"]
    assert r[0]["hops_covered"] == 2 and r[0]["techniques"] == ["T1059", "T1190"]


def _finding(asset, cve, kev=False, epss=0.01, av="NETWORK", **kw):
    return {"asset": asset, "cve": cve, "kev": kev, "kev_due": "2020-01-01" if kev else None, "epss": epss, "av": av,
            "criticality": 3, "first_seen": "2026-01-01", "status": None, "until": None, **kw}


def test_worklist_tiers_follow_routes():
    from datetime import date
    from app.analysis import worklist
    m = model()
    G = edges.build_graph(m)
    exp = paths.exposure(G, m)
    rows = [_finding("web", "CVE-A"), _finding("db", "CVE-B"), _finding("web", "CVE-SSH", kev=True),
            _finding("db", "CVE-LOCAL", av="LOCAL"),
            _finding("web", "CVE-OLD", status="accepted", until="2026-02-01")]
    out = {r["cve"]: r for r in worklist.rank(rows, G, exp, today=date(2026, 3, 1))}
    assert out["CVE-A"]["tier"] == 1 and "db" in out["CVE-A"]["reason"]  # best exploit on the route to db
    assert out["CVE-B"]["tier"] == 1
    assert out["CVE-SSH"]["tier"] == 2  # exploited in the wild, but port 22 is not reachable from the internet
    assert out["CVE-SSH"]["past_kev_due"]
    assert out["CVE-LOCAL"]["tier"] == 4
    assert out["CVE-OLD"]["status"] == "open"  # risk acceptance expired
    assert out["CVE-A"]["due"] == "2026-01-08" and out["CVE-A"]["days_left"] < 0


def test_history_diff():
    from app.analysis import history
    old = {"org_exposure": 0.2, "targets": {"db": 0.2}, "routes": ["INTERNET > web > db"],
           "findings": ["web|CVE-A", "db|CVE-B"], "kev": [], "epss": {"CVE-A": 0.1}}
    new = {"org_exposure": 0.05, "targets": {"db": 0.05}, "routes": ["INTERNET > api > db"],
           "findings": ["web|CVE-A", "api|CVE-C"], "kev": ["CVE-A"], "epss": {"CVE-A": 0.6}}
    d = history.diff(old, new)
    assert d["new_kev"] == ["CVE-A"] and d["new_findings"] == ["api|CVE-C"] and d["fixed_findings"] == ["db|CVE-B"]
    assert d["new_routes"] == [["INTERNET", "api", "db"]] and d["closed_routes"] == [["INTERNET", "web", "db"]]
    assert d["epss_jumps"][0]["cve"] == "CVE-A" and d["epss_jumps"][0]["assets"] == ["web"]


def test_sigma_rule_parsing():
    from app.ingest import sigma
    r = sigma.parse_rule({"id": "x1", "title": "Log4Shell", "status": "test", "level": "critical",
                          "tags": ["attack.initial-access", "attack.t1190", "cve.2021-44228"],
                          "logsource": {"category": "webserver"}}, "rules/web/x.yml")
    assert r["techniques"] == ["T1190"] and r["cves"] == ["CVE-2021-44228"] and r["logsource"] == "webserver"
    assert sigma.logsource_key({"product": "aws", "service": "cloudtrail"}) == "aws/cloudtrail"
    assert sigma.parse_rule({"id": "x2", "status": "deprecated", "tags": ["attack.t1190"]}, "p") is None
    assert sigma.parse_rule({"id": "x3", "tags": ["attack.execution"]}, "p") is None  # no technique, no CVE


def test_detection_grades_hops():
    from app.analysis import detection
    m = model()
    exp = paths.exposure(edges.build_graph(m), m)
    rules = [{"id": "r1", "title": "exploit A", "level": "high", "logsource": "webserver", "techniques": ["T1190"],
              "cves": ["CVE-A"], "url": ""},
             {"id": "r2", "title": "other CVE", "level": "high", "logsource": "linux/auditd", "techniques": ["T1210"],
              "cves": ["CVE-ZZZ"], "url": ""}]  # tagged for another CVE: must not cover CVE-B's hop
    out = detection.coverage(m, exp, rules, set())
    grades = {(h["from"], h["to"]): h["grade"] for h in out["hops"]}
    assert grades == {("INTERNET", "web"): "logs", ("web", "db"): "blind"}
    assert out["summary"]["unseen"] == 1 and out["suggestions"][0]["logsource"] == "webserver"
    seen = detection.coverage(m, exp, rules, {"webserver"})
    assert {h["from"]: h["grade"] for h in seen["hops"]}["INTERNET"] == "cve" and seen["summary"]["unseen"] == 0


def test_gate_fails_on_new_route_risk_and_kev():
    import copy
    from app.analysis import gate
    m = model()
    m2 = copy.copy(m)  # candidate image on db brings an exploited, network-reachable CVE
    m2.services = {**m.services, "db": [(None, ["CVE-B", "CVE-NEW"])]}
    m2.cves = {**m.cves, "CVE-NEW": cve(0.95, kev=True)}
    res = gate.check(m, m2, ["db"], {"db": {"CVE-B", "CVE-LOCAL"}}, ["CVE-B", "CVE-NEW"])
    assert res["verdict"] == "fail" and res["after"] > res["before"]
    assert res["new_kev"] == ["CVE-NEW"] and res["added"] == 1 and res["removed"] == 1
    assert "failed" in gate.markdown(res, "img:2")
    same = gate.check(m, m, ["db"], {"db": {"CVE-B"}}, ["CVE-B"])
    assert same["verdict"] == "pass" and same["new_routes"] == []


def test_advisory_product_mentions():
    from app.analysis.advisory import find_mentions
    names = {"log4j-core", "exim4-daemon-light", "libgnutls30", "solr", "passwd", "openssl"}
    text = "Log4j-core 2.14 on Apache Solr is hit; exim is fine. Upgrade OpenSSL. Change the passwd file. log4j2 too."
    assert find_mentions(names, text) == ["exim", "log4j-core", "openssl", "solr"]
    assert find_mentions({"log4j-core"}, "mylog4j and log4j2 only") == []


def test_chokepoints_must_pass_and_fix_effect():
    from app.analysis import chokepoints
    m = model()
    G = edges.build_graph(m)
    res = chokepoints.analyse(m, G, paths.exposure(G, m), k=5)
    assert [(a["id"], a["share"], a["exposure_after"]) for a in res["assets"]] == [("web", 1.0, 0.0)]
    assert res["assets"][0]["centrality"] > 0  # web brokers internet -> db
    assert res["exploits"][0]["id"] in {"CVE-A", "CVE-B"} and res["exploits"][0]["exposure_after"] == 0.0
    assert res["must_pass"] == [{"target": "db", "exposure": pytest.approx(0.05), "routes": 1, "reachable": True,
                                 "direct": False, "cut": ["web"], "exposure_after": 0.0}]
    m2 = model(reach={**m.reach, ("internet", "data"): None})  # db reachable straight from the internet
    assert chokepoints.must_pass(edges.build_graph(m2), "db") == {"reachable": True, "direct": True, "cut": []}


def test_prioritize_per_hour_and_budget():
    from app.analysis import effort
    m = model()
    cost = {"patch:CVE-A": 100, "patch:CVE-B": 1}
    hours = lambda cand, fw: cost.get(cand, 40)
    plan = controls.prioritize(m, steps=1, hours=hours)["plan"]
    assert plan[0]["id"] == "patch:CVE-B" and plan[0]["hours"] == 1  # same risk cut as CVE-A, 100x cheaper
    assert controls.prioritize(m, steps=3, hours=hours, budget=0.5)["plan"] == []  # nothing fits
    assert controls.prioritize(m, steps=1, hours=hours, per_hour=False)["plan"][0]["risk_reduction"] == pytest.approx(0.05)
    est = effort.estimate("patch:CVE-A,CVE-B", "patch", {"CVE-A": {"web": True}, "CVE-B": {"db": False, "web": True}}, {})
    assert est["hours"] == effort.DEFAULT_HOURS["patch_fixed"] + effort.DEFAULT_HOURS["patch_no_fix"]
    assert effort.estimate("SI-2", "nist_800_53", {}, {"SI-2": 6.0}) == {"hours": 6.0, "basis": "your estimate", "yours": True}
