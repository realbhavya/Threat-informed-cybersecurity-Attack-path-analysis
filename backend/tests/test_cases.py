"""Case studies: two documented breaches rebuilt from public reports, each among decoys.

They show the model can express the route and ranks it first. They are reconstructions written to fit the reports,
with estimated likelihoods for the non-CVE steps, so they are not independent proof that rankings are right.
"""
from app.analysis import edges, paths

from test_analysis import cve


def _model(assets, reach, services, cves, moves):
    for i, (src, dst, p, how) in enumerate(moves):
        cves[f"MOVE:{src}->{dst}#{how}"] = cve(p, techniques={"T1078"})
    base = {"INTERNET": {"zone": "internet", "criticality": 0, "crown_jewel": False}}
    return edges.Model(base | assets, reach, services, cves, {}, {},
                       access=[(s, d, f"MOVE:{s}->{d}#{how}") for s, d, _, how in moves])


def _asset(zone, jewel=False, crit=3):
    return {"zone": zone, "criticality": crit, "crown_jewel": jewel}


def test_equifax_2017_struts_then_stored_passwords():
    # US House Oversight report, 2018: Struts CVE-2017-5638 on the dispute portal, web shells, then unencrypted
    # database credentials found on a file share, used against dozens of databases.
    m = _model(
        {"dispute-portal": _asset("dmz"), "careers-site": _asset("dmz"), "file-share": _asset("corp"),
         "consumer-db": _asset("data", True, 5)},
        {("internet", "dmz"): frozenset({443}), ("dmz", "corp"): frozenset({445})},
        {"dispute-portal": [(443, ["CVE-2017-5638"])], "careers-site": [(443, ["CVE-DECOY"])], "file-share": [(445, [])],
         "consumer-db": []},
        {"CVE-2017-5638": cve(0.94, kev=True), "CVE-DECOY": cve(0.05)},
        [("dispute-portal", "file-share", 0.8, "mounted share"), ("file-share", "consumer-db", 0.9, "plaintext DB password")],
    )
    top = paths.exposure(edges.build_graph(m), m)["targets"]["consumer-db"]["paths"][0]
    assert top["nodes"] == ["INTERNET", "dispute-portal", "file-share", "consumer-db"]


def test_capital_one_2019_ssrf_then_role():
    # US DoJ complaint, 2019: a misconfigured WAF let a request reach the metadata service (no CVE involved),
    # and the role it returned could read the S3 buckets.
    m = _model(
        {"waf": _asset("edge"), "blog": _asset("edge"), "s3-applications": _asset("s3", True, 5)},
        {("internet", "edge"): frozenset({443})},
        {"waf": [(443, [])], "blog": [(443, ["CVE-DECOY"])], "s3-applications": []},
        {"CVE-DECOY": cve(0.4)},
        [("INTERNET", "waf", 0.5, "SSRF through misconfigured WAF"), ("waf", "s3-applications", 0.9, "role can read buckets")],
    )
    top = paths.exposure(edges.build_graph(m), m)["targets"]["s3-applications"]["paths"][0]
    assert top["nodes"] == ["INTERNET", "waf", "s3-applications"]


def test_backtest_scoring():
    import sys
    from pathlib import Path
    sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "scripts"))
    from backtest import auc, evaluate
    assert auc([0.9, 0.8], [0.1, 0.2]) == 1.0 and auc([0.5], [0.5]) == 0.5 and auc([0.1], [0.9]) == 0.0
    res = evaluate({"a": 0.9, "b": 0.1, "old": 0.99}, {"a": "2026-05-01", "old": "2020-01-01"}, "2026-01-01")
    assert res["cves"] == 2 and res["later_exploited"] == 1 and res["auc"] == 1.0  # already-listed CVEs don't count
