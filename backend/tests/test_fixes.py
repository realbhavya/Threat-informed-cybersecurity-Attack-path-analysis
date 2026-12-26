"""One check per loophole found in review."""
from datetime import datetime, timezone
from itertools import product

import pytest
from fastapi.testclient import TestClient

from app.analysis import component_check, controls, edges, insights, paths, worklist
from app.importers import aws, findings, inventory, runtime, trivy
from test_analysis import _finding, cve, model


def test_shared_hops_are_not_independent_routes():
    p = {"a": 0.5, "b": 1.0, "c": 1.0}
    assert paths.any_path([["a", "b"], ["a", "c"]], p) == pytest.approx(0.5)  # not 1 - 0.5 * 0.5
    # exact answer matches brute force over every open/closed world
    p = {"a": 0.3, "b": 0.6, "c": 0.5, "d": 0.2, "e": 0.9}
    routes = [["a", "b"], ["a", "c", "d"], ["e", "d"]]
    brute = 0.0
    for world in product([0, 1], repeat=5):
        up = dict(zip(p, world))
        weight = 1.0
        for e in p:
            weight *= p[e] if up[e] else 1 - p[e]
        brute += weight * any(all(up[e] for e in r) for r in routes)
    assert paths.any_path(routes, p) == pytest.approx(brute)
    many = [[f"e{i}"] for i in range(30)]  # past the exact limit: sampled
    assert paths.any_path(many, {f"e{i}": 0.05 for i in range(30)}) == pytest.approx(1 - 0.95 ** 30, abs=0.015)


def test_another_crown_jewel_never_lowers_org_exposure():
    m = model()
    before = paths.exposure(edges.build_graph(m), m)["org_exposure"]
    m.assets["vault"] = {"zone": "nowhere", "criticality": 5, "crown_jewel": True}  # unreachable
    assert paths.exposure(edges.build_graph(m), m)["org_exposure"] == pytest.approx(before)


def test_read_only_leak_gives_no_foothold_but_still_reaches_the_crown_jewel():
    m = model()
    m.cves["CVE-A"]["info_only"] = True
    assert not edges.build_graph(m).has_edge("INTERNET", "web")  # can't pivot through web
    m = model()
    m.cves["CVE-B"]["info_only"] = True
    assert edges.build_graph(m).has_edge("web", "db")  # reading the jewel is the goal


def test_control_on_one_asset_and_its_own_strength():
    m = model(asset_controls={"db": {"AC-4"}}, effect={"AC-4": 0.8})
    G = edges.build_graph(m)
    assert G["web"]["db"]["p"] == pytest.approx(0.2 * edges.WILDCARD_FACTOR * 0.2)
    assert G["INTERNET"]["web"]["p"] == pytest.approx(0.5)  # other assets unaffected


def test_every_tied_exploit_is_fix_now():
    m = model()
    ids = [f"CVE-T{i}" for i in range(8)]
    m.services["web"] = [(443, ids)]
    m.cves.update({c: cve(0.5) for c in ids})
    G = edges.build_graph(m)
    out = worklist.rank([_finding("web", c) for c in ids], G, paths.exposure(G, m))
    assert [r["tier"] for r in out] == [1] * 8


def test_equally_good_fixes_are_named_in_a_stable_order():
    m = model(tech_controls={"T1190": {"ZZ-1", "AA-1", "MM-1"}}, control_kind=dict.fromkeys(["ZZ-1", "AA-1", "MM-1"], "nist_800_53"))
    step = controls.prioritize(m, steps=1, frameworks={"nist_800_53"})["plan"][0]
    assert step["id"] == "AA-1" and step["equal"] == ["MM-1", "ZZ-1"]


def test_more_exploits_help_a_little_and_confirmed_beats_epss():
    assert edges.combine([0.5], 0.25) == 0.5
    assert edges.combine([0.5, 0.5], 0) == 0.5
    assert 0.5 < edges.combine([0.5] * 200, 0.25) < 0.62  # two hundred are not two hundred independent tries
    m = model(confirmed={("web", "CVE-A")})
    assert edges.build_graph(m)["INTERNET"]["web"]["p"] == pytest.approx(edges.CONFIRMED_LIKELIHOOD)
    d = inventory.parse("zones: [a]\nassets: [{id: x, zone: a}]\nmoves: [{from: internet, to: x, how: 'phish, then VPN', likelihood: 0.3}]")
    assert d["moves"][0]["src"] == "INTERNET" and d["moves"][0]["how"] == "phish; then VPN"
    with pytest.raises(ValueError):
        inventory.parse("moves: [{from: internet, to: x, how: y, likelihood: 3}]")


def test_running_list_parsing_and_idle_findings(monkeypatch):
    assert runtime.parse("libc6:amd64\n# note\n\nbash\nlibc6\n") == ["bash", "libc6"]
    for bad in ("", "rm -rf /"):
        with pytest.raises(ValueError):
            runtime.parse(bad)
    assert worklist.tier(_finding("db", "CVE-X", idle=True), None, False) == (4, "Installed, but no running process was seen using it")
    assert worklist.tier(_finding("db", "CVE-X", kev=True, idle=True), None, False)[0] == 3
    saved = []  # one CVE in two packages keeps both names; a language package among them turns filtering off
    monkeypatch.setattr(findings.db, "run", lambda q, **kw: [])
    monkeypatch.setattr(findings.db, "batched", lambda q, rows: saved.extend(rows))
    row = lambda cve, pkg, os_: {"asset": "a", "port": "*", "cve": cve, "package": pkg, "os": os_}
    findings.save([row("CVE-1", "exim4", True), row("CVE-1", "exim4-base", True), row("CVE-2", "x", True),
                   row("CVE-2", "log4j", False)], "trivy")
    assert [f["os_packages"] for f in saved] == [["exim4", "exim4-base"]] * 2 + [None] * 2


def test_branch_mismatch_is_scaled_not_dropped():
    # Tomcat-shaped: three fixed branches, none matching the 8.5.x install
    assert not edges.branch_ok("8.5.77", "11.0.3, 10.1.35, 9.0.99")
    assert edges.branch_ok("10.1.20", "11.0.3, 10.1.35, 9.0.99")  # matches the 10.1 branch
    assert edges.branch_ok("8.5.77", "8.5.99")  # one fixed version: no branch information to doubt
    assert edges.branch_ok("8.5.77", None) and edges.branch_ok(None, "9.0.99")

    m = model(branch_mismatch={("web", "CVE-A")})
    p = edges.build_graph(m)["INTERNET"]["web"]["p"]
    assert p == pytest.approx(edges.cve_likelihood(cve(0.5, techniques={"T1190"})) * m.branch_factor)
    # a pentest-confirmed CVE overrides the discount even if it also looks branch-mismatched
    m2 = model(branch_mismatch={("web", "CVE-A")}, confirmed={("web", "CVE-A")})
    assert edges.build_graph(m2)["INTERNET"]["web"]["p"] == pytest.approx(edges.CONFIRMED_LIKELIHOOD)

    pkgs = [{"package": "tomcat-catalina", "installed": "8.5.77", "fixed": "11.0.3, 10.1.35, 9.0.99"}]
    assert worklist.tier(_finding("web", "CVE-A", packages=pkgs), None, False)[1].startswith("Installed version isn't")
    ok_pkgs = [{"package": "tomcat-catalina", "installed": "10.1.20", "fixed": "11.0.3, 10.1.35, 9.0.99"}]
    assert worklist.tier(_finding("web", "CVE-A", packages=ok_pkgs, epss=0.5), None, True)[0] != 4


def test_component_check_is_cached_and_never_trusts_a_bad_answer(monkeypatch):
    calls = []
    db_state = {"description": "SQL injection in the experimental back-sql backend to slapd", "packages": ["libldap-2.4-2"],
                "running": ["postgres"], "cached": None, "cached_reason": None, "cached_provider": None, "cached_at": None}

    def fake_run(q, **kw):
        calls.append(q)
        if "SET v.llm_exploitable" in q:
            db_state.update(cached=kw["e"], cached_reason=kw["r"], cached_provider=kw["p"], cached_at=kw["at"])
            return []
        return [dict(db_state)]
    monkeypatch.setattr(component_check.db, "run", fake_run)

    # a well-formed answer
    monkeypatch.setattr(component_check.llm, "chat",
                         lambda messages: ('{"exploitable": false, "reason": "slapd is not installed"}', "ollama"))
    r1 = component_check.check("db-prod", "CVE-2022-29155")
    assert r1 == {"exploitable": False, "reason": "slapd is not installed", "provider": "ollama",
                  "at": r1["at"], "cached": False}
    # second call hits the cache: no new LLM call needed (chat would raise if called again)
    monkeypatch.setattr(component_check.llm, "chat", lambda messages: (_ for _ in ()).throw(AssertionError("should be cached")))
    r2 = component_check.check("db-prod", "CVE-2022-29155")
    assert r2 == {**r1, "cached": True}

    # a malformed / non-JSON answer never becomes a false "exploitable: False"
    db_state.update(cached=None, cached_at=None)
    monkeypatch.setattr(component_check.llm, "chat", lambda messages: ("sure, sounds risky", "ollama"))
    r3 = component_check.check("db-prod", "CVE-2022-29155", force=True)
    assert r3["exploitable"] is None and "unparsable" in r3["reason"]

    # the provider failing outright is also "unsure", not a crash or a silent false positive
    monkeypatch.setattr(component_check.llm, "chat", lambda messages: (_ for _ in ()).throw(RuntimeError("no provider")))
    r4 = component_check.judge("desc", ["pkg"], None)
    assert r4["exploitable"] is None and "no provider" in r4["reason"]

    with pytest.raises(ValueError):
        monkeypatch.setattr(component_check.db, "run", lambda q, **kw: [])
        component_check.check("nope", "CVE-X")


def test_unmatched_host_is_not_backlog():
    f = _finding("10.9.9.9", "CVE-X", kev=True, zone="unassigned")
    assert worklist.tier(f, None, False) == (1, "Host isn't in the inventory, so its exposure is unknown")


def test_clean_rescan_clears_the_asset(monkeypatch):
    calls = []
    monkeypatch.setattr(findings.db, "run", lambda q, **kw: calls.append((q, kw)) or [])
    monkeypatch.setattr(findings.db, "batched", lambda q, rows: None)
    monkeypatch.setattr(trivy, "match_assets", lambda d, asset: ["web"])
    trivy.load(b'{"ArtifactName": "img", "Results": []}')
    assert any("DELETE v" in q and kw["assets"] == ["web"] for q, kw in calls)


def test_inventory_per_asset_controls_and_strength():
    d = inventory.parse("zones: [a]\nassets: [{id: x, zone: a, controls: [SC-7]}]\ncontrol_strength: {SC-7: 0.6}")
    assert d["assets"][0]["controls"] == ["SC-7"] and d["strength"] == {"SC-7": 0.6}
    with pytest.raises(ValueError):
        inventory.parse("control_strength: {SC-7: 6}")


def test_data_health_names_the_blind_spots():
    f = {"unmatched": ["10.9.9.9"], "unscanned": [], "scans": {"web": "2026-01-01", "db": "2026-05-30"}, "unmapped": [],
         "rough": ["CVE-1"], "no_epss": [], "no_impact": [], "synced": "2026-05-31T00:00:00+00:00"}
    out = insights.health(f, datetime(2026, 6, 1, tzinfo=timezone.utc))
    assert [g["level"] for g in out] == ["high", "medium", "low"]
    assert out[1]["items"] == ["web"] and "07.28.2025" in out[2]["detail"]


def test_sensitivity_reports_each_assumption():
    res = insights.sensitivity(model())
    assert res["total"] == 8 and res["base"]["fixes"] and res["stable"] <= 8


def test_web_pages_cannot_write_to_the_api():
    from app.main import app
    c = TestClient(app)
    assert c.post("/import/inventory", headers={"sec-fetch-site": "cross-site"}).status_code == 403
    assert c.post("/import/inventory", headers={"sec-fetch-site": "same-origin"}).status_code != 403


def test_aws_load_balancer_public_ip_and_merged_rules(monkeypatch):
    moto = pytest.importorskip("moto")
    import boto3
    for k in ("AWS_ACCESS_KEY_ID", "AWS_SECRET_ACCESS_KEY"):
        monkeypatch.setenv(k, "test")
    monkeypatch.delenv("AWS_ENDPOINT_URL", raising=False)
    with moto.mock_aws():
        r = "us-east-1"
        monkeypatch.setenv("AWS_DEFAULT_REGION", r)
        ec2, elb = boto3.client("ec2", r), boto3.client("elbv2", r)
        vpc = ec2.create_vpc(CidrBlock="10.0.0.0/16")["Vpc"]["VpcId"]
        nets = [ec2.create_subnet(VpcId=vpc, CidrBlock=f"10.0.{i}.0/24", AvailabilityZone=f"{r}{z}")["Subnet"]["SubnetId"]
                for i, z in ((1, "a"), (2, "b"))]

        def sg(name, perms):
            g = ec2.create_security_group(GroupName=name, Description=name, VpcId=vpc)["GroupId"]
            ec2.authorize_security_group_ingress(GroupId=g, IpPermissions=perms)
            return g

        tcp = lambda port, **src: {"IpProtocol": "tcp", "FromPort": port, "ToPort": port, **src}
        world = {"IpRanges": [{"CidrIp": "0.0.0.0/0"}]}
        lb_sg = sg("lb", [tcp(443, **world)])
        app_sg = sg("app", [tcp(8080, UserIdGroupPairs=[{"GroupId": lb_sg}]), tcp(22, **world), tcp(9000, **world)])
        ami = ec2.describe_images()["Images"][0]["ImageId"]
        iid = ec2.run_instances(ImageId=ami, MinCount=1, MaxCount=1, SubnetId=nets[0],
                                SecurityGroupIds=[app_sg])["Instances"][0]["InstanceId"]
        arn = elb.create_load_balancer(Name="lb", Scheme="internet-facing", Subnets=nets, SecurityGroups=[lb_sg])["LoadBalancers"][0]["LoadBalancerArn"]
        tg = elb.create_target_group(Name="tg", Protocol="HTTP", Port=8080, VpcId=vpc)["TargetGroups"][0]["TargetGroupArn"]
        elb.register_targets(TargetGroupArn=tg, Targets=[{"Id": iid, "Port": 8080}])
        elb.create_listener(LoadBalancerArn=arn, Protocol="HTTP", Port=443,
                            DefaultActions=[{"Type": "forward", "TargetGroupArn": tg}])
        d = aws.collect(r)
    assert not d["assets"][0]["public_ip"]
    # private instance: its world-open 22 / 9000 are not internet-facing, the balanced 8080 is
    assert d["reach"] == [{"from": "internet", "to": f"aws:{iid}", "any": False, "ports": [8080]}]
    assert aws._merge_reach([{"from": "a", "to": "b", "any": False, "ports": [80]},
                             {"from": "a", "to": "b", "any": False, "ports": [443]}])[0]["ports"] == [80, 443]
