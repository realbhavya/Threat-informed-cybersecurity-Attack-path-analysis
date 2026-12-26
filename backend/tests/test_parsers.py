import json
from pathlib import Path

import pytest

from app.importers import inventory, nessus, trivy
from app.ingest import attack, ctid, cwe_capec, d3fend, nvd

FIX = Path(__file__).parent / "fixtures"


def test_nessus_parse():
    rows = nessus.parse((FIX / "sample.nessus").read_bytes())
    cves = {(r["port"], r["cve"]) for r in rows}
    assert (8983, "CVE-2021-44228") in cves and (8983, "CVE-2021-45046") in cves
    assert ("*", "CVE-2022-0778") in cves  # port 0 -> host-level wildcard
    assert (443, None) in cves  # open port kept without CVE
    assert rows[0]["host"] == "10.0.1.10" and rows[0]["hostname"] == "web-01.corp.example"


def test_nessus_rejects_xxe():
    evil = b'<?xml version="1.0"?><!DOCTYPE x [<!ENTITY e SYSTEM "file:///etc/passwd">]><NessusClientData_v2>&e;</NessusClientData_v2>'
    with pytest.raises(ValueError):
        nessus.parse(evil)


def test_trivy_parse_dedupes_and_skips_non_cve():
    doc = {"ArtifactName": "img:1", "Results": [{"Vulnerabilities": [
        {"VulnerabilityID": "CVE-2021-44228", "PkgName": "log4j-core", "InstalledVersion": "2.14.1", "FixedVersion": "2.15.0"},
        {"VulnerabilityID": "CVE-2021-44228", "PkgName": "log4j-core", "InstalledVersion": "2.14.1"},
        {"VulnerabilityID": "GHSA-xxxx", "PkgName": "x"}]}, {"Vulnerabilities": None}]}
    d = trivy.parse(json.dumps(doc).encode())
    assert d["artifact"] == "img:1" and [v["cve"] for v in d["vulns"]] == ["CVE-2021-44228"]


def test_inventory_parse_and_validation():
    d = inventory.parse("""
zones: [dmz, data]
reachability: [{from: internet, to: dmz, ports: [443]}, {from: dmz, to: data, ports: ["*"]}]
assets: [{id: db, zone: data, crown_jewel: true, services: [{port: 5432}]}]
implemented_controls: [AC-2]""")
    assert d["assets"][0]["crown_jewel"] and d["assets"][0]["services"][0]["protocol"] == "tcp"
    assert d["reach"] == [{"from": "internet", "to": "dmz", "any": False, "ports": [443]},
                          {"from": "dmz", "to": "data", "any": True, "ports": []}]
    assert d["implemented"] == ["AC-2"]
    with pytest.raises(ValueError):
        inventory.parse("assets: [{id: a, zone: nowhere}]")
    with pytest.raises(ValueError):
        inventory.parse("zones: [dmz]\nassets: [{id: a, zone: dmz, criticality: 9}]")


def test_attack_parse_skips_revoked_and_maps_relationships():
    ref = lambda i: [{"source_name": "mitre-attack", "external_id": i, "url": "u"}]
    bundle = {"objects": [
        {"type": "attack-pattern", "id": "ap1", "name": "Exploit", "external_references": ref("T1190"),
         "kill_chain_phases": [{"kill_chain_name": "mitre-attack", "phase_name": "initial-access"}]},
        {"type": "attack-pattern", "id": "ap2", "name": "Old", "revoked": True, "external_references": ref("T9999")},
        {"type": "course-of-action", "id": "coa1", "name": "Patch", "external_references": ref("M1051")},
        {"type": "relationship", "relationship_type": "mitigates", "source_ref": "coa1", "target_ref": "ap1"},
        {"type": "relationship", "relationship_type": "mitigates", "source_ref": "coa1", "target_ref": "ap2"},
    ]}
    d = attack.parse(bundle)
    assert [t["id"] for t in d["techniques"]] == ["T1190"]
    assert d["techniques"][0]["tactics"] == ["initial-access"]
    assert d["rels"] == [{"type": "mitigates", "src": "M1051", "dst": "T1190"}]


def test_ctid_nist_normalisation():
    assert ctid.norm_nist("AC-02") == "AC-2"
    assert ctid.norm_nist("AC-02(01)") == "AC-2(1)"
    assert ctid.norm_nist("SI-10") == "SI-10"


def test_capec_parse():
    rows = [{"'ID": "1", "Name": "x", "Taxonomy Mappings": "::TAXONOMY NAME:ATTACK:ENTRY ID:1574.010:ENTRY NAME:y::",
             "Related Weaknesses": "::276::285::"}]
    assert cwe_capec.parse_capec(rows) == [{"id": "CAPEC-1", "name": "x", "techs": ["T1574.010"], "cwes": ["CWE-276", "CWE-285"]}]


def test_d3fend_mapping_parse_dedupes():
    b = lambda d, t: {"def_tech_id": {"value": d}, "def_tactic_label": {"value": t}}
    data = {"off_to_def": {"results": {"bindings": [b("D3-NTA", "Detect"), b("D3-NTA", "Detect"), b("D3-ITF", "Isolate")]}}}
    assert d3fend.parse_mapping("T1190", data) == [
        {"tech": "T1190", "d3": "D3-NTA", "tactic": "Detect"}, {"tech": "T1190", "d3": "D3-ITF", "tactic": "Isolate"}]


def test_nvd_parse_prefers_primary_cvss31():
    item = {"cve": {"id": "CVE-1", "descriptions": [{"lang": "en", "value": "d"}],
                    "metrics": {"cvssMetricV31": [
                        {"type": "Secondary", "cvssData": {"baseScore": 1.0}},
                        {"type": "Primary", "cvssData": {"baseScore": 9.8, "attackVector": "NETWORK", "attackComplexity": "LOW",
                                                          "privilegesRequired": "NONE", "userInteraction": "NONE"}}]},
                    "weaknesses": [{"description": [{"value": "CWE-502"}, {"value": "NVD-CWE-Other"}]}]}}
    r = nvd.parse(item)
    assert r["cvss"] == 9.8 and r["av"] == "NETWORK" and r["cwes"] == ["CWE-502"]


def test_nvd_flags_availability_only():
    dos = {"cve": {"id": "CVE-2", "descriptions": [], "metrics": {"cvssMetricV31": [{"type": "Primary", "cvssData": {
        "baseScore": 7.5, "attackVector": "NETWORK", "confidentialityImpact": "NONE", "integrityImpact": "NONE",
        "availabilityImpact": "HIGH"}}]}}}
    rce = {"cve": {"id": "CVE-3", "descriptions": [], "metrics": {"cvssMetricV31": [{"type": "Primary", "cvssData": {
        "baseScore": 10, "confidentialityImpact": "HIGH", "integrityImpact": "HIGH"}}]}}}
    assert nvd.parse(dos)["dos_only"] and not nvd.parse(rce)["dos_only"]
    assert not nvd.parse({"cve": {"id": "CVE-4", "descriptions": []}})["dos_only"]  # no CVSS: unknown, kept
