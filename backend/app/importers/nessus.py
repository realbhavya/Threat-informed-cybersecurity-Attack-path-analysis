"""Tenable Nessus .nessus (v2 XML) import."""
from defusedxml import ElementTree  # uploaded XML is untrusted: block XXE / entity expansion

from . import findings
from .findings import WILDCARD


def parse(data: bytes) -> list[dict]:
    root = ElementTree.fromstring(data)
    out = []
    for host in root.iter("ReportHost"):
        props = {t.get("name"): t.text for t in host.iterfind("HostProperties/tag")}
        ip = props.get("host-ip") or host.get("name")
        fqdn = props.get("host-fqdn")
        for item in host.iter("ReportItem"):
            port = int(item.get("port", 0))
            cves = [c.text.strip() for c in item.iterfind("cve") if c.text] or [None]
            for cve in cves:
                out.append({
                    "host": ip, "hostname": fqdn,
                    "port": port if port else WILDCARD,  # port 0 = host-level (e.g. credentialed package check)
                    "protocol": item.get("protocol", "tcp"), "service": item.get("svc_name"),
                    "cve": cve, "package": item.get("pluginName"), "installed": None,
                    "fixed": (item.findtext("solution") or "")[:500] or None,
                    "severity": int(item.get("severity", 0)),
                })
    return out


def load(data: bytes) -> dict:
    rows = parse(data)
    cache = {}
    for r in rows:
        key = (r["host"], r["hostname"])
        if key not in cache:
            cache[key] = findings.resolve_asset(*key)
        r["asset"] = cache[key]
    # Keep open-port info (no CVE) only once per service.
    seen, keep = set(), []
    for r in rows:
        k = (r["asset"], r["port"], r["protocol"], r["cve"])
        if k not in seen:
            seen.add(k)
            keep.append(r)
    return findings.save(keep, "nessus")
