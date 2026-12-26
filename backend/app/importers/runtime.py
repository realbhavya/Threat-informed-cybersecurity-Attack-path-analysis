"""Which OS packages running processes use on an asset (scripts/running-packages.sh), one name per line."""
import re

from .. import db

NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9+._-]*")


def parse(text: str) -> list[str]:
    names = set()
    for line in text.splitlines():
        line = line.strip().split(":")[0]  # dpkg may add ":amd64"
        if not line or line.startswith("#"):
            continue
        if not NAME.fullmatch(line):
            raise ValueError(f"not a package name: {line[:60]!r}")
        names.add(line)
    if not names:
        raise ValueError("no package names in the file")
    return sorted(names)


def load(text: str, asset: str) -> dict:
    names = parse(text)
    r = db.run("""MATCH (a:Asset {id: $id}) OPTIONAL MATCH (a)-[:EXPOSES]->()-[v:HAS_VULN]->()
                  RETURN collect(v.os_packages) AS known""", id=asset)
    if not r:
        raise ValueError(f"no asset {asset!r}")
    known = {p for pkgs in r[0]["known"] for p in pkgs}
    # A list from the wrong host or package system would hide every finding, so it must overlap the scan.
    if known and not known & set(names):
        raise ValueError(f"none of these packages are in {asset}'s scan: wrong asset or wrong list?")
    db.run("MATCH (a:Asset {id: $id}) SET a.running = $names", id=asset, names=names)
    out = {"asset": asset, "running_packages": len(names), "vulnerable_and_running": len(known & set(names))}
    if not known:
        out["warning"] = "import a Trivy scan for this asset: there are no OS package findings to check yet"
    return out
