"""'Does this advisory affect us?': pull CVEs and product names out of pasted text, match them to the environment."""
import json
import re

from .. import db, llm

CVE_RE = re.compile(r"\bCVE-\d{4}-\d{4,7}\b", re.I)
MAX_PRODUCTS = 10

PROMPT = """From the security advisory below, list the affected software as the names that would appear in a
package manager, container image or service banner (for example "log4j-core", "openssl", "solr", "postgres").
Reply with JSON only: {"products": ["..."]}. Use an empty list if no software is named.

Advisory:
"""


def extract_products(text: str) -> tuple[list[str], str | None, str | None]:
    """(product names, LLM provider, note). Products are optional: CVE ids alone already work."""
    try:
        reply, provider = llm.chat([{"role": "user", "content": PROMPT + text[:6000]}])
    except RuntimeError as e:
        return [], None, f"Product matching skipped: {e}"
    m = re.search(r"\{.*\}", reply, re.S)
    try:
        names = json.loads(m.group(0)).get("products", []) if m else []
    except (ValueError, AttributeError):
        names = []
    clean = []
    for n in names if isinstance(names, list) else []:
        n = str(n).strip().lower()
        if 3 <= len(n) <= 60 and n not in clean:
            clean.append(n)
    return clean[:MAX_PRODUCTS], provider, None


# Package-name parts that are ordinary words in advisory text, not products.
GENERIC = {"apache", "google", "commons", "json", "http", "http2", "core", "common", "util", "utils", "base", "data",
           "dash", "cron", "logsave", "passwd", "procps", "multiarch", "sensible", "client", "server", "light",
           "daemon", "modules", "minimal", "tools", "parsers", "security", "handler", "transport", "codec"}


def name_variants(name: str) -> set[str]:
    """'log4j-core' -> {log4j-core, log4j}; 'exim4-daemon-light' -> {exim4, exim}; 'libgnutls30' -> {gnutls}."""
    out = {name, name.split("-")[0]}
    out |= {re.sub(r"[\d.]+$", "", n) for n in list(out)}
    out |= {n[3:] for n in list(out) if n.startswith("lib")}
    return {n for n in out if len(n) >= 4 and n not in GENERIC}


def mentioned_products(text: str) -> list[str]:
    """Products from this environment that the advisory names: no LLM, so it is fast and never invents one."""
    r = db.run("""MATCH (a:Asset)-[:EXPOSES]->(s:Service) OPTIONAL MATCH (s)-[v:HAS_VULN]->()
                  RETURN collect(DISTINCT v.package) + collect(DISTINCT s.name) AS pkgs, collect(DISTINCT a.image) AS images""")
    pkgs, images = (r[0]["pkgs"], r[0]["images"]) if r else ([], [])
    names = {p.lower().split(":")[-1] for p in pkgs if p}  # maven group:artifact -> artifact
    names |= {i.lower().split("/")[-1].split(":")[0] for i in images if i}  # repo/name:tag -> name
    return find_mentions(names, text)


def find_mentions(names: set[str], text: str) -> list[str]:
    low = text.lower()
    # Whole words only: "log4j" matches "log4j-core" and "Log4j." but not "log4j2" or "mylog4j".
    found = {v for n in names for v in name_variants(n) if re.search(rf"(?<![\w-]){re.escape(v)}(?![\w]|-\w|\.\w)", low)}
    # Keep the most specific: "log4j-core" makes "log4j" redundant.
    return sorted(n for n in found if not any(o != n and o.startswith(n) for o in found))[:MAX_PRODUCTS]


def intel(cves: list[str]) -> dict:
    """What the threat data knows about each CVE, whether or not it is in the environment."""
    return {r["id"]: r for r in db.run("""
        UNWIND $ids AS id MATCH (c:CVE {id: id})
        RETURN c.id AS id, coalesce(c.kev, false) AS kev, c.kev_name AS name, c.kev_due AS kev_due,
               coalesce(c.kev_ransomware, false) AS ransomware, c.epss AS epss, c.cvss AS cvss,
               left(c.description, 240) AS summary""", ids=cves)}


def product_matches(products: list[str]) -> list[dict]:
    """Assets running a named product, found by package (Trivy), service name (Nessus) or image."""
    if not products:
        return []
    return db.run("""
        UNWIND $names AS name
        MATCH (a:Asset)-[:EXPOSES]->(s:Service)
        OPTIONAL MATCH (s)-[v:HAS_VULN]->()
        WITH name, a, s, v WHERE toLower(coalesce(v.package, '')) CONTAINS name
             OR toLower(coalesce(s.name, '')) CONTAINS name OR toLower(coalesce(a.image, '')) CONTAINS name
        WITH name, a, CASE WHEN toLower(coalesce(v.package, '')) CONTAINS name THEN v.package + ' ' + coalesce(v.installed, '')
                           WHEN toLower(coalesce(s.name, '')) CONTAINS name THEN 'service ' + s.name
                           ELSE 'image ' + a.image END AS ev
        RETURN name, a.id AS asset, a.owner AS owner, collect(DISTINCT ev)[..3] AS evidence
        ORDER BY name, asset""", names=products)
