"""Build citation-ready RAG chunks from graph nodes and embed them into the Neo4j vector index."""
import hashlib
from functools import lru_cache

from .. import config, db

# Each source: Cypher returning id, text, url, plus the label to link back to. One chunk per record keeps
# the citation id == the record id (T1190, CVE-2021-44228, D3-NTA, M1050, AC-2).
SOURCES = {
    "Technique": """MATCH (n:Technique) RETURN n.id AS id, n.id + ' ' + n.name + ': ' + coalesce(n.description, '') AS text, n.url AS url""",
    "Mitigation": """MATCH (n:Mitigation) RETURN n.id AS id, n.id + ' ' + n.name + ': ' + coalesce(n.description, '') AS text, n.url AS url""",
    "D3fend": """MATCH (n:D3fend) WHERE n.definition <> '' RETURN n.id AS id, n.id + ' ' + n.name + ': ' + n.definition AS text, n.url AS url""",
    "Control": """MATCH (n:Control) RETURN n.id AS id, n.id + ' ' + coalesce(n.name, '') + ' (' + n.framework + ')' AS text,
                  CASE n.framework WHEN 'nist_800_53' THEN 'https://csf.tools/reference/nist-sp-800-53/r5/' + toLower(split(n.id, '(')[0]) + '/' ELSE null END AS url""",
    "CVE": """MATCH (n:CVE) WHERE n.kev OR (n)<-[:HAS_VULN]-()
              RETURN n.id AS id,
                     n.id + ': ' + coalesce(n.description, n.kev_description, '') +
                     ' CVSS ' + coalesce(toString(n.cvss), 'n/a') + ', EPSS ' + coalesce(toString(n.epss), 'n/a') +
                     CASE WHEN n.kev THEN '. CISA KEV since ' + n.kev_added + '; required action: ' + coalesce(n.kev_action, '') +
                          CASE WHEN n.kev_ransomware THEN '; known ransomware use' ELSE '' END ELSE '' END AS text,
                     'https://nvd.nist.gov/vuln/detail/' + n.id AS url""",
}


@lru_cache(maxsize=1)
def embedder():
    from fastembed import TextEmbedding
    return TextEmbedding(config.EMBED_MODEL, cache_dir=str(config.CACHE_DIR / "fastembed"))


def embed(texts: list[str]) -> list[list[float]]:
    # Small batches: fastembed's default (256 x 512 tokens) needs several GB for attention and gets OOM-killed.
    return [v.tolist() for v in embedder().embed(texts, batch_size=16)]


def build() -> dict:
    existing = {r["id"]: r["h"] for r in db.run("MATCH (c:Chunk) RETURN c.id AS id, c.hash AS h")}
    stats = {}
    for label, q in SOURCES.items():
        rows = [r for r in db.run(q) if r["text"]]
        for r in rows:
            r["text"] = r["text"][:2000]  # embedding model truncates ~512 tokens anyway
            r["hash"] = hashlib.sha1(r["text"].encode()).hexdigest()
        todo = [r for r in rows if existing.get(r["id"]) != r["hash"]]  # only new / changed text
        for i in range(0, len(todo), 256):
            part = todo[i : i + 256]
            for r, v in zip(part, embed([r["text"] for r in part])):
                r["embedding"] = v
            db.run(f"""
                UNWIND $rows AS r MATCH (n:{label} {{id: r.id}})
                MERGE (c:Chunk {{id: r.id}})
                SET c.text = r.text, c.url = r.url, c.hash = r.hash, c.kind = '{label}', c.embedding = r.embedding
                MERGE (c)-[:DESCRIBES]->(n)""", rows=part)
        stats[label] = {"total": len(rows), "embedded": len(todo)}
    return stats
