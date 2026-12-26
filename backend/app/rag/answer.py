"""Citation-grounded Q&A: vector retrieval + graph expansion (attack paths), then citation validation."""
import re

from .. import db, llm
from ..analysis import edges, paths
from .index import embed

ID_RE = re.compile(r"\b(CVE-\d{4}-\d{4,}|T\d{4}(?:\.\d{3})?|D3-[A-Z]+|M1\d{3})\b", re.I)
CITE_RE = re.compile(r"\[([^\[\]]{2,200})\]")
# Prompt budget sized for the smallest provider: Ollama's default window keeps only ~2k tokens and
# silently drops the start of longer prompts (system rules included). Citations link to full records.
MAX_CHUNKS = 16
RECORD_CHARS = 400

SYSTEM = """You are a security analyst assistant. Answer ONLY from the numbered context records.
Every factual sentence must end with citations in square brackets using the record ids exactly as given,
e.g. [T1190] or [CVE-2021-44228, PATH-db-prod-1]. Never cite an id that is not in the context.
If the context does not contain the answer, say so plainly. Be concise and actionable."""


def check_citations(answer: str, allowed: set[str]) -> dict:
    """Strip citations to ids not in `allowed`; flag substantive sentences left with no valid citation."""
    cited, invalid = [], []

    def fix(m):
        ids = [i.strip() for i in m.group(1).split(",")]
        ok = [i for i in ids if i in allowed]
        cited.extend(ok)
        invalid.extend(i for i in ids if i not in allowed)
        return f"[{', '.join(ok)}]" if ok else ""

    clean = CITE_RE.sub(fix, answer)
    sentences = re.split(r"(?<=[.!?])\s+", clean.strip())
    uncited = [s for s in sentences if len(s) > 40 and not CITE_RE.search(s)]
    return {"answer": clean, "cited": sorted(set(cited)), "invalid": sorted(set(invalid)), "uncited_sentences": uncited}


def _chunks_by_id(ids) -> list[dict]:
    return db.run("MATCH (c:Chunk) WHERE c.id IN $ids RETURN c.id AS id, c.text AS text, c.url AS url", ids=list(ids))


def _path_facts(question: str) -> tuple[list[dict], set]:
    """Attack-path records for assets named in the question (or all crown jewels if none named)."""
    m = edges.load_model()
    q = question.lower()
    named = [a for a in m.assets if a != "INTERNET" and a.lower() in q]
    targets = named or [a for a, v in m.assets.items() if v["crown_jewel"]]
    G = edges.build_graph(m)
    facts, related = [], set()
    for t in targets[:5]:
        for i, p in enumerate(paths.top_paths(G, t, k=3), 1):
            hops = "; ".join(f"{h['from']} -> {h['to']} via {', '.join(h['cves'][:3])} (p={h['p']:.2f})" for h in p["hops"])
            facts.append({"id": f"PATH-{t}-{i}", "url": None,
                          "text": f"Attack path #{i} to {t}, likelihood {p['likelihood']:.3f}: {hops}"})
            for h in p["hops"]:
                related.update(h["cves"][:3])
                for c in h["cves"][:3]:
                    related.update(list(m.cves[c]["techniques"])[:3])
    return facts, related


def ask(question: str, k: int = 8) -> dict:
    facts, related = _path_facts(question)
    explicit = {i.upper() for i in ID_RE.findall(question)}
    hits = db.run("""CALL db.index.vector.queryNodes('chunk_embedding', $k, $v) YIELD node, score
                     RETURN node.id AS id, node.text AS text, node.url AS url""", k=k, v=embed([question])[0])
    records, seen = [], set()
    for r in facts + _chunks_by_id(explicit) + hits + _chunks_by_id(related):
        if r["id"] not in seen and len(records) < MAX_CHUNKS:
            seen.add(r["id"])
            records.append(r)
    context = "\n".join(f"[{r['id']}] {r['text'][:RECORD_CHARS]}" for r in records)
    text, provider = llm.chat([
        {"role": "system", "content": SYSTEM},
        # Rule repeated last: small models follow the closest instruction, and Ollama truncates from the front.
        {"role": "user", "content": f"Context records:\n{context}\n\nQuestion: {question}\n\n"
                                    f"End every sentence with the ids of the records it uses, in square brackets, e.g. [{records[0]['id']}]."},
    ])
    result = check_citations(text, seen)
    by_id = {r["id"]: r for r in records}
    result["sources"] = [{"id": i, "url": by_id[i]["url"], "text": by_id[i]["text"][:300]} for i in result["cited"]]
    result["provider"] = provider
    return result
