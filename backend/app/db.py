from pathlib import Path

from neo4j import GraphDatabase

from . import config

driver = GraphDatabase.driver(config.NEO4J_URI, auth=(config.NEO4J_USER, config.NEO4J_PASSWORD))


def run(query: str, **params) -> list[dict]:
    with driver.session() as s:
        return s.run(query, params).data()


def batched(query: str, rows: list, size: int = 1000) -> int:
    """Run `query` with $rows in chunks (query should UNWIND $rows)."""
    for i in range(0, len(rows), size):
        run(query, rows=rows[i : i + size])
    return len(rows)


def init_schema() -> None:
    text = (Path(__file__).parent / "schema.cypher").read_text()
    for stmt in filter(None, (s.strip() for s in text.split(";"))):
        run(stmt)
