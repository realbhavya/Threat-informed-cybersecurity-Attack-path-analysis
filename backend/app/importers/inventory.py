"""Asset inventory (assets.yaml): zones, zone-to-zone reachability, assets, crown jewels, implemented controls.

The inventory is authoritative for topology: reachability is replaced on every import.
See demo/assets.yaml for the format.
"""
import yaml

from .. import db

INTERNET = "INTERNET"


def parse(text: str) -> dict:
    doc = yaml.safe_load(text) or {}
    zones = {"internet"} | {z if isinstance(z, str) else z["id"] for z in doc.get("zones", [])}
    reach = []
    for r in doc.get("reachability", []):
        ports = r.get("ports", ["*"])
        if r["from"] not in zones or r["to"] not in zones:
            raise ValueError(f"reachability references unknown zone: {r}")
        reach.append({"from": r["from"], "to": r["to"], "any": "*" in ports,
                      "ports": [int(p) for p in ports if p != "*"]})
    assets = []
    for a in doc.get("assets", []):
        if a.get("zone") not in zones:
            raise ValueError(f"asset {a.get('id')} has unknown zone {a.get('zone')!r}")
        crit = int(a.get("criticality", 3))
        if not 1 <= crit <= 5:
            raise ValueError(f"asset {a['id']}: criticality must be 1-5")
        assets.append({
            "controls": [str(c) for c in a.get("controls", [])],
            "confirmed": [str(c).upper() for c in a.get("confirmed", [])],
            "id": str(a["id"]), "zone": a["zone"], "ip": a.get("ip"), "hostname": a.get("hostname"),
            "image": a.get("image"), "criticality": crit, "crown_jewel": bool(a.get("crown_jewel", False)),
            "owner": a.get("owner"), "os": a.get("os") and str(a["os"]).lower(),
            "services": [{"port": int(s["port"]), "protocol": s.get("protocol", "tcp"), "name": s.get("name")}
                         for s in a.get("services", [])],
        })
    strength = {str(c): float(v) for c, v in (doc.get("control_strength") or {}).items()}
    if any(not 0 <= v <= 1 for v in strength.values()):
        raise ValueError("control_strength values must be between 0 and 1")
    moves = []
    for mv in doc.get("moves", []):
        src, dst, how = str(mv.get("from", "")), str(mv.get("to", "")), str(mv.get("how", "")).strip()
        p = mv.get("likelihood")
        if not (src and dst and how) or not isinstance(p, (int, float)) or not 0 < p <= 1:
            raise ValueError(f"each move needs from, to, how and a likelihood between 0 and 1: {mv}")
        src = INTERNET if src.lower() == "internet" else src
        # "," and "#" separate parts of fix ids, so they can't appear in the description
        moves.append({"src": src, "dst": dst, "how": how.replace(",", ";").replace("#", "no. "), "likelihood": float(p),
                      "technique": mv.get("technique")})
    return {"moves": moves, "zones": sorted(zones), "reach": reach, "assets": assets, "strength": strength,
            "implemented": [str(c) for c in doc.get("implemented_controls", [])]}


def load(text: str) -> dict:
    d = parse(text)
    db.batched("UNWIND $rows AS z MERGE (:Zone {id: z})", d["zones"])
    db.run("MATCH (:Zone)-[r:CAN_REACH]->(t:Zone) WHERE NOT t.id STARTS WITH 'aws:' DELETE r")  # cloud reach is owned by the AWS import
    db.batched("""UNWIND $rows AS r MATCH (f:Zone {id: r.from}), (t:Zone {id: r.to})
                  MERGE (f)-[c:CAN_REACH]->(t) SET c.any = r.any, c.ports = r.ports""", d["reach"])
    db.run("""MERGE (a:Asset {id: $id}) SET a.name = 'Internet', a.criticality = 0, a.crown_jewel = false
              WITH a MATCH (z:Zone {id: 'internet'}) MERGE (a)-[:IN_ZONE]->(z)""", id=INTERNET)
    db.batched("""
        UNWIND $rows AS r MERGE (a:Asset {id: r.id})
        SET a.ip = r.ip, a.hostname = r.hostname, a.image = r.image, a.criticality = r.criticality,
            a.crown_jewel = r.crown_jewel, a.owner = r.owner, a.os = r.os, a.controls = r.controls, a.confirmed = r.confirmed, a.from_inventory = true
        WITH a, r OPTIONAL MATCH (a)-[old:IN_ZONE]->() DELETE old
        WITH a, r MATCH (z:Zone {id: r.zone}) MERGE (a)-[:IN_ZONE]->(z)
        WITH a, r UNWIND r.services AS s
        MERGE (sv:Service {id: r.id + ':' + s.port + '/' + s.protocol})
        SET sv.port = s.port, sv.protocol = s.protocol, sv.name = coalesce(s.name, sv.name)
        MERGE (a)-[:EXPOSES]->(sv)""", d["assets"])
    # An asset dropped from the file is gone; assets that only came from scans or AWS are left alone.
    removed = [r["id"] for r in db.run("""MATCH (a:Asset {from_inventory: true}) WHERE NOT a.id IN $ids
                                          RETURN a.id AS id""", ids=[a["id"] for a in d["assets"]])]
    db.run("""MATCH (a:Asset) WHERE a.id IN $ids OPTIONAL MATCH (a)-[:EXPOSES]->(s:Service)
              DETACH DELETE s, a""", ids=removed)
    db.run("MATCH (m:Move) DELETE m")
    db.batched("UNWIND $rows AS r CREATE (m:Move) SET m = r", d["moves"])
    ends = sorted({m[k] for m in d["moves"] for k in ("src", "dst")})
    known = {r["id"] for r in db.run("MATCH (a:Asset) WHERE a.id IN $ids RETURN a.id AS id", ids=ends)}
    # Controls ticked in the UI (manual) outlive a re-import.
    db.run("""MATCH (n) WHERE (n:Control OR n:Mitigation OR n:D3fend) AND (n.implemented OR n.effect IS NOT NULL)
              SET n.effect = null, n.implemented = CASE WHEN n.manual THEN n.implemented ELSE false END""")
    named = sorted(set(d["implemented"]) | set(d["strength"]) | {c for a in d["assets"] for c in a["controls"]})
    found_ids = {r["id"] for r in db.run("""MATCH (n) WHERE (n:Control OR n:Mitigation OR n:D3fend) AND n.id IN $ids
                                            RETURN n.id AS id""", ids=named)}
    db.run("""MATCH (n) WHERE (n:Control OR n:Mitigation OR n:D3fend) AND n.id IN $ids AND NOT coalesce(n.manual, false)
              SET n.implemented = true""", ids=d["implemented"])
    db.batched("""UNWIND $rows AS r MATCH (n {id: r.id}) WHERE n:Control OR n:Mitigation OR n:D3fend
                  SET n.effect = r.effect""", [{"id": k, "effect": v} for k, v in d["strength"].items()])
    return {"zones": len(d["zones"]), "assets": len(d["assets"]), "reachability": len(d["reach"]),
            "implemented_controls": len(found_ids & set(d["implemented"])), "removed_assets": removed,
            "moves": len(d["moves"]), "unknown_move_assets": sorted(set(ends) - known),
            "unknown_controls": sorted(set(named) - found_ids)}
