from .. import db
from . import attack, ctid, cwe_capec, d3fend, epss, kev, nvd, sigma


def _rag():
    from ..rag import index  # lazy: loads the embedding model
    return index.build()


# Order matters: techniques before mappings, NVD (CWEs) before the CAPEC fallback, EPSS last.
STEPS = {
    "schema": lambda: db.init_schema() or {},
    "attack": attack.load,
    "d3fend": d3fend.load,
    "sigma": sigma.load,
    "kev": kev.load,
    "ctid": ctid.load,
    "cwe_capec": cwe_capec.load,
    "nvd": nvd.load,
    "fallback": cwe_capec.link_fallback,
    "epss": epss.load,
    "rag": _rag,
}


def run(steps: list[str]) -> dict:
    names = list(STEPS) if not steps or steps == ["all"] else steps
    unknown = set(names) - set(STEPS)
    if unknown:
        raise ValueError(f"unknown steps: {sorted(unknown)}; valid: {list(STEPS)}")
    return {name: STEPS[name]() for name in names}
