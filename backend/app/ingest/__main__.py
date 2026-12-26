"""python -m app.ingest [all | schema attack d3fend kev ctid cwe_capec nvd fallback epss rag]"""
import json
import sys

from . import STEPS, run

for name in sys.argv[1:] or ["all"]:
    if name != "all" and name not in STEPS:
        sys.exit(f"unknown step {name!r}; valid: all {' '.join(STEPS)}")
for name in (list(STEPS) if sys.argv[1:] in ([], ["all"]) else sys.argv[1:]):
    print(name, json.dumps(run([name])[name]), flush=True)
