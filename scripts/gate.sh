#!/usr/bin/env sh
# Attack-path deploy gate for any CI: send a Trivy JSON scan, get a verdict and a PR comment.
#   GATE_API=https://attack-paths.internal GATE_API_KEY=... scripts/gate.sh trivy.json [asset-id]
# Writes the comment to gate-comment.md. Exit 0 = pass, 1 = fail, 2 = the gate could not run.
set -eu
scan=${1:?usage: gate.sh trivy.json [asset-id]}
api=${GATE_API:?set GATE_API to the platform URL, e.g. http://localhost:8010}
query="format=markdown"
[ -n "${2:-}" ] && query="$query&asset=$2"
headers=$(mktemp)
status=$(curl -sS -o gate-comment.md -D "$headers" -w '%{http_code}' \
  -H "X-API-Key: ${GATE_API_KEY:-}" -F "file=@$scan" "$api/gate/trivy?$query") || { echo "gate: API unreachable" >&2; exit 2; }
verdict=$(tr -d '\r' < "$headers" | sed -n 's/^[Xx]-[Gg]ate-[Vv]erdict: *//p')
rm -f "$headers"
if [ "$status" != 200 ]; then echo "gate: API returned $status: $(cat gate-comment.md)" >&2; exit 2; fi
cat gate-comment.md
[ "$verdict" = pass ]  || exit 1
