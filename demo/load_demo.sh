#!/usr/bin/env sh
# Load the demo environment into a running API. Usage: sh demo/load_demo.sh [api_url]
set -e
API=${1:-http://localhost:8000}
KEY=${API_KEY:+-H "X-API-Key: $API_KEY"}
DIR=$(dirname "$0")
curl -sf $KEY -F "file=@$DIR/assets.yaml" "$API/import/inventory"; echo
for f in "$DIR"/scans/*.json; do
  curl -sf $KEY -F "file=@$f" "$API/import/trivy"; echo
done
for f in "$DIR"/runtime/*.txt; do
  curl -sf $KEY -F "file=@$f" "$API/import/runtime?asset=$(basename "$f" .txt)"; echo
done
