import os
from pathlib import Path

NEO4J_URI = os.getenv("NEO4J_URI", "bolt://localhost:7687")
NEO4J_USER = os.getenv("NEO4J_USER", "neo4j")
NEO4J_PASSWORD = os.getenv("NEO4J_PASSWORD", "changeme-neo4j")

API_KEY = os.getenv("API_KEY")  # when set, every request needs header X-API-Key
ALLOWED_HOSTS = os.getenv("ALLOWED_HOSTS", "localhost,127.0.0.1,api,testserver").split(",")  # used only without API_KEY
NVD_API_KEY = os.getenv("NVD_API_KEY")  # optional; raises NVD rate limit 5 -> 50 req / 30 s
CACHE_DIR = Path(os.getenv("CACHE_DIR", "./.cache"))
MAX_UPLOAD_BYTES = int(os.getenv("MAX_UPLOAD_BYTES", str(100 * 1024 * 1024)))

# LLM: Meta Muse (OpenAI-compatible Meta Model API) first, Ollama as fallback.
LLM_PROVIDERS = [
    {
        "name": "muse",
        "base_url": os.getenv("LLM_PRIMARY_BASE_URL", "https://api.meta.ai/v1"),
        "api_key": os.getenv("MODEL_API_KEY"),
        "model": os.getenv("LLM_PRIMARY_MODEL", "muse-spark-1.1"),
    },
    {
        "name": "ollama",
        "base_url": os.getenv("LLM_FALLBACK_BASE_URL", "http://localhost:11434/v1"),
        "api_key": "ollama",
        "model": os.getenv("LLM_FALLBACK_MODEL", "llama3.1:8b"),
    },
]
LLM_TIMEOUT = float(os.getenv("LLM_TIMEOUT", "60"))

EMBED_MODEL = os.getenv("EMBED_MODEL", "BAAI/bge-small-en-v1.5")
EMBED_DIM = 384

# Risk model knobs (heuristics, documented in README).
CONTROL_EFFECT = float(os.getenv("CONTROL_EFFECT", "0.3"))  # likelihood cut per implemented control
PATHS_K = int(os.getenv("PATHS_K", "5"))
# The nth further exploit on a hop counts at this weight to the nth power; 0 means only the best one counts.
EXTRA_EXPLOIT_WEIGHT = float(os.getenv("EXTRA_EXPLOIT_WEIGHT", "0.25"))
# A CVE whose fixed-version list names several branches but none matching the installed one (e.g. Tomcat's
# "11.0.3, 10.1.35, 9.0.99" against an 8.5.x install) may not even apply to this branch. Scaled, not dropped:
# an EOL branch can still be vulnerable, the advisory data just never says so either way.
BRANCH_MISMATCH_FACTOR = float(os.getenv("BRANCH_MISMATCH_FACTOR", "0.3"))

# Daily threat-data refresh inside the API (0 turns it off; then schedule POST /ingest yourself).
AUTO_SYNC_HOURS = float(os.getenv("AUTO_SYNC_HOURS", "24"))
AUTO_SYNC_STEPS = [s for s in os.getenv("AUTO_SYNC_STEPS", "kev,nvd,fallback,epss").split(",") if s]

# Deploy gate: fail a candidate image if org exposure rises by more than this (0.005 = half a point).
GATE_MAX_INCREASE = float(os.getenv("GATE_MAX_INCREASE", "0.005"))
# Also fail on a new CVE at least this likely to be exploited, even when another exploit already dominates the hop.
GATE_MAX_LIKELIHOOD = float(os.getenv("GATE_MAX_LIKELIHOOD", "0.5"))

# Alerts after each threat-data sync: comma-separated Slack / Teams Workflows webhook URLs (secrets: keep in .env).
ALERT_WEBHOOKS = [s.strip() for s in os.getenv("ALERT_WEBHOOKS", "").split(",") if s.strip()]
ALERT_MIN_RISE = float(os.getenv("ALERT_MIN_RISE", "0.001"))  # alert on an exposure rise of at least 0.1 point
PUBLIC_UI_URL = os.getenv("PUBLIC_UI_URL") or None  # where the dashboard is reachable, for links in alerts
