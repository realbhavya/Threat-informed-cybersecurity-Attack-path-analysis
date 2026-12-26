import json
import time
from pathlib import Path

import httpx

from .. import config

UA = {"User-Agent": "threat-path-platform/1.0"}


def download(url: str, name: str, max_age_h: float = 24) -> Path:
    """Download to the cache dir unless a fresh copy exists. Returns the file path."""
    path = config.CACHE_DIR / name
    if path.exists() and time.time() - path.stat().st_mtime < max_age_h * 3600:
        return path
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_suffix(path.suffix + ".part")
    with httpx.stream("GET", url, headers=UA, timeout=120, follow_redirects=True) as r:
        r.raise_for_status()
        with tmp.open("wb") as f:
            for chunk in r.iter_bytes():
                f.write(chunk)
    tmp.replace(path)  # atomic: a failed download never leaves a truncated cache file
    return path


def download_json(url: str, name: str, max_age_h: float = 24):
    return json.loads(download(url, name, max_age_h).read_text(encoding="utf-8"))
