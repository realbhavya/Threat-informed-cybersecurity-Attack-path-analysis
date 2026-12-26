"""Chat completion via Meta Muse (Meta Model API, OpenAI-compatible) with Ollama fallback."""
import logging

from openai import OpenAI

from . import config

log = logging.getLogger(__name__)


def chat(messages: list[dict]) -> tuple[str, str]:
    """Returns (text, provider name). Tries providers in order; raises if all fail."""
    errors = []
    for p in config.LLM_PROVIDERS:
        if not p["api_key"]:
            errors.append(f"{p['name']}: no API key")
            continue
        try:
            client = OpenAI(base_url=p["base_url"], api_key=p["api_key"], timeout=config.LLM_TIMEOUT, max_retries=1)
            resp = client.chat.completions.create(model=p["model"], messages=messages, temperature=0)
            return resp.choices[0].message.content or "", p["name"]
        except Exception as e:  # network, auth, rate limit: move on to the next provider
            log.warning("LLM provider %s failed: %s", p["name"], e)
            errors.append(f"{p['name']}: {e}")
    raise RuntimeError("all LLM providers failed: " + "; ".join(errors))
