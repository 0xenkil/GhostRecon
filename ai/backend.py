"""
GhostRecon — AI backend (Gemini Flash primary; Groq + Ollama optional).

Calls are made over plain REST (requests) to avoid heavy provider SDKs. Gemini
is the default because recon reasoning is light and the free Flash tier has the
highest rate limits. The real free-tier limiter is requests-per-day, so
GhostRecon makes only ~2 calls per scan (planner + assessor).

query() returns raw text. query_json() asks the provider for JSON and parses it,
returning {} on any failure so the pipeline degrades to a deterministic summary
rather than crashing.
"""
from __future__ import annotations

import json
import re
import time

import requests

import config


class AIBackend:
    def __init__(self, provider: str | None = None):
        self.provider = (provider or config.AI_PROVIDER or "none").lower()
        self._groq_idx = 0
        self.last_error = ""

    # ── availability ──────────────────────────────────────────────────────
    def is_available(self) -> bool:
        if self.provider == "none":
            return False
        if self.provider == "gemini":
            return bool(config.GOOGLE_API_KEY)
        if self.provider == "groq":
            return bool(config.GROQ_API_KEY_POOL)
        if self.provider == "ollama":
            return True  # assume local daemon; call will fail gracefully if not
        return False

    def describe(self) -> str:
        if self.provider == "gemini":
            return "gemini:%s" % config.GOOGLE_MODEL
        if self.provider == "groq":
            return "groq:%s (%d key%s)" % (config.GROQ_MODEL, len(config.GROQ_API_KEY_POOL),
                                           "" if len(config.GROQ_API_KEY_POOL) == 1 else "s")
        if self.provider == "ollama":
            return "ollama:%s" % config.OLLAMA_MODEL
        return "none"

    # ── public query ──────────────────────────────────────────────────────
    def query(self, system: str, user: str, want_json: bool = False, max_retries: int = 3) -> str:
        if not self.is_available():
            self.last_error = "no AI backend configured/available"
            return ""
        for attempt in range(max_retries):
            try:
                if self.provider == "gemini":
                    text = self._gemini(system, user, want_json)
                elif self.provider == "groq":
                    text = self._groq(system, user, want_json)
                elif self.provider == "ollama":
                    text = self._ollama(system, user, want_json)
                else:
                    return ""
                if text:
                    return text
            except _RateLimited as e:
                self.last_error = "rate limited: %s" % e
                time.sleep(min(2 ** attempt, 8))
            except requests.RequestException as e:
                self.last_error = "request error: %s" % e
                time.sleep(1)
        return ""

    def query_json(self, system: str, user: str, max_retries: int = 3) -> dict:
        text = self.query(system, user, want_json=True, max_retries=max_retries)
        return _parse_json(text) if text else {}

    # ── providers ─────────────────────────────────────────────────────────
    def _gemini(self, system: str, user: str, want_json: bool) -> str:
        model = config.GOOGLE_MODEL
        ver = "v1beta"
        url = "https://generativelanguage.googleapis.com/%s/models/%s:generateContent" % (ver, model)
        gen_cfg: dict = {"temperature": 0.2, "maxOutputTokens": 4096}
        if want_json:
            gen_cfg["responseMimeType"] = "application/json"
        body = {
            "systemInstruction": {"parts": [{"text": system}]},
            "contents": [{"role": "user", "parts": [{"text": user}]}],
            "generationConfig": gen_cfg,
        }
        r = requests.post(url, params={"key": config.GOOGLE_API_KEY}, json=body,
                          timeout=config.HTTP_TIMEOUT * 3)
        if r.status_code == 429:
            raise _RateLimited(r.text[:160])
        r.raise_for_status()
        data = r.json()
        try:
            return "".join(p.get("text", "") for p in data["candidates"][0]["content"]["parts"])
        except (KeyError, IndexError, TypeError):
            self.last_error = "gemini: unexpected response %s" % json.dumps(data)[:200]
            return ""

    def _groq(self, system: str, user: str, want_json: bool) -> str:
        if not config.GROQ_API_KEY_POOL:
            return ""
        key = config.GROQ_API_KEY_POOL[self._groq_idx % len(config.GROQ_API_KEY_POOL)]
        body = {
            "model": config.GROQ_MODEL,
            "messages": [{"role": "system", "content": system}, {"role": "user", "content": user}],
            "temperature": 0.2,
        }
        if want_json:
            body["response_format"] = {"type": "json_object"}
        r = requests.post("https://api.groq.com/openai/v1/chat/completions",
                          headers={"Authorization": "Bearer %s" % key},
                          json=body, timeout=config.HTTP_TIMEOUT * 3)
        if r.status_code == 429:
            self._groq_idx += 1  # rotate to the next key on the next attempt
            raise _RateLimited(r.text[:160])
        r.raise_for_status()
        return r.json()["choices"][0]["message"]["content"]

    def _ollama(self, system: str, user: str, want_json: bool) -> str:
        body = {
            "model": config.OLLAMA_MODEL,
            "system": system,
            "prompt": user,
            "stream": False,
        }
        if want_json:
            body["format"] = "json"
        r = requests.post(config.OLLAMA_BASE_URL.rstrip("/") + "/api/generate",
                          json=body, timeout=config.HTTP_TIMEOUT * 6)
        r.raise_for_status()
        return r.json().get("response", "")


class _RateLimited(Exception):
    pass


def _parse_json(text: str) -> dict:
    text = text.strip()
    # Strip ```json fences if a model added them despite JSON mode.
    fence = re.match(r"^```(?:json)?\s*(.*?)\s*```$", text, re.S)
    if fence:
        text = fence.group(1).strip()
    try:
        obj = json.loads(text)
        return obj if isinstance(obj, dict) else {"_list": obj}
    except json.JSONDecodeError:
        # Last resort: grab the outermost {...}.
        m = re.search(r"\{.*\}", text, re.S)
        if m:
            try:
                return json.loads(m.group(0))
            except json.JSONDecodeError:
                return {}
    return {}
