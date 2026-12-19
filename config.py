"""
GhostRecon — configuration (env > .env > default).

Slim, recon-only sibling of GHOSTWIRE. Linux-native. Reads an optional .env in
the working directory. No key is ever hardcoded here.
"""
from __future__ import annotations

import os
from pathlib import Path


def _load_dotenv() -> None:
    """Minimal .env loader (avoids a hard python-dotenv dependency)."""
    env_path = Path(os.getenv("GHOSTRECON_ENV", ".env"))
    if not env_path.is_file():
        return
    try:
        for line in env_path.read_text(encoding="utf-8").splitlines():
            line = line.strip()
            if not line or line.startswith("#") or "=" not in line:
                continue
            key, _, val = line.partition("=")
            key = key.strip()
            val = val.strip().strip('"').strip("'")
            # Do not clobber a var already exported in the real environment.
            os.environ.setdefault(key, val)
    except OSError:
        pass


_load_dotenv()


def _get(name: str, default: str = "") -> str:
    return os.getenv(name, default)


# ── AI backend selection ────────────────────────────────────────────────
# Gemini Flash is the PRIMARY for GhostRecon: recon reasoning is light and the
# loop is call-heavy, so the cheap/fast/high-rate model is the right fit. Groq
# and Ollama are optional. The real free-tier limiter is requests-per-day, so
# GhostRecon keeps LLM calls to ~2 per scan (one planner, one assessor).
AI_PROVIDER = _get("AI_PROVIDER", "gemini").lower()  # gemini | groq | ollama | none

# Google Gemini (primary)
GOOGLE_API_KEY = _get("GOOGLE_API_KEY")
# flash-lite = cheapest/highest-rate; flash = a bit stronger. Either is fine.
GOOGLE_MODEL = _get("GOOGLE_MODEL", "gemini-3.1-flash-lite")

# Groq (optional secondary — OpenAI-compatible)
_raw_groq = _get("GROQ_API_KEYS") or _get("GROQ_API_KEY")
GROQ_API_KEY_POOL = [k.strip() for k in _raw_groq.split(",") if k.strip()] if _raw_groq else []
GROQ_MODEL = _get("GROQ_MODEL", "llama-3.3-70b-versatile")

# Ollama (optional local fallback)
OLLAMA_BASE_URL = _get("OLLAMA_BASE_URL", "http://localhost:11434")
OLLAMA_MODEL = _get("OLLAMA_MODEL", "llama3.1")

# ── Recon tuning ──────────────────────────────────────────────────────────
HTTP_TIMEOUT = int(_get("GHOSTRECON_HTTP_TIMEOUT", "15"))
TOOL_TIMEOUT = int(_get("GHOSTRECON_TOOL_TIMEOUT", "300"))
MAX_SUBDOMAINS = int(_get("GHOSTRECON_MAX_SUBDOMAINS", "200"))
MAX_WAYBACK = int(_get("GHOSTRECON_MAX_WAYBACK", "150"))
MAX_JS_FILES = int(_get("GHOSTRECON_MAX_JS_FILES", "12"))
MAX_TAKEOVER_CHECKS = int(_get("GHOSTRECON_MAX_TAKEOVER_CHECKS", "30"))
MAX_RESPONSE_BYTES = int(_get("GHOSTRECON_MAX_RESPONSE_BYTES", "524288"))
USER_AGENT = _get(
    "GHOSTRECON_UA",
    "GhostRecon/1.0 (+authorized-recon)",
)

# ── Optional OSINT API keys (used only if present) ─────────────────────────
SHODAN_API_KEY = _get("SHODAN_API_KEY")
VIRUSTOTAL_API_KEY = _get("VIRUSTOTAL_API_KEY")

# ── Networks GhostRecon refuses to touch by default (SSRF / internal) ───────
# Overridable only with --allow-private at the CLI (still behind the gate).
BLOCKED_IP_RANGES = [
    "0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8",
    "169.254.0.0/16", "172.16.0.0/12", "192.0.0.0/24", "192.168.0.0/16",
    "198.18.0.0/15", "224.0.0.0/4", "240.0.0.0/4",
    "::1/128", "fc00::/7", "fe80::/10", "::ffff:0:0/96",
]

# Domains that should never be scanned even if a user lists them.
ALWAYS_BLOCKED_DOMAINS = [
    "google.com", "gstatic.com", "cloudflare.com", "amazonaws.com",
    "microsoft.com", "azure.com", "apple.com", "akamai.net",
    "localhost",
]

APP_NAME = "GhostRecon"
APP_VERSION = "1.1.0"
