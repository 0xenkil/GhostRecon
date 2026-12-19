"""
GhostRecon — AI security & information assessment.

The scanners found the facts (Findings with IDs). This stage asks the model to
rank, correlate and explain them — NOT to discover new ones. Hard rule enforced
in code: every issue the model reports must cite finding IDs that actually
exist; any issue citing unknown/no IDs is dropped. This stops the model from
inventing CVEs or vulnerabilities the recon never observed.

One LLM call. Without an AI backend, a deterministic assessment is produced from
the findings so the tool still outputs a useful report.
"""
from __future__ import annotations

from ai.backend import AIBackend
from recon.findings import FindingStore

_SYSTEM = (
    "You are the assessment stage of an authorized reconnaissance tool. You are given "
    "a list of factual findings, each with an ID (e.g. F-007). Produce a security and "
    "information assessment of the target BASED ONLY ON THESE FINDINGS. Do not invent "
    "vulnerabilities, CVEs, or facts not present in the findings. Every issue you raise "
    "MUST cite the finding IDs it is based on. "
    'Return JSON only with this shape: {'
    '"overall_risk": "info|low|medium|high|critical", '
    '"executive_summary": "2-4 sentences", '
    '"info_assessment": "what the recon reveals about the target (tech, surface, exposure)", '
    '"issues": [{"title": "...", "severity": "low|medium|high|critical", '
    '"explanation": "why it matters", "cited": ["F-001"], "recommendation": "concrete fix"}], '
    '"attack_surface": ["short bullet", ...]}'
)

_RISK_ORDER = {"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}


def assess(target: str, store: FindingStore, ai: AIBackend | None) -> dict:
    valid_ids = store.ids()
    if ai is None or not ai.is_available():
        return _deterministic(target, store, note="No AI backend — deterministic assessment from findings.")

    user = "Target: %s\n\nFindings:\n%s\n\nProduce the assessment JSON." % (target, _render_findings(store))
    obj = ai.query_json(_SYSTEM, user)
    if not obj or "issues" not in obj and "executive_summary" not in obj:
        det = _deterministic(target, store, note="AI returned nothing usable — deterministic assessment.")
        det["ai_error"] = ai.last_error
        return det

    # Enforce citations: drop issues whose cited IDs don't all exist.
    clean_issues = []
    dropped = 0
    for issue in obj.get("issues", []) or []:
        cited = [c for c in (issue.get("cited") or []) if c in valid_ids]
        if not cited:
            dropped += 1
            continue
        issue["cited"] = cited
        sev = str(issue.get("severity", "low")).lower()
        issue["severity"] = sev if sev in _RISK_ORDER else "low"
        clean_issues.append(issue)

    overall = str(obj.get("overall_risk", "")).lower()
    if overall not in _RISK_ORDER:
        overall = _max_sev([i["severity"] for i in clean_issues]) if clean_issues else "info"

    return {
        "source": "ai:%s" % ai.describe(),
        "overall_risk": overall,
        "executive_summary": str(obj.get("executive_summary", "")).strip(),
        "info_assessment": str(obj.get("info_assessment", "")).strip(),
        "issues": clean_issues,
        "attack_surface": [str(x) for x in (obj.get("attack_surface") or [])][:20],
        "dropped_uncited_issues": dropped,
    }


# ── deterministic fallback ────────────────────────────────────────────────
def _deterministic(target: str, store: FindingStore, note: str) -> dict:
    issues = []
    for f in store.by_severity():
        if f.severity in ("info",):
            continue
        issues.append({
            "title": f.title,
            "severity": f.severity,
            "explanation": f.detail,
            "cited": [f.id],
            "recommendation": _generic_fix(f.category),
        })
    overall = _max_sev([i["severity"] for i in issues]) if issues else "info"
    cats = store.categories()
    info_txt = "Recon gathered %d finding(s) across: %s." % (len(store), ", ".join(cats) or "none")
    return {
        "source": "deterministic",
        "overall_risk": overall,
        "executive_summary": "%s %s" % (note, info_txt),
        "info_assessment": info_txt,
        "issues": issues,
        "attack_surface": _surface(store),
        "dropped_uncited_issues": 0,
    }


def _surface(store: FindingStore) -> list[str]:
    bullets = []
    for f in store.all():
        if f.category == "subdomains" and "subdomains" in f.data:
            bullets.append("%d subdomain(s) discovered" % len(f.data["subdomains"]))
        if f.category == "ports":
            bullets.append(f.title)
        if f.category == "crawl" and "parameterized" in f.data:
            bullets.append("%d parameterized endpoint(s)" % len(f.data["parameterized"]))
    return bullets[:20]


def _generic_fix(category: str) -> str:
    return {
        "http-headers": "Add the missing security response headers (HSTS, CSP, X-Frame-Options, nosniff).",
        "cookies": "Set Secure, HttpOnly and SameSite on session cookies.",
        "tls": "Disable obsolete TLS versions; renew/trust the certificate.",
        "email": "Publish SPF and a DMARC policy (p=quarantine or reject).",
        "exposure": "Remove the exposed file from the web root immediately and rotate any leaked secrets.",
        "ports": "Restrict the exposed service with a firewall / access control; confirm it must be public.",
        "http": "Avoid disclosing software versions in response headers.",
    }.get(category, "Review and restrict this exposure.")


def _max_sev(sevs: list[str]) -> str:
    best = "info"
    for s in sevs:
        if _RISK_ORDER.get(s, 0) > _RISK_ORDER.get(best, 0):
            best = s
    return best


def _render_findings(store: FindingStore) -> str:
    lines = []
    for f in store.all():
        lines.append("%s [%s/%s] %s — %s" % (f.id, f.category, f.severity, f.title, f.detail[:300]))
    return "\n".join(lines)
