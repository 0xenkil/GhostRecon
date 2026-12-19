"""
GhostRecon — adaptive recon planner.

This is the "every site is different" brain. After the deterministic passive
baseline runs, the planner looks at THIS target's actual surface (tech stack,
subdomains, open hints, exposures) and decides which active tools are worth
running and in what order — instead of a fixed, hardcoded pipeline. One LLM call.

The planner may only choose tools that are actually installed (passed in
`available`). If no AI is configured, a sensible deterministic order is used so
full mode still works without a key.
"""
from __future__ import annotations

from ai.backend import AIBackend
from recon.findings import FindingStore

_SYSTEM = (
    "You are the planning stage of an authorized reconnaissance tool. You do NOT "
    "exploit anything. Given a target's passive-recon baseline, choose which active "
    "recon tools to run next and in what order, tailored to THIS target. Return JSON "
    'only: {"steps": ["tool", ...], "reason": "one short sentence"}. Choose ONLY from '
    "the allowed tools. Order by expected value for this specific target. Do not "
    "invent tools. Prefer host/surface discovery before deep scans."
)


def plan(
    host: str,
    baseline: dict,
    store: FindingStore,
    available: list[str],
    ai: AIBackend | None,
) -> tuple[list[str], str]:
    """Return (ordered_steps, reason). Steps are a subset of `available`."""
    available = [t for t in available if t]
    if not available:
        return [], "no active tools installed"

    if ai is None or not ai.is_available():
        return _deterministic(baseline, available), "deterministic order (no AI backend)"

    summary = _baseline_summary(host, baseline, store)
    user = (
        "Target: %s\n\nAllowed tools (installed): %s\n\nPassive baseline:\n%s\n\n"
        "Pick the active recon steps for THIS target as JSON."
        % (host, ", ".join(available), summary)
    )
    obj = ai.query_json(_SYSTEM, user)
    steps = obj.get("steps") or []
    reason = str(obj.get("reason", ""))[:200]
    # Sanitize: keep only allowed, installed tools; dedupe; preserve order.
    clean: list[str] = []
    for s in steps:
        s = str(s).strip().lower()
        if s in available and s not in clean:
            clean.append(s)
    if not clean:
        return _deterministic(baseline, available), "AI returned no usable steps; using deterministic order"
    return clean, reason or "AI-selected for this target"


def _deterministic(baseline: dict, available: list[str]) -> list[str]:
    # Discovery first, then crawl, then brute/scan — the ordering that wastes the
    # least when earlier steps feed later ones.
    order = ["subfinder", "httpx", "katana", "gau", "nmap", "ffuf", "nuclei"]
    return [t for t in order if t in available]


def _baseline_summary(host: str, baseline: dict, store: FindingStore) -> str:
    lines: list[str] = []
    http = baseline.get("http", {})
    if http.get("tech"):
        lines.append("Tech: " + ", ".join(http["tech"]))
    if http.get("waf"):
        lines.append("WAF/CDN edge: " + ", ".join(http["waf"]))
    if http.get("status"):
        lines.append("Root HTTP status: %s" % http["status"])
    else:
        lines.append("Root HTTP: unreachable or failed")
    if http.get("title"):
        lines.append("Title: %s" % http["title"])
    subs = baseline.get("subdomains") or []
    if subs:
        lines.append("Subdomains seen (crt.sh): %d (e.g. %s)" % (len(subs), ", ".join(subs[:8])))
    tls = baseline.get("tls", {})
    if tls.get("protocol"):
        lines.append("TLS: %s" % tls["protocol"])
    wk = baseline.get("well_known", {})
    if wk:
        lines.append("Well-known files present: " + ", ".join(wk.keys()))
    js = baseline.get("js_surface", {}) or {}
    if js.get("endpoints"):
        lines.append("JS API endpoints (%d): %s" % (len(js["endpoints"]), ", ".join(js["endpoints"][:8])))
    if js.get("sourcemaps"):
        lines.append("Exposed JS sourcemaps: %d" % len(js["sourcemaps"]))
    shodan = baseline.get("shodan", {}) or {}
    if shodan:
        ports = sorted({p for info in shodan.values() for p in (info.get("ports") or [])})
        vulns = sorted({v for info in shodan.values() for v in (info.get("vulns") or [])})
        if ports:
            lines.append("Shodan passive ports: " + ", ".join(map(str, ports[:20])))
        if vulns:
            lines.append("Shodan reported CVEs (%d): %s" % (len(vulns), ", ".join(vulns[:8])))
    takeovers = baseline.get("takeovers") or []
    if takeovers:
        lines.append("Dangling/unclaimed CNAMEs: %d" % len(takeovers))
    # Surface any notable (non-info) findings for context.
    notable = [f for f in store.all() if f.severity != "info"]
    if notable:
        lines.append("Notable baseline findings: " + "; ".join("%s[%s]" % (f.title, f.severity) for f in notable[:10]))
    return "\n".join("- " + ln for ln in lines) if lines else "- (minimal baseline signal)"
