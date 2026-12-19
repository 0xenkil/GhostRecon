"""
GhostRecon — active reconnaissance (Linux tools), used only in --mode full.

These steps send packets to the target: port/service scan, live-host probing,
crawling, directory brute-force, and templated vulnerability scanning (nuclei).
Every step is scope-checked before it runs and skipped (not fatal) if the tool
is not installed. "No restrictions" in full mode means the full toolset and no
artificial throttle — it does NOT mean out-of-scope or exploitation.

Tool catalog (install on Linux):
  nmap        apt install nmap
  subfinder   go install github.com/projectdiscovery/subfinder/v2/cmd/subfinder@latest
  httpx       go install github.com/projectdiscovery/httpx/cmd/httpx@latest
  katana      go install github.com/projectdiscovery/katana/cmd/katana@latest
  gau         go install github.com/lc/gau/v2/cmd/gau@latest
  ffuf        go install github.com/ffuf/ffuf/v2@latest
  nuclei      go install github.com/projectdiscovery/nuclei/v3/cmd/nuclei@latest
"""
from __future__ import annotations

import json
import os
import re
import tempfile

from config import TOOL_TIMEOUT
from core.scope import ScopeEnforcer, ScopeViolation, host_of
from recon.findings import FindingStore
from recon import tools

# Tools GhostRecon knows how to drive. The planner may only choose from these.
ACTIVE_TOOLS = ["nmap", "subfinder", "httpx", "katana", "gau", "ffuf", "nuclei"]

_DEFAULT_WORDLIST = os.path.join(os.path.dirname(os.path.dirname(__file__)), "wordlists", "common.txt")


def tool_inventory() -> dict[str, str]:
    return {t: tools.version_of(t) for t in ACTIVE_TOOLS}


def run_active(
    host: str,
    base_url: str,
    scope: ScopeEnforcer,
    store: FindingStore,
    plan: list[str],
    subdomains: list[str] | None = None,
) -> dict:
    """Run the active steps named in `plan` (already filtered to installed tools)."""
    raw: dict = {}
    # Scope-gate the primary host once up front.
    try:
        scope.check_target(host)
    except ScopeViolation as e:
        store.add("scope", "Active recon blocked", host, str(e), severity="info", source="active")
        return raw

    # Live pool of discovered subdomains + live HTTP URLs.
    # subfinder feeds httpx; httpx feeds nuclei so multi-subdomain targets get
    # templated checks across their actual live in-scope web surface.
    discovered: set[str] = set(subdomains or [])
    live_urls: list[str] = []

    def _do_subfinder() -> dict:
        res = _subfinder(host, store)
        discovered.update(res.get("subdomains", []))
        return res

    def _do_httpx() -> dict:
        res = _httpx(host, sorted(discovered), scope, store)
        for obj in res.get("live", []) or []:
            u = (obj.get("url") or "").strip()
            if u.startswith(("http://", "https://")):
                try:
                    scope.check_target(u)
                    if u not in live_urls:
                        live_urls.append(u)
                except ScopeViolation:
                    continue
        return res

    dispatch = {
        "nmap": lambda: _nmap(host, store),
        "subfinder": _do_subfinder,
        "httpx": _do_httpx,
        "katana": lambda: _katana(base_url, store),
        "gau": lambda: _gau(host, store),
        "ffuf": lambda: _ffuf(base_url, store),
        "nuclei": lambda: _nuclei(base_url, store, targets=live_urls[:25]),
    }

    # Preserve planner ordering while enforcing data-flow dependencies:
    # subfinder -> httpx -> nuclei.
    plan = list(plan)
    if "subfinder" in plan and "httpx" in plan and plan.index("subfinder") > plan.index("httpx"):
        plan.remove("subfinder")
        plan.insert(plan.index("httpx"), "subfinder")
    if "httpx" in plan and "nuclei" in plan and plan.index("httpx") > plan.index("nuclei"):
        plan.remove("nuclei")
        plan.append("nuclei")

    for step in plan:
        fn = dispatch.get(step)
        if not fn:
            continue
        try:
            raw[step] = fn()
        except Exception as e:  # a single tool must never crash the scan
            store.add("active", "%s step error" % step, host, str(e)[:200], severity="info", source="active")
    return raw


# ── nmap ──────────────────────────────────────────────────────────────
def _nmap(host: str, store: FindingStore) -> dict:
    res = tools.run(["nmap", "-sV", "-T4", "--top-ports", "200", "-oG", "-", host], timeout=TOOL_TIMEOUT)
    if not res.ran:
        return {"skipped": res.note}
    open_ports = []
    for line in res.stdout.splitlines():
        if "Ports:" in line:
            for chunk in line.split("Ports:", 1)[1].split(","):
                m = re.match(r"\s*(\d+)/open/(\w+)//([^/]*)/", chunk)
                if m:
                    open_ports.append({"port": int(m.group(1)), "proto": m.group(2), "service": (m.group(3) or "?")})
    for p in open_ports:
        sev = "info"
        if p["port"] in (21, 23, 3389, 3306, 5432, 6379, 27017, 9200):
            sev = "medium"  # often-sensitive services exposed
        store.add("ports", "Open port %d/%s" % (p["port"], p["proto"]), host,
                  "Service: %s" % (p["service"] or "unknown"), severity=sev, source="active", data=p)
    if not open_ports:
        store.add("ports", "No open ports in top-200", host, "nmap top-200 scan found no open TCP ports.",
                  source="active")
    return {"open_ports": open_ports}


# ── subfinder ───────────────────────────────────────────────────────────
def _subfinder(host: str, store: FindingStore) -> dict:
    res = tools.run(["subfinder", "-silent", "-d", host], timeout=TOOL_TIMEOUT)
    if not res.ran:
        return {"skipped": res.note}
    subs = sorted({s.strip().lower() for s in res.stdout.splitlines() if s.strip()})
    if subs:
        store.add("subdomains", "Subdomains (subfinder)", host, "%d subdomain(s) enumerated." % len(subs),
                  source="active", data={"subdomains": subs})
    return {"subdomains": subs}


# ── httpx ─────────────────────────────────────────────────────────────
def _httpx(host: str, subdomains: list[str], scope: ScopeEnforcer, store: FindingStore) -> dict:
    candidates = [host] + [s for s in subdomains if s != host]
    in_scope = []
    for c in candidates[:300]:
        try:
            scope.check_target(c)
            in_scope.append(c)
        except ScopeViolation:
            continue
    if not in_scope:
        return {"skipped": "no in-scope hosts"}
    stdin = "\n".join(in_scope)
    res = tools.run(["httpx", "-silent", "-json", "-status-code", "-title", "-tech-detect", "-no-color"],
                    timeout=TOOL_TIMEOUT, input_text=stdin)
    if not res.ran:
        return {"skipped": res.note}
    live = []
    for line in res.stdout.splitlines():
        try:
            obj = json.loads(line)
        except json.JSONDecodeError:
            continue
        live.append(obj)
    for obj in live:
        url = obj.get("url") or obj.get("input", "")
        sc = obj.get("status_code") or obj.get("status-code")
        tech = obj.get("tech") or obj.get("technologies") or []
        store.add("http", "Live host", host_of(url) or host,
                  "%s (status %s) %s" % (url, sc, ("tech: " + ", ".join(tech)) if tech else ""),
                  source="active", data=obj)
    store.add("subdomains", "Live hosts (httpx)", host, "%d of %d candidate host(s) responded." % (len(live), len(in_scope)),
              source="active", data={"count": len(live)})
    return {"live": live}


# ── katana (crawl) ────────────────────────────────────────────────────
def _katana(base_url: str, store: FindingStore) -> dict:
    res = tools.run(["katana", "-silent", "-jc", "-d", "2", "-u", base_url], timeout=TOOL_TIMEOUT)
    if not res.ran:
        return {"skipped": res.note}
    urls = sorted({u.strip() for u in res.stdout.splitlines() if u.strip().startswith("http")})
    params = [u for u in urls if "?" in u and "=" in u]
    host = host_of(base_url)
    if urls:
        store.add("crawl", "Crawled URLs (katana)", host, "%d URL(s); %d with parameters." % (len(urls), len(params)),
                  source="active", data={"urls": urls[:300], "parameterized": params[:100]})
    if params:
        store.add("crawl", "Parameterized endpoints", host,
                  "%d endpoint(s) take parameters (injection attack surface)." % len(params),
                  severity="info", source="active", data={"parameterized": params[:100]})
    return {"urls": urls, "parameterized": params}


# ── gau (historical URLs) ─────────────────────────────────────────────
def _gau(host: str, store: FindingStore) -> dict:
    res = tools.run(["gau", "--subs", host], timeout=TOOL_TIMEOUT)
    if not res.ran:
        return {"skipped": res.note}
    urls = sorted({u.strip() for u in res.stdout.splitlines() if u.strip().startswith("http")})[:1000]
    if urls:
        store.add("crawl", "Historical URLs (gau)", host, "%d URL(s) from archives/indexes." % len(urls),
                  source="active", data={"urls": urls[:300]})
    return {"urls": urls}


# ── ffuf (directory brute-force) ──────────────────────────────────────
def _ffuf(base_url: str, store: FindingStore) -> dict:
    wordlist = _DEFAULT_WORDLIST if os.path.isfile(_DEFAULT_WORDLIST) else None
    if not wordlist:
        return {"skipped": "no wordlist at %s" % _DEFAULT_WORDLIST}
    target = base_url.rstrip("/") + "/FUZZ"
    out_fd, out_path = tempfile.mkstemp(suffix=".json", prefix="ghostrecon_ffuf_")
    os.close(out_fd)
    try:
        # -ac enables ffuf automatic soft-404 / SPA catch-all calibration.
        res = tools.run(["ffuf", "-u", target, "-w", wordlist, "-mc", "200,204,301,302,307,401,403",
                         "-ac", "-of", "json", "-o", out_path, "-s"], timeout=TOOL_TIMEOUT)
        if not res.ran:
            return {"skipped": res.note}
        hits = []
        try:
            with open(out_path, "r", encoding="utf-8") as fh:
                data = json.load(fh)
            for r in data.get("results", []):
                hits.append({"url": r.get("url"), "status": r.get("status"), "length": r.get("length")})
        except (OSError, json.JSONDecodeError):
            pass
        host = host_of(base_url)
        if hits:
            store.add("content", "Discovered paths (ffuf)", host, "%d path(s) responded." % len(hits),
                      severity="info", source="active", data={"hits": hits[:100]})
        return {"hits": hits}
    finally:
        try:
            os.unlink(out_path)
        except OSError:
            pass


# ── nuclei (templated checks) ─────────────────────────────────────────
def _nuclei(base_url: str, store: FindingStore, targets: list[str] | None = None) -> dict:
    url_list = list(dict.fromkeys([base_url] + [u for u in (targets or []) if u]))[:25]
    list_path = None
    try:
        if len(url_list) > 1:
            fd, list_path = tempfile.mkstemp(suffix=".txt", prefix="ghostrecon_nuclei_")
            os.close(fd)
            with open(list_path, "w", encoding="utf-8") as fh:
                fh.write("\n".join(url_list) + "\n")
            argv = ["nuclei", "-silent", "-jsonl", "-severity", "info,low,medium,high,critical", "-l", list_path]
        else:
            argv = ["nuclei", "-silent", "-jsonl", "-severity", "info,low,medium,high,critical", "-u", base_url]
        res = tools.run(argv, timeout=TOOL_TIMEOUT)
    finally:
        if list_path:
            try:
                os.unlink(list_path)
            except OSError:
                pass
    if not res.ran:
        return {"skipped": res.note}
    host = host_of(base_url)
    findings = []
    for line in res.stdout.splitlines():
        try:
            obj = json.loads(line)
        except json.JSONDecodeError:
            continue
        info = obj.get("info", {})
        sev = (info.get("severity") or "info").lower()
        sev = sev if sev in ("info", "low", "medium", "high", "critical") else "info"
        name = info.get("name", obj.get("template-id", "nuclei match"))
        matched = obj.get("matched-at", obj.get("host", base_url))
        target_host = host_of(matched) or host
        findings.append({"name": name, "severity": sev, "matched": matched})
        store.add("nuclei", "nuclei: %s" % name, target_host, "Matched at %s (severity %s)." % (matched, sev),
                  severity=sev, source="active", data=obj)
    if not findings:
        store.add("nuclei", "nuclei: no matches", host,
                  "No templates matched across %d target URL(s)." % len(url_list), source="active")
    return {"findings": findings, "targets_scanned": len(url_list)}
