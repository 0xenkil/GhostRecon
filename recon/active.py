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
import time
from typing import Callable

from config import TOOL_TIMEOUT
from core.scope import ScopeEnforcer, ScopeViolation, host_of
from recon.findings import FindingStore
from recon import tools

# Tools GhostRecon knows how to drive. The planner may only choose from these.
ACTIVE_TOOLS = ["nmap", "subfinder", "httpx", "katana", "gau", "ffuf", "nuclei"]

_DEFAULT_WORDLIST = os.path.join(os.path.dirname(os.path.dirname(__file__)), "wordlists", "common.txt")
_SENSITIVE_PORTS = {21, 23, 3389, 3306, 5432, 6379, 27017, 9200}


def tool_inventory() -> dict[str, str]:
    return {t: tools.version_of(t) for t in ACTIVE_TOOLS}


def _exec_tool(
    argv: list[str],
    timeout: int = TOOL_TIMEOUT,
    input_text: str | None = None,
    on_line: Callable[[str], None] | None = None,
    on_tick: Callable[[float], None] | None = None,
) -> tools.ToolResult:
    kw: dict = {"timeout": timeout}
    if input_text is not None:
        kw["input_text"] = input_text
    if on_line is not None:
        kw["on_line"] = on_line
    if on_tick is not None:
        kw["on_tick"] = on_tick
    return tools.run(argv, **kw)


def _in_scope_candidates(host: str, subdomains: list[str], scope: ScopeEnforcer) -> list[str]:
    candidates = [host] + [s for s in subdomains if s != host]
    in_scope: list[str] = []
    for c in candidates[:300]:
        try:
            scope.check_target(c)
            in_scope.append(c)
        except ScopeViolation:
            continue
    return in_scope


def run_active(
    host: str,
    base_url: str,
    scope: ScopeEnforcer,
    store: FindingStore,
    plan: list[str],
    subdomains: list[str] | None = None,
    progress: Callable[[dict], None] | None = None,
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

    emit = progress  # None when running without CLI callbacks

    def _do_subfinder() -> dict:
        res = _subfinder(host, store, emit=emit)
        discovered.update(res.get("subdomains", []))
        return res

    def _do_httpx() -> dict:
        res = _httpx(host, sorted(discovered), scope, store, emit=emit)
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
        "nmap": lambda: _nmap(host, store, emit=emit),
        "subfinder": _do_subfinder,
        "httpx": _do_httpx,
        "katana": lambda: _katana(base_url, store, emit=emit),
        "gau": lambda: _gau(host, store, emit=emit),
        "ffuf": lambda: _ffuf(base_url, store, emit=emit),
        "nuclei": lambda: _nuclei(base_url, store, targets=live_urls[:25], emit=emit),
    }

    def _describe(step: str) -> str:
        if step == "nmap":
            return "top-200 TCP service scan on %s" % host
        if step == "subfinder":
            return "enumerating subdomains for %s" % host
        if step == "httpx":
            n = len(_in_scope_candidates(host, sorted(discovered), scope))
            return "probing %d in-scope candidate host(s)" % n
        if step == "katana":
            return "crawling %s (depth 2, JS-aware)" % base_url
        if step == "gau":
            return "fetching historical URLs for %s" % host
        if step == "ffuf":
            return "directory fuzzing %s/FUZZ (auto-calibrated)" % base_url.rstrip("/")
        if step == "nuclei":
            n = len(list(dict.fromkeys([base_url] + [u for u in live_urls[:25] if u]))[:25])
            return "running templated checks across %d target URL(s)" % n
        return step

    def _summarize(step: str, res: dict) -> str:
        if res.get("skipped"):
            return "skipped (%s)" % res["skipped"]
        if step == "nmap":
            return "%d open port(s)" % len(res.get("open_ports", []))
        if step == "subfinder":
            return "%d subdomain(s)" % len(res.get("subdomains", []))
        if step == "httpx":
            return "%d live host(s)" % len(res.get("live", []))
        if step == "katana":
            return "%d URL(s), %d parameterized" % (len(res.get("urls", [])), len(res.get("parameterized", [])))
        if step == "gau":
            return "%d archived URL(s)" % len(res.get("urls", []))
        if step == "ffuf":
            return "%d responsive path(s)" % len(res.get("hits", []))
        if step == "nuclei":
            return "%d match(es) across %d URL(s)" % (
                len(res.get("findings", [])), res.get("targets_scanned", 1)
            )
        return "done"

    # Preserve planner ordering while enforcing data-flow dependencies:
    # subfinder -> httpx -> nuclei.
    plan = [s for s in plan if s in dispatch]
    if "subfinder" in plan and "httpx" in plan and plan.index("subfinder") > plan.index("httpx"):
        plan.remove("subfinder")
        plan.insert(plan.index("httpx"), "subfinder")
    if "httpx" in plan and "nuclei" in plan and plan.index("httpx") > plan.index("nuclei"):
        plan.remove("nuclei")
        plan.append("nuclei")

    total = len(plan)
    for idx, step in enumerate(plan, 1):
        fn = dispatch[step]
        if emit is not None:
            emit({"event": "start", "idx": idx, "total": total, "step": step, "desc": _describe(step)})
        before = len(store)
        t0 = time.monotonic()
        try:
            res = fn()
            raw[step] = res
            elapsed = time.monotonic() - t0
            if emit is not None:
                emit({
                    "event": "done",
                    "idx": idx,
                    "total": total,
                    "step": step,
                    "elapsed": elapsed,
                    "added": len(store) - before,
                    "summary": _summarize(step, res),
                    "skipped": res.get("skipped", ""),
                    "timed_out": bool(res.get("timed_out")),
                })
        except Exception as e:  # a single tool must never crash the scan
            elapsed = time.monotonic() - t0
            store.add("active", "%s step error" % step, host, str(e)[:200], severity="info", source="active")
            if emit is not None:
                emit({
                    "event": "done",
                    "idx": idx,
                    "total": total,
                    "step": step,
                    "elapsed": elapsed,
                    "added": len(store) - before,
                    "summary": "error: %s" % str(e)[:120],
                    "error": True,
                })
    return raw


# ── nmap ──────────────────────────────────────────────────────────────
def _nmap(host: str, store: FindingStore, emit: Callable[[dict], None] | None = None) -> dict:
    argv = ["nmap", "-sV", "-T4", "--top-ports", "200"]
    if emit is not None:
        argv += ["--stats-every", "10s"]
    argv += ["-oG", "-", host]

    on_line = None
    on_tick = None
    if emit is not None:
        def _on_line(line: str) -> None:
            if "Timing: About " in line:
                m = re.search(r"([A-Za-z0-9 /_-]*Timing:\s*About\s*[0-9.]+%\s*done[^;]*)", line)
                if m:
                    emit({"event": "live", "step": "nmap", "text": m.group(1).strip().lstrip("# ").strip()})
            elif "Ports:" in line:
                for chunk in line.split("Ports:", 1)[1].split(","):
                    pm = re.match(r"\s*(\d+)/open/(\w+)//([^/]*)/", chunk)
                    if pm:
                        pno, proto, svc = int(pm.group(1)), pm.group(2), (pm.group(3) or "?")
                        if pno in _SENSITIVE_PORTS:
                            emit({"event": "alert", "step": "nmap", "severity": "medium",
                                  "text": "open sensitive port %d/%s (%s)" % (pno, proto, svc)})
                        else:
                            emit({"event": "live", "step": "nmap",
                                  "text": "open %d/%s (%s)" % (pno, proto, svc)})

        on_line = _on_line
        on_tick = lambda el: emit({"event": "tick", "step": "nmap", "elapsed": el, "detail": ""})

    res = _exec_tool(argv, timeout=TOOL_TIMEOUT, on_line=on_line, on_tick=on_tick)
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
        sev = "medium" if p["port"] in _SENSITIVE_PORTS else "info"
        store.add("ports", "Open port %d/%s" % (p["port"], p["proto"]), host,
                  "Service: %s" % (p["service"] or "unknown"), severity=sev, source="active", data=p)
    if not open_ports:
        store.add("ports", "No open ports in top-200", host, "nmap top-200 scan found no open TCP ports.",
                  source="active")
    return {"open_ports": open_ports, "timed_out": res.timed_out}


# ── subfinder ───────────────────────────────────────────────────────────
def _subfinder(host: str, store: FindingStore, emit: Callable[[dict], None] | None = None) -> dict:
    on_line = None
    on_tick = None
    if emit is not None:
        seen_live: set[str] = set()
        milestones = {15, 30, 60, 100, 200, 400}

        def _on_line(line: str) -> None:
            s = line.strip().lower()
            if not s or s in seen_live:
                return
            seen_live.add(s)
            n = len(seen_live)
            if n <= 5:
                emit({"event": "live", "step": "subfinder", "text": s})
            elif n in milestones:
                emit({"event": "live", "step": "subfinder",
                      "text": "%d subdomains found so far (latest: %s)" % (n, s)})

        on_line = _on_line
        on_tick = lambda el: emit({
            "event": "tick", "step": "subfinder", "elapsed": el,
            "detail": ("%d found so far" % len(seen_live)) if seen_live else "",
        })

    res = _exec_tool(["subfinder", "-silent", "-d", host], timeout=TOOL_TIMEOUT, on_line=on_line, on_tick=on_tick)
    if not res.ran:
        return {"skipped": res.note}
    subs = sorted({s.strip().lower() for s in res.stdout.splitlines() if s.strip()})
    if subs:
        store.add("subdomains", "Subdomains (subfinder)", host, "%d subdomain(s) enumerated." % len(subs),
                  source="active", data={"subdomains": subs})
    return {"subdomains": subs, "timed_out": res.timed_out}


# ── httpx ─────────────────────────────────────────────────────────────
def _httpx(
    host: str,
    subdomains: list[str],
    scope: ScopeEnforcer,
    store: FindingStore,
    emit: Callable[[dict], None] | None = None,
) -> dict:
    in_scope = _in_scope_candidates(host, subdomains, scope)
    if not in_scope:
        return {"skipped": "no in-scope hosts"}
    stdin = "\n".join(in_scope)

    on_line = None
    on_tick = None
    if emit is not None:
        live_count = [0]

        def _on_line(line: str) -> None:
            try:
                obj = json.loads(line)
            except json.JSONDecodeError:
                return
            live_count[0] += 1
            n = live_count[0]
            url = obj.get("url") or obj.get("input", "")
            sc = obj.get("status_code") or obj.get("status-code") or "?"
            tech = obj.get("tech") or obj.get("technologies") or []
            if n <= 10:
                t_str = (" · " + ", ".join(tech[:3])) if tech else ""
                emit({"event": "live", "step": "httpx", "text": "[%s] %s%s" % (sc, url, t_str)})
            elif n % 15 == 0:
                emit({"event": "live", "step": "httpx",
                      "text": "%d/%d live hosts responded so far" % (n, len(in_scope))})

        on_line = _on_line
        on_tick = lambda el: emit({
            "event": "tick", "step": "httpx", "elapsed": el,
            "detail": "%d/%d live so far" % (live_count[0], len(in_scope)),
        })

    res = _exec_tool(
        ["httpx", "-silent", "-json", "-status-code", "-title", "-tech-detect", "-no-color"],
        timeout=TOOL_TIMEOUT, input_text=stdin, on_line=on_line, on_tick=on_tick,
    )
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
    return {"live": live, "timed_out": res.timed_out}


# ── katana (crawl) ────────────────────────────────────────────────────
def _katana(base_url: str, store: FindingStore, emit: Callable[[dict], None] | None = None) -> dict:
    on_line = None
    on_tick = None
    if emit is not None:
        seen_urls: set[str] = set()
        param_seen = [0]
        milestones = {10, 30, 75, 150, 300}

        def _on_line(line: str) -> None:
            u = line.strip()
            if not u.startswith("http") or u in seen_urls:
                return
            seen_urls.add(u)
            is_param = "?" in u and "=" in u
            if is_param:
                param_seen[0] += 1
                if param_seen[0] <= 3:
                    emit({"event": "live", "step": "katana", "text": "param URL: %s" % u[:110]})
            if len(seen_urls) in milestones:
                emit({"event": "live", "step": "katana",
                      "text": "crawled %d URL(s) (%d parameterized)" % (len(seen_urls), param_seen[0])})

        on_line = _on_line
        on_tick = lambda el: emit({
            "event": "tick", "step": "katana", "elapsed": el,
            "detail": ("%d URL(s) crawled" % len(seen_urls)) if seen_urls else "",
        })

    res = _exec_tool(["katana", "-silent", "-jc", "-d", "2", "-u", base_url],
                     timeout=TOOL_TIMEOUT, on_line=on_line, on_tick=on_tick)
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
    return {"urls": urls, "parameterized": params, "timed_out": res.timed_out}


# ── gau (historical URLs) ─────────────────────────────────────────────
def _gau(host: str, store: FindingStore, emit: Callable[[dict], None] | None = None) -> dict:
    on_line = None
    on_tick = None
    if emit is not None:
        count = [0]
        milestones = {25, 100, 300, 600, 1000}

        def _on_line(line: str) -> None:
            if line.strip().startswith("http"):
                count[0] += 1
                if count[0] in milestones:
                    emit({"event": "live", "step": "gau",
                          "text": "fetched %d archived URL(s) so far" % count[0]})

        on_line = _on_line
        on_tick = lambda el: emit({
            "event": "tick", "step": "gau", "elapsed": el,
            "detail": ("%d URL(s) so far" % count[0]) if count[0] else "",
        })

    res = _exec_tool(["gau", "--subs", host], timeout=TOOL_TIMEOUT, on_line=on_line, on_tick=on_tick)
    if not res.ran:
        return {"skipped": res.note}
    urls = sorted({u.strip() for u in res.stdout.splitlines() if u.strip().startswith("http")})[:1000]
    if urls:
        store.add("crawl", "Historical URLs (gau)", host, "%d URL(s) from archives/indexes." % len(urls),
                  source="active", data={"urls": urls[:300]})
    return {"urls": urls, "timed_out": res.timed_out}


# ── ffuf (directory brute-force) ──────────────────────────────────────
def _ffuf(base_url: str, store: FindingStore, emit: Callable[[dict], None] | None = None) -> dict:
    wordlist = _DEFAULT_WORDLIST if os.path.isfile(_DEFAULT_WORDLIST) else None
    if not wordlist:
        return {"skipped": "no wordlist at %s" % _DEFAULT_WORDLIST}
    target = base_url.rstrip("/") + "/FUZZ"
    out_fd, out_path = tempfile.mkstemp(suffix=".json", prefix="ghostrecon_ffuf_")
    os.close(out_fd)

    on_line = None
    on_tick = None
    if emit is not None:
        hit_count = [0]

        def _on_line(line: str) -> None:
            w = line.strip()
            if not w:
                return
            hit_count[0] += 1
            if hit_count[0] <= 10:
                emit({"event": "live", "step": "ffuf", "text": "hit: /%s" % w.lstrip("/")})
            elif hit_count[0] % 15 == 0:
                emit({"event": "live", "step": "ffuf", "text": "%d paths matched so far" % hit_count[0]})

        on_line = _on_line
        on_tick = lambda el: emit({
            "event": "tick", "step": "ffuf", "elapsed": el,
            "detail": ("%d hit(s) so far" % hit_count[0]) if hit_count[0] else "",
        })

    try:
        # -ac enables ffuf automatic soft-404 / SPA catch-all calibration.
        res = _exec_tool(
            ["ffuf", "-u", target, "-w", wordlist, "-mc", "200,204,301,302,307,401,403",
             "-ac", "-of", "json", "-o", out_path, "-s"],
            timeout=TOOL_TIMEOUT, on_line=on_line, on_tick=on_tick,
        )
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
        return {"hits": hits, "timed_out": res.timed_out}
    finally:
        try:
            os.unlink(out_path)
        except OSError:
            pass


# ── nuclei (templated checks) ─────────────────────────────────────────
def _nuclei(
    base_url: str,
    store: FindingStore,
    targets: list[str] | None = None,
    emit: Callable[[dict], None] | None = None,
) -> dict:
    url_list = list(dict.fromkeys([base_url] + [u for u in (targets or []) if u]))[:25]
    list_path = None

    on_line = None
    on_tick = None
    if emit is not None:
        match_count = [0]

        def _on_line(line: str) -> None:
            try:
                obj = json.loads(line)
            except json.JSONDecodeError:
                return
            match_count[0] += 1
            info = obj.get("info", {}) or {}
            sev = (info.get("severity") or "info").lower()
            sev = sev if sev in ("info", "low", "medium", "high", "critical") else "info"
            name = info.get("name", obj.get("template-id", "nuclei match"))
            matched = obj.get("matched-at", obj.get("host", base_url))
            emit({"event": "alert", "step": "nuclei", "severity": sev,
                  "text": "%s @ %s" % (name, matched)})

        on_line = _on_line
        on_tick = lambda el: emit({
            "event": "tick", "step": "nuclei", "elapsed": el,
            "detail": "%d match(es) so far across %d URL(s)" % (match_count[0], len(url_list)),
        })

    try:
        if len(url_list) > 1:
            fd, list_path = tempfile.mkstemp(suffix=".txt", prefix="ghostrecon_nuclei_")
            os.close(fd)
            with open(list_path, "w", encoding="utf-8") as fh:
                fh.write("\n".join(url_list) + "\n")
            argv = ["nuclei", "-silent", "-jsonl", "-severity", "info,low,medium,high,critical", "-l", list_path]
        else:
            argv = ["nuclei", "-silent", "-jsonl", "-severity", "info,low,medium,high,critical", "-u", base_url]
        res = _exec_tool(argv, timeout=TOOL_TIMEOUT, on_line=on_line, on_tick=on_tick)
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
    return {"findings": findings, "targets_scanned": len(url_list), "timed_out": res.timed_out}
