#!/usr/bin/env python3
"""
GhostRecon — AI-assisted website reconnaissance (Linux-native).

A slim, recon-only sibling of GHOSTWIRE. Point it at an authorized target; it
runs passive OSINT (and, in --mode full, active recon with nmap/nuclei/ffuf/...),
then an AI backend (Gemini Flash by default) ranks and explains the findings.

Pipeline:
    consent gate -> scope/SSRF guard -> passive baseline
                 -> (full) AI planner picks active tools -> active recon
                 -> AI assessment (citations enforced) -> JSON/MD/HTML report

Examples:
    python3 ghostrecon.py example.com
    python3 ghostrecon.py https://example.com --mode full --scope example.com
    python3 ghostrecon.py example.com --headless --i-am-authorized --operator enuka
"""
from __future__ import annotations

import argparse
import re
import sys
import time
from pathlib import Path
from urllib.parse import urlparse

import config
from core.consent import require_consent, ConsentError

# Make output robust and unbuffered on any locale (Windows cp1252, C-locale
# Linux, SSH sessions, or piped runs) so live progress appears immediately.
for _s in (sys.stdout, sys.stderr):
    try:
        _s.reconfigure(encoding="utf-8", errors="replace", line_buffering=True)  # type: ignore[attr-defined]
    except (AttributeError, ValueError, TypeError):
        try:
            _s.reconfigure(encoding="utf-8", errors="replace")  # type: ignore[attr-defined]
        except (AttributeError, ValueError):
            pass
from core.scope import ScopeEnforcer, ScopeViolation, host_of
from recon.findings import FindingStore
from recon import passive, active, installer, tools
from ai.backend import AIBackend
from ai import planner, assessor
from core import report, diff

_TAG_RE = re.compile(
    r"\[(?:/|(?:bold|dim|cyan|green|yellow|red|magenta|white)"
    r"(?:\s+(?:bold|dim|cyan|green|yellow|red|magenta|white))*)\]"
)

try:
    from rich.console import Console
    from rich.markup import escape as _esc
    from rich.prompt import Prompt, Confirm
    from rich.panel import Panel
    _RICH = True
    _con = Console(highlight=False)

    def _p(msg, end: str = "\n") -> None:
        _con.print(msg, end=end, soft_wrap=True)
        try:
            sys.stdout.flush()
        except OSError:
            pass
except ImportError:
    _RICH = False

    def _esc(s: object) -> str:
        return str(s)

    def _p(msg, end: str = "\n") -> None:
        print(_TAG_RE.sub("", str(msg)), end=end, flush=True)


def _sev_markup(sev: str) -> str:
    s = (sev or "info").lower()
    if s == "critical":
        return "[bold red]! [CRITICAL][/]"
    if s == "high":
        return "[bold red]! [HIGH][/]"
    if s == "medium":
        return "[yellow]! [MEDIUM][/]"
    if s == "low":
        return "[cyan]* [LOW][/]"
    return "[dim]· [INFO][/]"


def _ask(prompt: str, default: str = "", choices: list | None = None) -> str:
    if _RICH:
        return Prompt.ask("  [cyan]?[/] " + prompt, default=default or None,
                          choices=choices, show_choices=bool(choices)) or default
    suffix = (" [%s]" % "/".join(choices)) if choices else ""
    d = (" (%s)" % default) if default else ""
    while True:
        v = input("  ? %s%s%s: " % (prompt, suffix, d)).strip() or default
        if not choices or v in choices:
            return v
        print("    choose one of: %s" % ", ".join(choices))


def banner() -> None:
    art = (
        "[bold cyan]  ____ _               _   ____                      \n"
        " / ___| |__   ___  ___| |_|  _ \\ ___  ___ ___  _ __  \n"
        "| |  _| '_ \\ / _ \\/ __| __| |_) / _ \\/ __/ _ \\| '_ \\ \n"
        "| |_| | | | | (_) \\__ \\ |_|  _ <  __/ (_| (_) | | | |\n"
        " \\____|_| |_|\\___/|___/\\__|_| \\_\\___|\\___\\___/|_| |_|[/]"
    )
    sub = "[dim]AI-assisted reconnaissance · v%s · authorized use only[/]" % config.APP_VERSION
    if _RICH:
        _con.print(Panel.fit("%s\n%s" % (art, sub), border_style="cyan"))
    else:
        print("GhostRecon v%s — AI-assisted reconnaissance (authorized use only)" % config.APP_VERSION)


def wizard(args) -> list[str] | None:
    """Interactive setup. Fills args.target/mode/operator/ai; returns a scope list."""
    banner()
    _p("[dim]  Point GhostRecon at a target you are AUTHORIZED to test.[/]\n")
    target = ""
    while not target:
        target = _ask("Target (domain, URL, or IP)").strip()
    args.target = target
    host = _normalize(target)[0]

    args.mode = _ask("Mode  passive=OSINT only  full=active recon", default="passive",
                     choices=["passive", "full"])

    scope = [host]
    _p("[dim]  Add extra in-scope hosts/CIDRs (blank to finish):[/]")
    while True:
        extra = _ask("  + scope", default="").strip()
        if not extra:
            break
        scope.append(extra)

    # AI backend — show what's configured.
    default_ai = config.AI_PROVIDER if config.AI_PROVIDER in ("gemini", "groq", "ollama", "none") else "gemini"
    args.ai = _ask("AI backend", default=default_ai, choices=["gemini", "groq", "ollama", "none"])
    probe = AIBackend(args.ai)
    if args.ai != "none" and not probe.is_available():
        _p("[yellow]  note: %s has no key/endpoint configured — add it to .env, or the run uses the deterministic assessment.[/]" % args.ai)

    args.operator = _ask("Operator tag", default="operator")
    if args.mode == "full":
        args.no_auto_install = not (_ask("Auto-install missing tools?", default="y", choices=["y", "n"]) == "y")
    _p("")
    return scope


def _normalize(target: str) -> tuple[str, str]:
    """Return (host, base_url). Defaults to https when no scheme is given."""
    t = target.strip()
    if "://" not in t:
        t = "https://" + t
    parsed = urlparse(t)
    host = parsed.hostname or ""
    port = (":%d" % parsed.port) if parsed.port else ""
    base = "%s://%s%s%s" % (parsed.scheme, host, port, parsed.path or "")
    return host, base.rstrip("/") if not parsed.path else base


def _load_scope(args, host: str) -> list[str]:
    scope: list[str] = list(args.scope or [])
    if args.scope_file:
        p = Path(args.scope_file)
        if p.is_file():
            for line in p.read_text(encoding="utf-8").splitlines():
                line = line.strip()
                if line and not line.startswith("#"):
                    scope.append(line)
    elif Path("scope.txt").is_file():
        for line in Path("scope.txt").read_text(encoding="utf-8").splitlines():
            line = line.strip()
            if line and not line.startswith("#"):
                scope.append(line)
    if not scope:
        scope = [host]  # default: the target itself is the scope
    return scope


def main() -> int:
    ap = argparse.ArgumentParser(prog="ghostrecon", description="AI-assisted website reconnaissance (authorized use only).")
    ap.add_argument("target", nargs="?", help="domain, URL, or IP to assess")
    ap.add_argument("--target", dest="target_opt", help="alternative to the positional target")
    ap.add_argument("--mode", choices=["passive", "full"], default="passive",
                    help="passive = OSINT only (default); full = active recon with no throttle")
    ap.add_argument("--scope", action="append", metavar="HOST/CIDR",
                    help="authorized scope entry (repeatable). Subdomains auto-included.")
    ap.add_argument("--scope-file", help="file of scope entries (default: ./scope.txt if present)")
    ap.add_argument("--operator", default="operator", help="operator tag recorded in the report")
    ap.add_argument("--ai", choices=["gemini", "groq", "ollama", "none"],
                    help="AI backend (default from config: %s)" % config.AI_PROVIDER)
    ap.add_argument("--out", default="results", help="output directory (default: results/)")
    ap.add_argument("--headless", action="store_true", help="non-interactive (requires --i-am-authorized + --operator)")
    ap.add_argument("--interactive", "-i", action="store_true", help="force the interactive wizard even if a target is given")
    ap.add_argument("--i-am-authorized", dest="authorized", action="store_true",
                    help="affirm authorization + accept liability (required in --headless)")
    ap.add_argument("--allow-private", action="store_true",
                    help="permit private/reserved IP targets (authorized internal testing only)")
    ap.add_argument("--auto-install", dest="auto_install", action="store_true",
                    help="auto-install missing active tools (default ON in --mode full)")
    ap.add_argument("--no-auto-install", dest="no_auto_install", action="store_true",
                    help="never install tools; only use what is already present")
    ap.add_argument("--tools", help="comma-separated active tools to force (overrides the AI plan), e.g. httpx,nmap")
    ap.add_argument("--diff", metavar="FILE|latest",
                    help="compare findings against a previous JSON report (or 'latest' in --out)")
    ap.add_argument("-q", "--quiet", action="store_true",
                    help="suppress per-step live progress lines (show phase summaries only)")
    ap.add_argument("--version", action="version", version="%s %s" % (config.APP_NAME, config.APP_VERSION))
    args = ap.parse_args()

    target = args.target or args.target_opt
    wiz_scope = None
    if (not target or args.interactive) and not args.headless:
        wiz_scope = wizard(args)
        target = args.target
    elif not target:
        ap.error("a target is required in --headless mode (positional or --target)")

    host, base_url = _normalize(target)
    if not host:
        _p("[bold red]Could not parse a host from the target.[/]")
        return 2

    scope = wiz_scope if wiz_scope is not None else _load_scope(args, host)

    # ── 1. Liability / authorization gate (cannot be skipped) ──────────────
    try:
        consent = require_consent(
            operator=args.operator, targets=scope, mode=args.mode,
            headless=args.headless, authorized_flag=args.authorized,
        )
    except ConsentError as e:
        _p("[bold red]Authorization refused:[/] %s" % e)
        return 3

    # ── 2. Scope + SSRF guard ──────────────────────────────────────────────
    enforcer = ScopeEnforcer(scope, allow_private=args.allow_private)
    try:
        enforcer.check_target(host)
        ips = enforcer.check_resolved(host)
    except ScopeViolation as e:
        _p("[bold red]Scope/SSRF check failed:[/] %s" % e)
        return 4

    provider = args.ai or config.AI_PROVIDER
    ai = AIBackend(provider)
    if provider == "none":
        ai_state = "disabled"
    elif ai.is_available():
        ai_state = ai.describe()
    else:
        ai_state = "unavailable (%s)" % (ai.last_error or "no key — add GOOGLE_API_KEY to .env")

    _p("[bold cyan]GhostRecon[/] v%s" % config.APP_VERSION)
    _p("  target    : %s  (%s)" % (base_url, ", ".join(ips) if ips else "unresolved"))
    _p("  scope     : %s" % ", ".join(scope))
    _p("  mode      : %s" % args.mode)
    _p("  ai        : %s" % ai_state)
    _p("  operator  : %s  [dim]%s[/]" % (_esc(consent.operator), _esc("[consent %s]" % consent.fingerprint)))

    store = FindingStore()
    scan_t0 = time.monotonic()

    def _on_passive(ev: dict) -> None:
        kind = ev.get("event")
        if kind == "start":
            label = str(ev.get("label", ""))
            dots = "." * max(2, 36 - len(label))
            _p("  [dim][%2d/%2d][/] %s [dim]%s[/] " % (ev["idx"], ev["total"], _esc(label), dots), end="")
        elif kind == "done":
            added = int(ev.get("added", 0))
            add_txt = ("[green]+%d[/]" % added) if added else "[dim]+0[/]"
            _p("%s  [dim](%s, %.1fs)[/]" % (_esc(ev.get("summary", "")), add_txt, ev.get("elapsed", 0.0)))
            for f in ev.get("notable") or []:
                _p("          %s %s — %s" % (_sev_markup(f.severity), _esc(f.title), _esc(f.detail[:110])))

    def _on_active(ev: dict) -> None:
        kind = ev.get("event")
        if kind == "start":
            _p("  [bold cyan][%d/%d] %s[/] [dim]— %s[/]" % (
                ev["idx"], ev["total"], _esc(ev["step"]), _esc(ev.get("desc", "")),
            ))
        elif kind == "live":
            _p("        [dim]+ %s[/]" % _esc(ev.get("text", "")))
        elif kind == "alert":
            _p("        %s %s" % (_sev_markup(ev.get("severity", "info")), _esc(ev.get("text", ""))))
        elif kind == "tick":
            detail = ev.get("detail", "")
            extra = (", " + _esc(detail)) if detail else ""
            _p("        [dim]... %s still running (%ds elapsed%s)[/]" % (
                _esc(ev["step"]), int(ev.get("elapsed", 0)), extra,
            ))
        elif kind == "done":
            if ev.get("skipped"):
                _p("        [yellow]skipped[/] — %s" % _esc(ev["skipped"]))
            elif ev.get("error"):
                _p("        [yellow]%s[/] [dim](%.1fs)[/]" % (_esc(ev.get("summary", "")), ev.get("elapsed", 0.0)))
            else:
                status_lbl = "[yellow]timed out (partial)[/]" if ev.get("timed_out") else "[green]done[/]"
                added = int(ev.get("added", 0))
                add_s = "+%d finding%s" % (added, "" if added == 1 else "s")
                _p("        %s in %.1fs — %s [dim](%s)[/]" % (
                    status_lbl, ev.get("elapsed", 0.0), _esc(ev.get("summary", "")), add_s,
                ))

    # ── 3. Passive baseline ────────────────────────────────────────────────
    _p("[cyan]>> passive recon[/] [dim](12 checks)[/]")
    t_pass = time.monotonic()
    baseline = passive.run_passive(
        host, base_url, store, enforcer=enforcer, ips=ips,
        progress=None if args.quiet else _on_passive,
    )
    _p("  passive complete: [bold]%d[/] finding(s) in %.1fs" % (len(store), time.monotonic() - t_pass))

    meta: dict = {"mode": args.mode, "resolved": ips, "ai_backend": ai_state, "plan": [], "plan_reason": ""}

    # ── 4. (full) adaptive plan + active recon ─────────────────────────────
    if args.mode == "full":
        auto_install = args.auto_install or not args.no_auto_install
        installer.ensure_path()  # surface any already-installed go tools
        # With auto-install, the AI may plan from the full catalog and we install
        # what's missing. Without it, the AI may only pick what's already present.
        catalog = installer.installable() if auto_install else [t for t in active.ACTIVE_TOOLS if tools.have(t)]
        meta["auto_install"] = auto_install
        if not catalog:
            _p("[yellow]  full mode: no active tools available and auto-install off — skipping.[/]")
        else:
            if args.tools:
                steps = [t.strip().lower() for t in args.tools.split(",") if t.strip().lower() in catalog]
                reason = "operator-forced via --tools"
            else:
                if not args.quiet:
                    _p("[cyan]>> planning active recon...[/]")
                steps, reason = planner.plan(host, baseline, store, catalog, ai if provider != "none" else None)
            meta["plan"], meta["plan_reason"] = steps, reason
            _p("[cyan]>> active plan:[/] %s  [dim](%s)[/]" % (", ".join(steps) or "none", _esc(reason)))
            if auto_install and steps:
                missing = [t for t in steps if not tools.have(t)]
                if missing:
                    _p("[cyan]>> installing missing tools:[/] %s" % ", ".join(missing))
                meta["tool_install"] = installer.ensure(steps, True, log=lambda m: _p("  [dim]%s[/]" % _esc(m)))
            runnable = [t for t in steps if tools.have(t)]
            skipped = [t for t in steps if t not in runnable]
            if skipped:
                _p("[yellow]  unavailable (skipped): %s[/]" % ", ".join(skipped))
            if runnable:
                _p("[cyan]>> active recon[/] [dim](%d tool%s)[/]" % (
                    len(runnable), "" if len(runnable) == 1 else "s",
                ))
                t_act = time.monotonic()
                subs = baseline.get("subdomains") or []
                active.run_active(
                    host, base_url, enforcer, store, runnable,
                    subdomains=subs, progress=None if args.quiet else _on_active,
                )
                _p("  active complete: [bold]%d[/] total finding(s) in %.1fs" % (
                    len(store), time.monotonic() - t_act,
                ))
            meta["tool_inventory"] = active.tool_inventory()

    # ── 5. AI assessment (citations enforced) ──────────────────────────────
    _p("[cyan]>> assessment...[/]")
    t_ass = time.monotonic()
    assessment = assessor.assess(base_url, store, ai if provider != "none" else None)
    _p("  overall risk : [bold]%s[/]  (issues: %d, dropped-uncited: %d, %.1fs)" % (
        assessment.get("overall_risk", "info").upper(), len(assessment.get("issues", [])),
        assessment.get("dropped_uncited_issues", 0), time.monotonic() - t_ass))

    # ── 6. Optional diff + Report ──────────────────────────────────────────
    out_dir = Path(args.out)
    diff_data = None
    if args.diff:
        prev_path = diff.resolve_previous(args.diff, base_url, out_dir)
        if prev_path is None:
            _p("[yellow]  diff: no previous report matched '%s' — skipping diff.[/]" % _esc(args.diff))
        else:
            prev_rep = diff.load_report(prev_path)
            if prev_rep is None:
                _p("[yellow]  diff: could not parse '%s' — skipping diff.[/]" % _esc(prev_path))
            else:
                diff_data = diff.compute_diff(
                    store.to_list(), assessment.get("overall_risk", "info"),
                    prev_rep, prev_label=prev_path.name,
                )
                _p("[cyan]>> diff vs %s:[/] +%d new, -%d resolved, ~%d changed" % (
                    _esc(prev_path.name), len(diff_data["added"]),
                    len(diff_data["removed"]), len(diff_data["changed"]),
                ))

    rep = report.build(base_url, store, assessment, consent, meta, diff_data=diff_data)
    paths = report.write_all(rep, out_dir, store)
    _p("[bold green][OK] report written[/] [dim](%d findings, %.1fs total)[/]:" % (
        len(store), time.monotonic() - scan_t0,
    ))
    for kind, p in paths.items():
        _p("    %-4s %s" % (kind, p))
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except KeyboardInterrupt:
        print("\n[!] interrupted")
        sys.exit(130)
