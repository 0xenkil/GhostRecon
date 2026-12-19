"""
GhostRecon — differential recon / attack-surface drift engine.

Compares a current scan against a prior GhostRecon JSON report (either an
explicit file path or `latest`, which picks the newest matching JSON in the
output directory). Findings are matched by semantic key (category, title, target)
rather than sequential F-xxx IDs so shifts in ordering never create false diffs.
"""
from __future__ import annotations

import json
from pathlib import Path


def resolve_previous(diff_arg: str, target_url: str, out_dir: Path) -> Path | None:
    """Resolve `--diff <path|latest>` to an existing JSON report path, or None."""
    if not diff_arg:
        return None
    if diff_arg.strip().lower() != "latest":
        p = Path(diff_arg)
        return p if p.is_file() else None
    if not out_dir.is_dir():
        return None
    safe_prefix = target_url.replace("://", "_").replace("/", "_").replace(":", "_") + "_"
    candidates = sorted(
        (p for p in out_dir.glob("*.json") if p.name.startswith(safe_prefix)),
        key=lambda p: p.stat().st_mtime,
        reverse=True,
    )
    return candidates[0] if candidates else None


def load_report(path: Path) -> dict | None:
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
        return data if isinstance(data, dict) and "findings" in data else None
    except (OSError, json.JSONDecodeError):
        return None


def compute_diff(current_findings: list[dict], current_risk: str, prev_report: dict, prev_label: str = "") -> dict:
    """Compare current findings list against a previous GhostRecon report dict."""
    prev_findings = prev_report.get("findings") or []
    prev_risk = (prev_report.get("assessment") or {}).get("overall_risk", "info")
    prev_ts = prev_report.get("generated", "")

    def _key(f: dict) -> tuple[str, str, str]:
        return (
            str(f.get("category", "")),
            str(f.get("title", "")),
            str(f.get("target", "")),
        )

    cur_map = {_key(f): f for f in current_findings}
    prev_map = {_key(f): f for f in prev_findings}

    added: list[dict] = []
    removed: list[dict] = []
    changed: list[dict] = []

    for k, cf in cur_map.items():
        if k not in prev_map:
            added.append({
                "id": cf.get("id"),
                "severity": cf.get("severity", "info"),
                "category": cf.get("category", ""),
                "title": cf.get("title", ""),
                "target": cf.get("target", ""),
                "detail": cf.get("detail", ""),
            })
        else:
            pf = prev_map[k]
            if cf.get("severity") != pf.get("severity") or cf.get("detail") != pf.get("detail"):
                changed.append({
                    "id": cf.get("id"),
                    "category": cf.get("category", ""),
                    "title": cf.get("title", ""),
                    "target": cf.get("target", ""),
                    "prev_severity": pf.get("severity", "info"),
                    "curr_severity": cf.get("severity", "info"),
                    "prev_detail": str(pf.get("detail", ""))[:180],
                    "curr_detail": str(cf.get("detail", ""))[:180],
                })

    for k, pf in prev_map.items():
        if k not in cur_map:
            removed.append({
                "severity": pf.get("severity", "info"),
                "category": pf.get("category", ""),
                "title": pf.get("title", ""),
                "target": pf.get("target", ""),
                "detail": pf.get("detail", ""),
            })

    cur_subs = _extract_set(current_findings, "subdomains", "subdomains")
    prev_subs = _extract_set(prev_findings, "subdomains", "subdomains")
    cur_ports = _extract_ports(current_findings)
    prev_ports = _extract_ports(prev_findings)

    return {
        "baseline_file": prev_label,
        "baseline_generated": prev_ts,
        "prev_risk": prev_risk,
        "curr_risk": current_risk,
        "added": added,
        "removed": removed,
        "changed": changed,
        "new_subdomains": sorted(cur_subs - prev_subs),
        "removed_subdomains": sorted(prev_subs - cur_subs),
        "new_ports": sorted(cur_ports - prev_ports),
        "closed_ports": sorted(prev_ports - cur_ports),
    }


def _extract_set(findings: list[dict], category: str, data_key: str) -> set[str]:
    out: set[str] = set()
    for f in findings:
        if f.get("category") == category:
            vals = (f.get("data") or {}).get(data_key) or []
            if isinstance(vals, list):
                out.update(str(x).lower() for x in vals if x)
    return out


def _extract_ports(findings: list[dict]) -> set[int]:
    ports: set[int] = set()
    for f in findings:
        cat = f.get("category")
        data = f.get("data") or {}
        if cat == "ports" and isinstance(data.get("port"), int):
            ports.add(data["port"])
        elif cat == "shodan" and isinstance(data.get("ports"), list):
            for p in data["ports"]:
                if isinstance(p, int):
                    ports.add(p)
    return ports
