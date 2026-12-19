"""
GhostRecon — findings model.

Recon produces FACTS, each with a stable ID (F-001, F-002, ...). The AI layer
later references these IDs when it writes the assessment; any AI claim that does
not cite a real finding ID is dropped. This is the anti-hallucination spine:
the scanners find things, the AI only explains what was found.
"""
from __future__ import annotations

from dataclasses import dataclass, field, asdict
from datetime import datetime, timezone
from typing import Any

# Severity is a factual observation severity, not a verdict. The AI assessment
# assigns overall risk. "info" dominates recon output by design.
SEVERITIES = ("info", "low", "medium", "high", "critical")
_SEV_ORDER = {s: i for i, s in enumerate(SEVERITIES)}


@dataclass
class Finding:
    id: str
    category: str          # e.g. "dns", "tls", "http-headers", "subdomains"
    title: str
    target: str
    detail: str
    severity: str = "info"
    source: str = "passive"  # tool/module that produced it
    data: dict[str, Any] = field(default_factory=dict)
    timestamp: str = field(default_factory=lambda: datetime.now(timezone.utc).isoformat())

    def to_dict(self) -> dict:
        return asdict(self)


class FindingStore:
    def __init__(self) -> None:
        self._items: list[Finding] = []
        self._seq = 0

    def add(
        self,
        category: str,
        title: str,
        target: str,
        detail: str,
        severity: str = "info",
        source: str = "passive",
        data: dict | None = None,
    ) -> Finding:
        self._seq += 1
        sev = severity if severity in SEVERITIES else "info"
        f = Finding(
            id="F-%03d" % self._seq,
            category=category,
            title=title,
            target=target,
            detail=detail,
            severity=sev,
            source=source,
            data=data or {},
        )
        self._items.append(f)
        return f

    def all(self) -> list[Finding]:
        return list(self._items)

    def ids(self) -> set[str]:
        return {f.id for f in self._items}

    def by_severity(self) -> list[Finding]:
        return sorted(self._items, key=lambda f: _SEV_ORDER.get(f.severity, 0), reverse=True)

    def categories(self) -> list[str]:
        seen: list[str] = []
        for f in self._items:
            if f.category not in seen:
                seen.append(f.category)
        return seen

    def to_list(self) -> list[dict]:
        return [f.to_dict() for f in self._items]

    def __len__(self) -> int:
        return len(self._items)
