"""
GhostRecon — liability / authorization gate.

This gate CANNOT be bypassed, even in --headless mode. Unlike many tools that
skip the legal check when run non-interactively, GhostRecon requires an explicit
authorization signal every run and records it in the report. The operator — the
person running the tool — accepts full liability for the scan.

Design rule: recon still touches someone else's systems. Passive OSINT is low
impact, but --mode full sends active probes. The gate makes the operator affirm
authorization before a single packet leaves.
"""
from __future__ import annotations

import hashlib
import sys
from dataclasses import dataclass, field, asdict
from datetime import datetime, timezone
from typing import Optional

LIABILITY_TEXT = """\
╔══════════════════════════════════════════════════════════════════════════╗
║                     GhostRecon — AUTHORIZATION REQUIRED                    ║
╠══════════════════════════════════════════════════════════════════════════╣
║  GhostRecon performs reconnaissance against the target(s) you specify.     ║
║  In --mode full it sends ACTIVE probes (port scans, directory brute-force, ║
║  templated vulnerability checks) to the target.                            ║
║                                                                            ║
║  Scanning or probing a system you do not own or lack WRITTEN permission to ║
║  test is illegal in most jurisdictions (e.g. the US CFAA, the UK Computer  ║
║  Misuse Act, and equivalents).                                             ║
║                                                                            ║
║  By continuing you confirm, as THE OPERATOR, that:                         ║
║    1. You are authorized to test every target in scope.                    ║
║    2. You accept FULL and SOLE liability for this scan and its effects.    ║
║    3. The authors of GhostRecon accept NO liability for your use of it.    ║
╚══════════════════════════════════════════════════════════════════════════╝
"""

_ACCEPT_PHRASE = "I ACCEPT"


@dataclass
class ConsentRecord:
    """Persisted proof that the operator accepted liability for this run."""
    operator: str
    targets: list[str]
    mode: str
    accepted: bool
    method: str          # "interactive" | "flag"
    timestamp: str
    fingerprint: str = field(default="")

    def __post_init__(self) -> None:
        if not self.fingerprint:
            raw = f"{self.operator}|{','.join(self.targets)}|{self.mode}|{self.timestamp}"
            self.fingerprint = hashlib.sha256(raw.encode("utf-8")).hexdigest()[:16]

    def to_dict(self) -> dict:
        return asdict(self)


class ConsentError(Exception):
    """Raised when authorization is not granted. The scan must not run."""


def require_consent(
    operator: str,
    targets: list[str],
    mode: str,
    headless: bool,
    authorized_flag: bool,
    stream=None,
) -> ConsentRecord:
    """
    Enforce the liability gate. Returns a ConsentRecord on acceptance.

    - Interactive: prints the notice and requires the operator to type the
      acceptance phrase. No default-yes; an empty answer is a refusal.
    - Headless: requires BOTH --i-am-authorized AND a real --operator tag.
      Headless with neither (or operator left as the placeholder) is refused.

    Raises ConsentError on refusal — the caller must abort.
    """
    out = stream or sys.stdout
    now = datetime.now(timezone.utc).isoformat()

    if not targets:
        raise ConsentError("No targets supplied; nothing to authorize.")

    if headless:
        if not authorized_flag:
            raise ConsentError(
                "Headless run refused: pass --i-am-authorized to affirm you are "
                "authorized to test the target(s) and accept liability."
            )
        if not operator or operator.lower() in ("", "operator", "unknown", "anon", "anonymous"):
            raise ConsentError(
                "Headless run refused: pass a real --operator <name> so the "
                "liability acceptance is attributable in the report."
            )
        return ConsentRecord(
            operator=operator, targets=list(targets), mode=mode,
            accepted=True, method="flag", timestamp=now,
        )

    # Interactive path.
    out.write(LIABILITY_TEXT)
    out.write("\n  Targets in scope: " + ", ".join(targets) + "\n")
    out.write("  Mode            : " + mode + "\n\n")
    out.flush()
    try:
        typed = input(f'  Type "{_ACCEPT_PHRASE}" to accept liability and continue: ').strip()
    except (EOFError, KeyboardInterrupt):
        raise ConsentError("Authorization aborted by operator.")

    if typed != _ACCEPT_PHRASE:
        raise ConsentError("Authorization not granted (acceptance phrase not entered).")

    if not operator or operator.lower() in ("operator", ""):
        try:
            operator = input("  Operator identification tag: ").strip() or "operator"
        except (EOFError, KeyboardInterrupt):
            raise ConsentError("Authorization aborted by operator.")

    return ConsentRecord(
        operator=operator, targets=list(targets), mode=mode,
        accepted=True, method="interactive", timestamp=now,
    )
