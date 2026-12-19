"""
GhostRecon — external tool runner (Linux-native).

Thin, safe wrapper around CLI recon tools. Never uses shell=True; commands are
argv lists. Missing tools are reported, not fatal — the scan degrades to what is
installed. A light "grounding" check records each tool's presence and version so
the AI planner only ever proposes tools that actually exist on this host.
"""
from __future__ import annotations

import shutil
import subprocess
from dataclasses import dataclass

from config import TOOL_TIMEOUT


@dataclass
class ToolResult:
    tool: str
    argv: list[str]
    returncode: int
    stdout: str
    stderr: str
    ran: bool          # False if the binary was missing / blocked
    timed_out: bool = False
    note: str = ""


def have(tool: str) -> bool:
    return shutil.which(tool) is not None


def available(tools: list[str]) -> dict[str, bool]:
    return {t: have(t) for t in tools}


def run(argv: list[str], timeout: int | None = None, input_text: str | None = None) -> ToolResult:
    """Run an argv list. Returns a ToolResult; never raises on tool failure."""
    tool = argv[0] if argv else ""
    if not tool or not have(tool):
        return ToolResult(tool, argv, 127, "", "", ran=False, note="binary not found in PATH")
    try:
        proc = subprocess.run(
            argv,
            capture_output=True,
            text=True,
            timeout=timeout or TOOL_TIMEOUT,
            input=input_text,
            check=False,
        )
        return ToolResult(
            tool=tool, argv=argv, returncode=proc.returncode,
            stdout=proc.stdout or "", stderr=proc.stderr or "", ran=True,
        )
    except subprocess.TimeoutExpired as e:
        partial = ""
        if e.stdout:
            partial = e.stdout.decode("utf-8", "replace") if isinstance(e.stdout, bytes) else e.stdout
        return ToolResult(
            tool=tool, argv=argv, returncode=124, stdout=partial, stderr="",
            ran=True, timed_out=True, note="timed out after %ss" % (timeout or TOOL_TIMEOUT),
        )
    except (OSError, ValueError) as e:
        return ToolResult(tool, argv, 1, "", str(e), ran=True, note="exec error: %s" % e)


def version_of(tool: str) -> str:
    """Best-effort version string for the grounding record."""
    if not have(tool):
        return "not installed"
    for flag in ("-version", "--version", "-V", "version"):
        res = run([tool, flag], timeout=15)
        if res.ran and (res.stdout or res.stderr):
            line = (res.stdout or res.stderr).strip().splitlines()
            if line:
                return line[0][:120]
    return "installed (version unknown)"
