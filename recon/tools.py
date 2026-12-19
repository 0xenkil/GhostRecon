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
import threading
import time
from dataclasses import dataclass
from typing import Callable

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


def run(
    argv: list[str],
    timeout: int | None = None,
    input_text: str | None = None,
    on_line: Callable[[str], None] | None = None,
    on_tick: Callable[[float], None] | None = None,
    tick_interval: float = 12.0,
) -> ToolResult:
    """Run an argv list. Returns a ToolResult; never raises on tool failure.

    When `on_line` or `on_tick` is supplied, stdout is streamed line-by-line in
    real time and `on_tick(elapsed_seconds)` fires periodically during quiet
    stretches so slow tools (nmap, nuclei, katana, ffuf) never appear frozen.
    """
    tool = argv[0] if argv else ""
    if not tool or not have(tool):
        return ToolResult(tool, argv, 127, "", "", ran=False, note="binary not found in PATH")
    limit = timeout or TOOL_TIMEOUT

    if on_line is None and on_tick is None:
        try:
            proc = subprocess.run(
                argv,
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=limit,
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
                ran=True, timed_out=True, note="timed out after %ss" % limit,
            )
        except (OSError, ValueError) as e:
            return ToolResult(tool, argv, 1, "", str(e), ran=True, note="exec error: %s" % e)

    # Streaming mode with real-time line callbacks + periodic heartbeat ticks.
    try:
        proc = subprocess.Popen(
            argv,
            stdin=subprocess.PIPE if input_text is not None else subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            encoding="utf-8",
            errors="replace",
            bufsize=1,
        )
    except (OSError, ValueError) as e:
        return ToolResult(tool, argv, 1, "", str(e), ran=True, note="exec error: %s" % e)

    stdout_lines: list[str] = []
    stderr_chunks: list[str] = []
    last_activity = [time.monotonic()]

    if input_text is not None and proc.stdin is not None:
        def _feed_stdin() -> None:
            try:
                assert proc.stdin is not None
                proc.stdin.write(input_text)
            except (BrokenPipeError, OSError, ValueError):
                pass
            finally:
                try:
                    if proc.stdin is not None:
                        proc.stdin.close()
                except OSError:
                    pass

        threading.Thread(target=_feed_stdin, daemon=True).start()

    def _read_stdout() -> None:
        if proc.stdout is None:
            return
        try:
            for line in iter(proc.stdout.readline, ""):
                stdout_lines.append(line)
                last_activity[0] = time.monotonic()
                if on_line is not None:
                    try:
                        on_line(line.rstrip("\r\n"))
                    except Exception:
                        pass
        except (OSError, ValueError):
            pass

    def _read_stderr() -> None:
        if proc.stderr is None:
            return
        try:
            data = proc.stderr.read()
            if data:
                stderr_chunks.append(data)
        except (OSError, ValueError):
            pass

    t_out = threading.Thread(target=_read_stdout, daemon=True)
    t_err = threading.Thread(target=_read_stderr, daemon=True)
    t_out.start()
    t_err.start()

    t0 = time.monotonic()
    deadline = t0 + limit
    last_tick = t0
    poll_slice = min(0.4, max(0.04, tick_interval * 0.5))
    try:
        while True:
            now = time.monotonic()
            remaining = deadline - now
            if remaining <= 0:
                try:
                    proc.kill()
                    proc.wait(timeout=1.0)
                except (OSError, subprocess.TimeoutExpired):
                    pass
                t_out.join(timeout=2.0)
                t_err.join(timeout=2.0)
                return ToolResult(
                    tool=tool, argv=argv, returncode=124,
                    stdout="".join(stdout_lines), stderr="".join(stderr_chunks),
                    ran=True, timed_out=True, note="timed out after %ss" % limit,
                )
            try:
                proc.wait(timeout=min(poll_slice, remaining))
                break
            except subprocess.TimeoutExpired:
                now = time.monotonic()
                if (
                    on_tick is not None
                    and (now - last_tick) >= tick_interval
                    and (now - last_activity[0]) >= tick_interval * 0.75
                ):
                    last_tick = now
                    try:
                        on_tick(now - t0)
                    except Exception:
                        pass

        t_out.join(timeout=2.0)
        t_err.join(timeout=2.0)
        return ToolResult(
            tool=tool, argv=argv, returncode=proc.returncode or 0,
            stdout="".join(stdout_lines), stderr="".join(stderr_chunks), ran=True,
        )
    finally:
        for pipe in (proc.stdout, proc.stderr, proc.stdin):
            if pipe is not None:
                try:
                    pipe.close()
                except OSError:
                    pass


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
