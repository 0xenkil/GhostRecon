"""
GhostRecon — intelligent tool installer.

Part of what makes GhostRecon "smart": the AI planner picks the best tools for a
target, and this module makes sure those tools actually exist — detecting the
package manager and installing anything missing on demand (apt for system
packages, `go install` for the ProjectDiscovery/Go toolchain, bootstrapping Go
itself via snap/apt/official tarball if it is absent).

Auto-install only runs in --mode full and only when enabled (default on in full
mode; disable with --no-auto-install). It never installs anything in passive
mode. System installs use `sudo -n` (passwordless) and degrade gracefully — a
tool that cannot be installed is skipped and reported, never fatal.
"""
from __future__ import annotations

import os
import re
import shutil
import subprocess
import threading
import time

from recon import tools

try:
    import fcntl  # Linux: used for a cross-process install lock
    _HAVE_FCNTL = True
except ImportError:
    _HAVE_FCNTL = False

INSTALL_TIMEOUT = 900  # go/apt installs can be slow on first run

# Cross-process lock: a scan must never start a 2nd `go install` while another
# install is already running. Two Go compilers on a small box exhaust RAM, swap-
# thrash, and make the host unresponsive (even sshd can't answer). One at a time.
_LOCK_PATH = os.path.join(os.path.expanduser("~"), ".ghostrecon_install.lock")
_lock_fh = None


def _acquire_lock() -> bool:
    global _lock_fh
    if not _HAVE_FCNTL:
        return True
    try:
        _lock_fh = open(_LOCK_PATH, "w")
        fcntl.flock(_lock_fh, fcntl.LOCK_EX | fcntl.LOCK_NB)
        return True
    except OSError:
        if _lock_fh:
            _lock_fh.close()
            _lock_fh = None
        return False


def _release_lock() -> None:
    global _lock_fh
    if _lock_fh is not None:
        try:
            fcntl.flock(_lock_fh, fcntl.LOCK_UN)
            _lock_fh.close()
        except OSError:
            pass
        _lock_fh = None

# tool -> `go install` module path
GO_TOOLS = {
    "subfinder": "github.com/projectdiscovery/subfinder/v2/cmd/subfinder@latest",
    "httpx": "github.com/projectdiscovery/httpx/cmd/httpx@latest",
    "katana": "github.com/projectdiscovery/katana/cmd/katana@latest",
    "nuclei": "github.com/projectdiscovery/nuclei/v3/cmd/nuclei@latest",
    "gau": "github.com/lc/gau/v2/cmd/gau@latest",
    "ffuf": "github.com/ffuf/ffuf/v2@latest",
}
# tool -> package name per package manager
APT_TOOLS = {"nmap": "nmap"}


def installable() -> list[str]:
    """All tools GhostRecon knows how to install."""
    return sorted(set(APT_TOOLS) | set(GO_TOOLS))


def _gobin() -> str:
    return os.environ.get("GOBIN") or os.path.join(os.path.expanduser("~"), "go", "bin")


def ensure_path() -> None:
    """Make freshly-installed binaries visible to shutil.which in THIS process."""
    parts = os.environ.get("PATH", "").split(os.pathsep)
    for p in (_gobin(), "/usr/local/go/bin", "/snap/bin", "/usr/local/bin"):
        if os.path.isdir(p) and p not in parts:
            os.environ["PATH"] = p + os.pathsep + os.environ["PATH"]
            parts.insert(0, p)


def _env() -> dict:
    env = dict(os.environ)
    env.setdefault("HOME", os.path.expanduser("~"))
    env["GO111MODULE"] = "on"
    # Let a slightly-old Go auto-fetch the newer toolchain a tool requires.
    env["GOTOOLCHAIN"] = "auto"
    env["GOBIN"] = _gobin()
    # Cap build parallelism so the Go compiler's peak RAM stays low on tiny VPS
    # boxes (1 vCPU / 1 GB). Without this, parallel package compiles OOM-thrash
    # the host. Slower builds, but the box stays responsive.
    env.setdefault("GOFLAGS", "-p=1")
    env.setdefault("GOMAXPROCS", "1")
    return env


def _run(argv: list[str], timeout: int = INSTALL_TIMEOUT, log=None, label: str = ""):
    if log is None:
        try:
            p = subprocess.run(argv, capture_output=True, text=True, timeout=timeout,
                               env=_env(), check=False)
            return p.returncode, (p.stdout or ""), (p.stderr or "")
        except subprocess.TimeoutExpired:
            return 124, "", "timed out after %ss" % timeout
        except (OSError, ValueError) as e:
            return 1, "", str(e)

    try:
        p = subprocess.Popen(
            argv, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
            text=True, encoding="utf-8", errors="replace", env=_env(),
        )
    except (OSError, ValueError) as e:
        return 1, "", str(e)

    out_buf: list[str] = []
    err_buf: list[str] = []

    def _drain(pipe, sink: list[str]) -> None:
        if pipe is None:
            return
        try:
            data = pipe.read()
            if data:
                sink.append(data)
        except (OSError, ValueError):
            pass

    t1 = threading.Thread(target=_drain, args=(p.stdout, out_buf), daemon=True)
    t2 = threading.Thread(target=_drain, args=(p.stderr, err_buf), daemon=True)
    t1.start()
    t2.start()

    t0 = time.monotonic()
    deadline = t0 + timeout
    last_note = t0
    tag = label or (argv[0] if argv else "install")
    try:
        while True:
            now = time.monotonic()
            rem = deadline - now
            if rem <= 0:
                try:
                    p.kill()
                    p.wait(timeout=1.0)
                except (OSError, subprocess.TimeoutExpired):
                    pass
                t1.join(timeout=2.0)
                t2.join(timeout=2.0)
                return 124, "".join(out_buf), "timed out after %ss" % timeout
            try:
                p.wait(timeout=min(0.5, rem))
                break
            except subprocess.TimeoutExpired:
                now = time.monotonic()
                if now - last_note >= 15.0:
                    last_note = now
                    try:
                        log("[installer] still working on %s (%ds elapsed)..." % (tag, int(now - t0)))
                    except Exception:
                        pass

        t1.join(timeout=2.0)
        t2.join(timeout=2.0)
        return p.returncode or 0, "".join(out_buf), "".join(err_buf)
    finally:
        for pipe in (p.stdout, p.stderr):
            if pipe is not None:
                try:
                    pipe.close()
                except OSError:
                    pass


def _sudo() -> list[str]:
    if os.geteuid() == 0 if hasattr(os, "geteuid") else False:
        return []
    if shutil.which("sudo"):
        return ["sudo", "-n"]
    return []


def _have_sudo() -> bool:
    if hasattr(os, "geteuid") and os.geteuid() == 0:
        return True
    if not shutil.which("sudo"):
        return False
    rc, _, _ = _run(["sudo", "-n", "true"], timeout=15)
    return rc == 0


# ── Go bootstrap ──────────────────────────────────────────────────────────
def _go_version_ok() -> bool:
    ensure_path()
    if not tools.have("go"):
        return False
    rc, out, _ = _run(["go", "version"], timeout=20)
    if rc != 0:
        return False
    m = re.search(r"go(\d+)\.(\d+)", out)
    if not m:
        return False
    major, minor = int(m.group(1)), int(m.group(2))
    return (major, minor) >= (1, 21)  # nuclei v3 etc. want >= 1.21; GOTOOLCHAIN covers the rest


def ensure_go(log) -> bool:
    if _go_version_ok():
        return True
    log("[installer] Go missing/old — bootstrapping...")
    # 1) snap gives a recent Go cleanly.
    if shutil.which("snap") and _have_sudo():
        rc, _, err = _run(_sudo() + ["snap", "install", "go", "--classic"], log=log, label="snap go")
        ensure_path()
        if _go_version_ok():
            log("[installer] installed Go via snap")
            return True
        log("[installer] snap go failed: %s" % err.strip()[:160])
    # 2) apt golang-go (may be older; GOTOOLCHAIN=auto helps).
    if shutil.which("apt-get") and _have_sudo():
        _run(_sudo() + ["apt-get", "update", "-y"], timeout=300, log=log, label="apt-get update")
        rc, _, err = _run(_sudo() + ["apt-get", "install", "-y", "golang-go"], log=log, label="golang-go")
        ensure_path()
        if tools.have("go"):
            log("[installer] installed Go via apt (golang-go)")
            return True
        log("[installer] apt golang-go failed: %s" % err.strip()[:160])
    log("[installer] could not bootstrap Go — Go-based tools will be skipped.")
    return False


# ── per-tool install ────────────────────────────────────────────────────
def install_tool(tool: str, log) -> bool:
    ensure_path()
    if tools.have(tool):
        return True

    if tool in APT_TOOLS:
        if not (shutil.which("apt-get") and _have_sudo()):
            log("[installer] cannot apt-install %s (no apt / no passwordless sudo)" % tool)
            return False
        log("[installer] apt-get install %s ..." % APT_TOOLS[tool])
        _run(_sudo() + ["apt-get", "update", "-y"], timeout=300, log=log, label="apt-get update")
        rc, _, err = _run(_sudo() + ["apt-get", "install", "-y", APT_TOOLS[tool]], log=log, label=tool)
        ensure_path()
        ok = tools.have(tool)
        log("[installer] %s %s" % (tool, "installed" if ok else "FAILED: " + err.strip()[:160]))
        return ok

    if tool in GO_TOOLS:
        if not ensure_go(log):
            return False
        log("[installer] go install %s ..." % tool)
        rc, _, err = _run(["go", "install", GO_TOOLS[tool]], log=log, label=tool)
        ensure_path()
        ok = tools.have(tool)
        if ok and tool == "nuclei":
            log("[installer] nuclei: fetching templates (best-effort)...")
            _run(["nuclei", "-update-templates", "-silent"], timeout=600, log=log, label="nuclei templates")
        log("[installer] %s %s" % (tool, "installed" if ok else "FAILED: " + err.strip()[:200]))
        return ok

    log("[installer] no install recipe for '%s'" % tool)
    return False


def ensure(wanted: list[str], auto_install: bool, log) -> dict[str, str]:
    """
    Make sure each wanted tool is present. Returns {tool: status} where status is
    present | installed | failed | skipped. Never raises.
    """
    ensure_path()
    results: dict[str, str] = {}
    need = [t for t in wanted if not tools.have(t)]
    # Serialize installs across processes: if another GhostRecon is installing,
    # don't start a competing compile — just use what's already present.
    if auto_install and need and not _acquire_lock():
        log("[installer] another install is in progress — skipping installs this "
            "run; using tools already present.")
        auto_install = False
    try:
        for t in wanted:
            if tools.have(t):
                results[t] = "present"
            elif not auto_install:
                results[t] = "skipped (install busy or auto-install off)"
            else:
                try:
                    results[t] = "installed" if install_tool(t, log) else "failed"
                except Exception as e:  # an installer hiccup must never kill the scan
                    log("[installer] error installing %s: %s" % (t, e))
                    results[t] = "failed"
    finally:
        _release_lock()
    return results
