"""
GhostRecon — scope enforcement + SSRF guard.

Every target, every resolved IP, and every tool invocation is checked. A host
is in scope only if it exactly matches, or is a subdomain of, a declared scope
entry (or falls inside a declared CIDR). Private/reserved/link-local ranges are
refused by default (SSRF / internal-network guard); --allow-private overrides,
but only behind the liability gate.
"""
from __future__ import annotations

import ipaddress
import socket
from urllib.parse import urlparse

from config import BLOCKED_IP_RANGES, ALWAYS_BLOCKED_DOMAINS


class ScopeViolation(Exception):
    pass


def host_of(target: str) -> str:
    """Extract a bare hostname from a URL/host/IP string."""
    t = (target or "").strip()
    if "://" in t:
        parsed = urlparse(t)
        if parsed.hostname:
            return parsed.hostname
    # strip any path / port that slipped through
    t = t.split("/")[0]
    if t.count(":") == 1 and not _looks_like_ipv6(t):
        t = t.split(":")[0]
    return t


def _looks_like_ipv6(s: str) -> bool:
    try:
        ipaddress.IPv6Address(s)
        return True
    except ValueError:
        return s.count(":") > 1


class ScopeEnforcer:
    def __init__(self, scope: list[str], allow_private: bool = False):
        self.allow_private = allow_private
        self._blocked_nets = [ipaddress.ip_network(r, strict=False) for r in BLOCKED_IP_RANGES]
        self.scope_hosts: list[str] = []
        self.scope_nets: list[ipaddress._BaseNetwork] = []
        for s in scope:
            h = host_of(s)
            if not h:
                continue
            try:
                self.scope_nets.append(ipaddress.ip_network(h, strict=False))
            except ValueError:
                self.scope_hosts.append(h.lower().rstrip("."))

    # ── public API ────────────────────────────────────────────────────────
    def check_target(self, target: str) -> bool:
        """Raise ScopeViolation if target is not testable; else return True."""
        host = host_of(target)
        if not host:
            raise ScopeViolation("Empty target passed to scope check.")
        host_l = host.lower().rstrip(".")

        if not self._in_declared_scope(host_l):
            raise ScopeViolation(
                "'%s' is not in the declared scope %s" % (target, self._scope_repr())
            )

        for blocked in ALWAYS_BLOCKED_DOMAINS:
            if host_l == blocked or host_l.endswith("." + blocked):
                raise ScopeViolation("'%s' matches a globally blocked domain: %s" % (target, blocked))

        # If the target itself is a literal IP, range-check it now.
        self._check_ip_str(host_l, target)
        return True

    def check_resolved(self, host: str) -> list[str]:
        """
        Resolve host and enforce the IP block-list on every answer (SSRF guard).
        Returns the resolved IPs. Raises ScopeViolation on a blocked IP.
        """
        ips = self.resolve(host)
        if not ips and not self.allow_private:
            # Resolution failure is not fatal to the scan, but we cannot
            # SSRF-verify an unresolvable host; callers may still proceed with
            # passive-only lookups. Return empty and let the caller decide.
            return []
        for ip in ips:
            self._check_ip_str(ip, host)
        return ips

    def guard_ssrf(self, target: str) -> None:
        """Convenience: scope-check then resolve-and-block-check a target."""
        self.check_target(target)
        self.check_resolved(host_of(target))

    @staticmethod
    def resolve(host: str) -> list[str]:
        try:
            infos = socket.getaddrinfo(host, None)
            return sorted({i[4][0] for i in infos})
        except (socket.gaierror, OSError, UnicodeError):
            return []

    # ── internals ───────────────────────────────────────────────────────
    def _check_ip_str(self, maybe_ip: str, original: str) -> None:
        try:
            ip = ipaddress.ip_address(maybe_ip)
        except ValueError:
            return  # not an IP; nothing to range-check
        if self.allow_private:
            return
        for net in self._blocked_nets:
            if ip in net:
                raise ScopeViolation(
                    "'%s' resolves to %s, inside the protected/private range %s. "
                    "Use --allow-private only for authorized internal targets."
                    % (original, ip, net)
                )

    def _in_declared_scope(self, host_l: str) -> bool:
        for s in self.scope_hosts:
            if host_l == s or host_l.endswith("." + s):
                return True
        try:
            ip = ipaddress.ip_address(host_l)
            for net in self.scope_nets:
                if ip in net:
                    return True
        except ValueError:
            pass
        return False

    def _scope_repr(self) -> str:
        parts = list(self.scope_hosts) + [str(n) for n in self.scope_nets]
        return "[" + ", ".join(parts) + "]"
