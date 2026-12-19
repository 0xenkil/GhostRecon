"""
GhostRecon — passive / OSINT reconnaissance.

Low-impact lookups safe to run against any public target: DNS, WHOIS, TLS
inspection, HTTP fingerprint + security-header/cookie audit, certificate-
transparency subdomains (crt.sh), email security (SPF/DMARC), robots/security.txt,
and Wayback URLs. Each check appends factual Findings; it never asserts a
vulnerability it did not observe.
"""
from __future__ import annotations

import json
import re
import socket
import ssl
import time
from datetime import datetime, timezone
from typing import Callable
from urllib.parse import urljoin, urlparse

import requests

from config import (HTTP_TIMEOUT, MAX_SUBDOMAINS, MAX_WAYBACK, MAX_RESPONSE_BYTES,
                    USER_AGENT, SHODAN_API_KEY, VIRUSTOTAL_API_KEY, ALWAYS_BLOCKED_DOMAINS)
from core.scope import ScopeViolation
from recon.findings import FindingStore
from recon import surface

try:
    import dns.resolver  # type: ignore
    _HAVE_DNS = True
except ImportError:
    _HAVE_DNS = False

try:
    import whois as _whois  # type: ignore
    _HAVE_WHOIS = True
except ImportError:
    _HAVE_WHOIS = False


# Security headers we expect on a well-configured site, with the risk of absence.
_SECURITY_HEADERS = {
    "strict-transport-security": ("medium", "HSTS not set — connection can be downgraded to HTTP (MITM)."),
    "content-security-policy": ("medium", "No CSP — weaker defense against XSS / content injection."),
    "x-frame-options": ("low", "No X-Frame-Options / frame-ancestors — clickjacking risk."),
    "x-content-type-options": ("low", "No X-Content-Type-Options: nosniff — MIME sniffing risk."),
    "referrer-policy": ("info", "No Referrer-Policy — referrer may leak to third parties."),
    "permissions-policy": ("info", "No Permissions-Policy — browser features not restricted."),
}

_TECH_HINTS = [
    ("server", re.compile(r"(nginx|apache|iis|caddy|litespeed|openresty)", re.I)),
    ("x-powered-by", re.compile(r"(php|express|asp\.net|next\.js)", re.I)),
    ("set-cookie", re.compile(r"(PHPSESSID|JSESSIONID|laravel_session|csrftoken|wordpress)", re.I)),
]
_BODY_TECH = [
    ("WordPress", re.compile(r"/wp-(content|includes|json)/", re.I)),
    ("Drupal", re.compile(r"(Drupal\.settings|/sites/default/files)", re.I)),
    ("Joomla", re.compile(r"(/media/jui/|com_content)", re.I)),
    ("React", re.compile(r"(data-reactroot|__REACT_DEVTOOLS)", re.I)),
    ("Vue.js", re.compile(r"(data-v-[0-9a-f]{8}|__VUE__)", re.I)),
    ("Angular", re.compile(r"(ng-version|ng-app)", re.I)),
    ("Next.js", re.compile(r"(/_next/|__NEXT_DATA__)", re.I)),
]


def _session() -> requests.Session:
    s = requests.Session()
    s.headers.update({"User-Agent": USER_AGENT, "Accept": "*/*"})
    return s


def run_passive(
    host: str,
    base_url: str,
    store: FindingStore,
    enforcer=None,
    ips: list[str] | None = None,
    progress: Callable[[dict], None] | None = None,
) -> dict:
    """Run every passive check. Returns a raw dict (for the report / AI context).

    `enforcer` (a ScopeEnforcer) is used to SSRF-check redirect hops. `ips` are
    the already-resolved IPs of the target (for Shodan lookups); if omitted the
    DNS step's A-records are used. `progress`, if supplied, receives live
    per-step `start` and `done` event dicts.
    """
    raw: dict = {"host": host, "base_url": base_url}
    sess = _session()
    getter = lambda u, **kw: _safe_get(sess, u, store, enforcer, **kw)
    total_steps = 12
    step_no = 0

    def _step(key: str, label: str, fn: Callable[[], object], summarize: Callable[[object], str]):
        nonlocal step_no
        step_no += 1
        idx = step_no
        if progress is not None:
            progress({"event": "start", "idx": idx, "total": total_steps, "step": key, "label": label})
        before = len(store)
        t0 = time.monotonic()
        val = fn()
        elapsed = time.monotonic() - t0
        new_items = store.all()[before:]
        notable = [f for f in new_items if f.severity in ("medium", "high", "critical")]
        if progress is not None:
            progress({
                "event": "done",
                "idx": idx,
                "total": total_steps,
                "step": key,
                "label": label,
                "elapsed": elapsed,
                "added": len(new_items),
                "summary": summarize(val),
                "notable": notable,
            })
        return val

    raw["dns"] = _step(
        "dns", "DNS records",
        lambda: _dns(host, store),
        lambda v: "IP target (skipped)" if _is_ip(host) else ("%d record type(s)" % len(v) if v else "no records"),
    )
    raw["whois"] = _step(
        "whois", "WHOIS registration",
        lambda: _whois_lookup(host, store),
        lambda v: "IP target (skipped)" if _is_ip(host) else (str(v.get("registrar") or "record ok")[:40] if v else "no record"),
    )
    raw["tls"] = _step(
        "tls", "TLS & certificate",
        lambda: _tls(host, store),
        lambda v: str(v.get("protocol") or "no TLS") if isinstance(v, dict) else "no TLS",
    )
    raw["http"] = _step(
        "http", "HTTP, headers, WAF & CORS",
        lambda: _http_fingerprint(base_url, sess, store, enforcer),
        lambda v: (
            "HTTP %s%s" % (
                v.get("status"),
                (" · WAF: " + ", ".join(v["waf"])) if v.get("waf") else (
                    (" · " + ", ".join(v["tech"][:3])) if v.get("tech") else ""
                ),
            )
            if isinstance(v, dict) and v.get("status") else "unreachable"
        ),
    )
    raw["email_security"] = _step(
        "email_security", "Email security (SPF/DMARC)",
        lambda: _email_security(host, store),
        lambda v: (
            "IP target (skipped)" if _is_ip(host) else
            "SPF:%s DMARC:%s" % ("yes" if v.get("spf") else "no", "yes" if v.get("dmarc") else "no")
        ),
    )
    raw["well_known"] = _step(
        "well_known", "Well-known & sensitive paths",
        lambda: _well_known(base_url, sess, store, enforcer),
        lambda v: "%d path(s) responded" % len(v) if v else "none exposed",
    )
    raw["subdomains"] = _step(
        "subdomains", "Certificate transparency (crt.sh)",
        lambda: _crtsh(host, sess, store),
        lambda v: "IP target (skipped)" if _is_ip(host) else "%d subdomain(s)" % len(v),
    )
    raw["wayback"] = _step(
        "wayback", "Wayback Machine archive",
        lambda: _wayback(host, sess, store),
        lambda v: "IP target (skipped)" if _is_ip(host) else "%d archived URL(s)" % len(v),
    )

    # Deep passive surface: JS bundles/sourcemaps/secrets + dangling CNAME takeovers
    def _do_js():
        res = surface.analyze_js_surface(
            base_url, host, raw["http"].get("_body", ""), getter, enforcer, store
        )
        raw["http"].pop("_body", None)  # keep raw baseline compact
        return res

    raw["js_surface"] = _step(
        "js_surface", "JS bundles, endpoints & secrets",
        _do_js,
        lambda v: "%d script(s), %d endpoint(s)" % (len(v.get("scripts", [])), len(v.get("endpoints", []))),
    )
    raw["takeovers"] = _step(
        "takeovers", "Subdomain takeover check",
        lambda: surface.check_subdomain_takeovers(host, raw["subdomains"], getter, store),
        lambda v: "%d dangling CNAME(s)" % len(v) if v else "clean",
    )

    # Shodan (keyless InternetDB, or the authenticated host API when a key is set)
    # and VirusTotal (only when a key is present) — passive, zero packets at target.
    def _do_shodan():
        shodan_ips = list(ips or raw.get("dns", {}).get("A", []) or [])
        if _is_ip(host) and host not in shodan_ips:
            shodan_ips.append(host)
        return _shodan(shodan_ips, store)

    raw["shodan"] = _step(
        "shodan", "Shodan host intel",
        _do_shodan,
        lambda v: (
            "%d IP(s), %d port(s)" % (
                len(v),
                len({p for info in v.values() for p in (info.get("ports") or [])}),
            )
            if v else "no indexed data"
        ),
    )
    raw["virustotal"] = _step(
        "virustotal", "VirusTotal reputation",
        lambda: _virustotal(host if _is_ip(host) else _registrable(host), store),
        lambda v: (
            "skipped (no API key)" if not VIRUSTOTAL_API_KEY else (
                "IP target (skipped)" if _is_ip(host) else (
                    "reputation=%s" % v.get("reputation") if v else "no data"
                )
            )
        ),
    )
    return raw


# ── DNS ──────────────────────────────────────────────────────────────────
def _dns(host: str, store: FindingStore) -> dict:
    out: dict = {}
    if _is_ip(host):
        return out
    if not _HAVE_DNS:
        # stdlib fallback: A records only
        try:
            ips = sorted({i[4][0] for i in socket.getaddrinfo(host, None)})
            out["A"] = ips
            store.add("dns", "A records", host, ", ".join(ips) or "none", data={"A": ips})
        except (socket.gaierror, OSError):
            pass
        return out
    resolver = dns.resolver.Resolver()
    resolver.lifetime = HTTP_TIMEOUT
    for rtype in ("A", "AAAA", "MX", "NS", "TXT", "CNAME", "SOA"):
        try:
            answers = resolver.resolve(host, rtype)
            vals = [r.to_text().strip('"') for r in answers]
            out[rtype] = vals
            sev = "info"
            store.add("dns", "%s records" % rtype, host, "; ".join(vals)[:500],
                      severity=sev, data={rtype: vals})
        except Exception:
            continue
    return out


# ── WHOIS ────────────────────────────────────────────────────────────────
def _whois_lookup(host: str, store: FindingStore) -> dict:
    if _is_ip(host) or not _HAVE_WHOIS:
        return {}
    try:
        w = _whois.whois(host)
    except Exception:
        return {}
    data = {}
    for k in ("registrar", "creation_date", "expiration_date", "name_servers", "emails", "org", "country"):
        v = getattr(w, k, None) or (w.get(k) if isinstance(w, dict) else None)
        if v is not None:
            data[k] = _stringify(v)
    if data:
        detail = "; ".join("%s=%s" % (k, v) for k, v in data.items() if k in ("registrar", "creation_date", "expiration_date", "org"))
        store.add("whois", "WHOIS registration", host, detail[:500] or "record present", data=data)
        emails = data.get("emails")
        if emails:
            store.add("whois", "Registrant email exposed", host,
                      "WHOIS exposes contact email(s): %s" % emails, severity="info", data={"emails": emails})
    return data


# ── TLS ────────────────────────────────────────────────────────────────
def _tls(host: str, store: FindingStore, port: int = 443) -> dict:
    out: dict = {}
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    try:
        with socket.create_connection((host, port), timeout=HTTP_TIMEOUT) as sock:
            with ctx.wrap_socket(sock, server_hostname=host if not _is_ip(host) else None) as ssock:
                cert = ssock.getpeercert(binary_form=False) or {}
                der = ssock.getpeercert(binary_form=True)
                out["protocol"] = ssock.version()
                out["cipher"] = ssock.cipher()[0] if ssock.cipher() else None
    except (ssl.SSLError, socket.timeout, OSError, socket.gaierror) as e:
        store.add("tls", "TLS handshake failed", host, "Could not establish TLS on :%d (%s)" % (port, e),
                  severity="info")
        return out

    # Re-grab the verified cert fields using a verifying context where possible.
    try:
        vctx = ssl.create_default_context()
        with socket.create_connection((host, port), timeout=HTTP_TIMEOUT) as sock:
            with vctx.wrap_socket(sock, server_hostname=host) as vs:
                cert = vs.getpeercert() or cert
        out["validated"] = True
    except Exception:
        out["validated"] = False
        store.add("tls", "Certificate not trusted", host,
                  "Certificate failed default validation (self-signed, expired, or wrong host).",
                  severity="medium")

    proto = out.get("protocol") or ""
    if proto in ("TLSv1", "TLSv1.1", "SSLv3", "SSLv2"):
        store.add("tls", "Obsolete TLS protocol", host, "Server negotiated %s (deprecated)." % proto,
                  severity="medium", data={"protocol": proto})
    else:
        store.add("tls", "TLS protocol", host, proto or "unknown", data={"protocol": proto})

    if cert:
        subject = _flatten_cert_name(cert.get("subject"))
        issuer = _flatten_cert_name(cert.get("issuer"))
        not_after = cert.get("notAfter")
        sans = [v for (t, v) in cert.get("subjectAltName", []) if t == "DNS"]
        out.update({"subject": subject, "issuer": issuer, "notAfter": not_after, "san": sans})
        store.add("tls", "Certificate", host,
                  "issuer=%s; expires=%s; SANs=%d" % (issuer, not_after, len(sans)),
                  data={"subject": subject, "issuer": issuer, "notAfter": not_after, "san": sans})
        _check_cert_expiry(host, not_after, store)
        if sans:
            store.add("subdomains", "Certificate SAN hosts", host,
                      "Cert lists %d SAN host(s): %s" % (len(sans), ", ".join(sans[:20])),
                      data={"san": sans})
    return out


def _check_cert_expiry(host: str, not_after: str | None, store: FindingStore) -> None:
    if not not_after:
        return
    try:
        exp = datetime.strptime(not_after, "%b %d %H:%M:%S %Y %Z").replace(tzinfo=timezone.utc)
    except ValueError:
        return
    days = (exp - datetime.now(timezone.utc)).days
    if days < 0:
        store.add("tls", "Certificate EXPIRED", host, "Expired %d days ago (%s)." % (-days, not_after), severity="high")
    elif days < 14:
        store.add("tls", "Certificate expiring soon", host, "Expires in %d days (%s)." % (days, not_after), severity="low")


def _read_bounded(resp: requests.Response, max_bytes: int = MAX_RESPONSE_BYTES) -> str:
    """Stream at most `max_bytes` from a response so huge/infinite bodies cannot OOM a small VPS."""
    chunks: list[bytes] = []
    total = 0
    for chunk in resp.iter_content(chunk_size=16384):
        if not chunk:
            continue
        take = chunk[: max(0, max_bytes - total)]
        chunks.append(take)
        total += len(take)
        if total >= max_bytes:
            break
    enc = resp.encoding or "utf-8"
    try:
        return b"".join(chunks).decode(enc, errors="replace")
    except LookupError:
        return b"".join(chunks).decode("utf-8", errors="replace")


# ── redirect-safe GET (SSRF + scheme + global-blocklist + byte-cap guard) ─
def _safe_get(sess: requests.Session, url: str, store: FindingStore, enforcer,
              max_redirects: int = 6, max_bytes: int = MAX_RESPONSE_BYTES, **kw):
    """
    GET that re-validates every redirect hop against scheme, global blocklist,
    and SSRF IP guards, and caps response body reads at `max_bytes`.
    """
    kw["allow_redirects"] = False
    kw["stream"] = True
    history: list = []
    current = url
    r = None
    for _ in range(max_redirects + 1):
        parsed = urlparse(current)
        if parsed.scheme not in ("http", "https"):
            store.add("ssrf", "Redirect blocked (non-HTTP scheme)", parsed.hostname or current,
                      "Refused redirect to non-HTTP(S) URI: %s" % current[:200],
                      severity="medium", source="passive")
            raise requests.RequestException("Blocked non-HTTP redirect scheme: %s" % parsed.scheme)
        hop_host = (parsed.hostname or "").lower().rstrip(".")
        if hop_host:
            for blocked in ALWAYS_BLOCKED_DOMAINS:
                if hop_host == blocked or hop_host.endswith("." + blocked):
                    store.add("ssrf", "Redirect blocked (protected domain)", hop_host,
                              "Refused redirect to protected domain %s (%s)" % (hop_host, blocked),
                              severity="info", source="passive")
                    raise requests.RequestException("Blocked redirect to protected domain %s" % hop_host)
            if enforcer is not None:
                try:
                    enforcer.check_resolved(hop_host)
                except ScopeViolation as e:
                    store.add("ssrf", "Redirect blocked (SSRF guard)", hop_host,
                              "Refused to follow redirect to %s — %s" % (current, e),
                              severity="medium", source="passive")
                    raise requests.RequestException("SSRF-blocked redirect to %s" % current)
        r = sess.get(current, **kw)
        if r.is_redirect or r.is_permanent_redirect:
            loc = r.headers.get("location")
            r.close()
            if not loc:
                break
            history.append(r)
            current = urljoin(current, loc)
            continue
        r._bounded_text = _read_bounded(r, max_bytes=max_bytes)  # type: ignore[attr-defined]
        r.close()
        break
    return r, history


# ── HTTP fingerprint + header/cookie audit ────────────────────────────────
def _http_fingerprint(base_url: str, sess: requests.Session, store: FindingStore, enforcer=None) -> dict:
    out: dict = {}
    try:
        r, history = _safe_get(sess, base_url, store, enforcer, timeout=HTTP_TIMEOUT)
    except requests.RequestException as e:
        store.add("http", "HTTP request failed", base_url, str(e)[:200], severity="info")
        return out

    host = urlparse(base_url).hostname or base_url
    out["status"] = r.status_code
    out["final_url"] = r.url
    out["headers"] = dict(r.headers)
    hdr_lower = {k.lower(): v for k, v in r.headers.items()}

    if history:
        chain = " -> ".join([h.url for h in history] + [r.url])
        store.add("http", "Redirect chain", host, chain[:400], data={"chain": chain})
        if base_url.startswith("http://") and r.url.startswith("https://"):
            store.add("http", "HTTP redirects to HTTPS", host, "Good: plaintext is upgraded.", severity="info")

    store.add("http", "HTTP status", host, "%s for %s" % (r.status_code, r.url), data={"status": r.status_code})

    server = hdr_lower.get("server")
    if server:
        store.add("http", "Server header", host, server, severity="info", data={"server": server})
    powered = hdr_lower.get("x-powered-by")
    if powered:
        store.add("http", "X-Powered-By disclosed", host, "Technology disclosed: %s" % powered,
                  severity="low", data={"x-powered-by": powered})

    # Security headers
    present = []
    for h, (sev, msg) in _SECURITY_HEADERS.items():
        if h in hdr_lower:
            present.append(h)
        else:
            store.add("http-headers", "Missing header: %s" % h, host, msg, severity=sev, data={"missing": h})
    if present:
        store.add("http-headers", "Security headers present", host, ", ".join(present), data={"present": present})

    # Cookies
    _audit_cookies(host, r, store)

    # WAF / CDN + header value strength + CORS reflection audit
    out["waf"] = surface.detect_waf(host, hdr_lower, store)
    getter = lambda u, **kw: _safe_get(sess, u, store, enforcer, **kw)
    out["header_audit"] = surface.audit_header_values_and_cors(base_url, host, hdr_lower, getter, store)

    body_text = getattr(r, "_bounded_text", None) or ""
    out["_body"] = body_text

    # Tech fingerprint
    tech = _fingerprint_tech(hdr_lower, body_text)
    out["tech"] = tech
    if tech:
        store.add("http", "Technology fingerprint", host, ", ".join(tech), data={"tech": tech})

    # Title
    m = re.search(r"<title[^>]*>(.*?)</title>", body_text, re.I | re.S)
    if m:
        out["title"] = m.group(1).strip()[:200]

    return out


def _audit_cookies(host: str, r: requests.Response, store: FindingStore) -> None:
    raw_cookies = r.raw.headers.getlist("Set-Cookie") if hasattr(r.raw, "headers") else []
    if not raw_cookies:
        sc = r.headers.get("set-cookie")
        raw_cookies = [sc] if sc else []
    for c in raw_cookies:
        name = c.split("=", 1)[0].strip()
        low = c.lower()
        flags_missing = []
        if "secure" not in low:
            flags_missing.append("Secure")
        if "httponly" not in low:
            flags_missing.append("HttpOnly")
        if "samesite" not in low:
            flags_missing.append("SameSite")
        if flags_missing:
            store.add("cookies", "Cookie missing flags: %s" % name, host,
                      "Cookie '%s' missing: %s" % (name, ", ".join(flags_missing)),
                      severity="low", data={"cookie": name, "missing": flags_missing})


def _fingerprint_tech(hdr_lower: dict, body: str) -> list[str]:
    found: list[str] = []
    for hname, rx in _TECH_HINTS:
        val = hdr_lower.get(hname, "")
        if val and rx.search(val):
            m = rx.search(val)
            if m and m.group(0) not in found:
                found.append(m.group(0))
    for name, rx in _BODY_TECH:
        if rx.search(body) and name not in found:
            found.append(name)
    gen = re.search(r'<meta[^>]+name=["\']generator["\'][^>]+content=["\']([^"\']+)', body, re.I)
    if gen:
        found.append(gen.group(1).strip()[:60])
    return found


# ── Email security ─────────────────────────────────────────────────────
def _email_security(host: str, store: FindingStore) -> dict:
    out: dict = {}
    if _is_ip(host) or not _HAVE_DNS:
        return out
    # Use the registrable-ish domain (last two labels) for SPF/DMARC.
    domain = _registrable(host)
    try:
        txts = [r.to_text().strip('"') for r in dns.resolver.resolve(domain, "TXT")]
    except Exception:
        txts = []
    spf = [t for t in txts if t.lower().startswith("v=spf1")]
    out["spf"] = spf
    if spf:
        store.add("email", "SPF record", domain, spf[0][:300], data={"spf": spf})
    else:
        store.add("email", "No SPF record", domain,
                  "No SPF — easier to spoof mail from this domain.", severity="low")
    try:
        dmarc = [r.to_text().strip('"') for r in dns.resolver.resolve("_dmarc." + domain, "TXT")]
    except Exception:
        dmarc = []
    out["dmarc"] = dmarc
    if dmarc:
        policy = re.search(r"p=(\w+)", dmarc[0])
        pol = policy.group(1) if policy else "?"
        sev = "info" if pol in ("reject", "quarantine") else "low"
        store.add("email", "DMARC record (p=%s)" % pol, domain, dmarc[0][:300], severity=sev, data={"dmarc": dmarc})
    else:
        store.add("email", "No DMARC record", domain,
                  "No DMARC — spoofed mail is not reported/rejected.", severity="low")
    return out


# ── /robots.txt, /.well-known/security.txt, /sitemap.xml ───────────────────
def _well_known(base_url: str, sess: requests.Session, store: FindingStore, enforcer=None) -> dict:
    host = urlparse(base_url).hostname or base_url
    out: dict = {}
    for path in ("/robots.txt", "/.well-known/security.txt", "/security.txt", "/sitemap.xml", "/.git/config", "/.env"):
        url = urljoin(base_url, path)
        try:
            r, _ = _safe_get(sess, url, store, enforcer, max_redirects=0, timeout=HTTP_TIMEOUT)
        except requests.RequestException:
            continue
        body = getattr(r, "_bounded_text", None) or ""
        if r is None or r.status_code != 200 or not body.strip():
            continue
        ctype = r.headers.get("content-type", "").lower()
        out[path] = surface.redact_dotenv(body) if path == "/.env" else body[:2000]
        if path == "/robots.txt":
            disallows = re.findall(r"(?i)Disallow:\s*(\S+)", body)
            store.add("recon", "robots.txt", host, "%d Disallow entr%s" % (len(disallows), "y" if len(disallows) == 1 else "ies"),
                      data={"disallow": disallows[:50]})
            if disallows:
                store.add("recon", "robots.txt reveals paths", host,
                          "Hidden/admin paths hinted: %s" % ", ".join(disallows[:15]), severity="info",
                          data={"disallow": disallows[:50]})
        elif "security.txt" in path:
            store.add("recon", "security.txt present", host, "Vuln-disclosure contact published.", data={"body": body[:400]})
        elif path == "/sitemap.xml":
            locs = re.findall(r"<loc>(.*?)</loc>", body)
            store.add("recon", "sitemap.xml", host, "%d URL(s) listed." % len(locs), data={"urls": locs[:50]})
        elif path == "/.git/config":
            # SPAs/catch-alls answer 200 + index.html for unknown paths. A real
            # git config is INI text with a [core] section, never HTML.
            if "html" in ctype or _looks_like_html(body) or "[core]" not in body.lower():
                store.add("exposure", ".git/config checked (not exposed)", host,
                          "/.git/config returned 200 but the body is not a git config "
                          "(likely an SPA/catch-all route) — no real exposure.",
                          severity="info", data={"content_type": ctype})
            else:
                store.add("exposure", "Exposed .git/config", host,
                          "A readable /.git/config with a [core] section — source code may be downloadable.",
                          severity="high", data={"body": body[:400]})
        elif path == "/.env":
            # A real dotenv is plaintext KEY=VALUE lines, not HTML/JS/JSON.
            env_lines = re.findall(r"(?m)^\s*[A-Za-z_][A-Za-z0-9_]*\s*=", body)
            if "html" in ctype or _looks_like_html(body) or len(env_lines) < 1:
                store.add("exposure", ".env checked (not exposed)", host,
                          "/.env returned 200 but the body is not a dotenv file "
                          "(likely an SPA/catch-all route) — no real exposure.",
                          severity="info", data={"content_type": ctype})
            else:
                redacted = surface.redact_dotenv(body)
                store.add("exposure", "Exposed .env", host,
                          "A readable /.env with %d KEY=VALUE line(s) (values redacted): %s"
                          % (len(env_lines), redacted[:240]),
                          severity="critical", data={"keys_preview": redacted})
    return out


# ── crt.sh certificate-transparency subdomains ─────────────────────────────
def _crtsh(host: str, sess: requests.Session, store: FindingStore) -> list[str]:
    if _is_ip(host):
        return []
    domain = _registrable(host)
    subs: set[str] = set()
    try:
        r = sess.get("https://crt.sh/", params={"q": "%." + domain, "output": "json"}, timeout=HTTP_TIMEOUT)
        if r.status_code == 200 and r.text.strip():
            for entry in r.json():
                for name in str(entry.get("name_value", "")).splitlines():
                    name = name.strip().lstrip("*.").lower()
                    if name.endswith(domain) and "@" not in name:
                        subs.add(name)
    except (requests.RequestException, json.JSONDecodeError, ValueError):
        pass
    sub_list = sorted(subs)[:MAX_SUBDOMAINS]
    if sub_list:
        store.add("subdomains", "Subdomains from crt.sh", domain,
                  "%d unique subdomain(s) seen in certificate transparency." % len(sub_list),
                  data={"subdomains": sub_list})
    return sub_list


# ── Wayback Machine URLs ──────────────────────────────────────────────────
def _wayback(host: str, sess: requests.Session, store: FindingStore) -> list[str]:
    if _is_ip(host):
        return []
    urls: list[str] = []
    try:
        r = sess.get("http://web.archive.org/cdx/search/cdx",
                     params={"url": host + "/*", "output": "json", "fl": "original",
                             "collapse": "urlkey", "limit": str(MAX_WAYBACK)},
                     timeout=HTTP_TIMEOUT)
        if r.status_code == 200 and r.text.strip():
            rows = r.json()
            urls = [row[0] for row in rows[1:]] if rows and rows[0] == ["original"] else [row[0] for row in rows]
    except (requests.RequestException, json.JSONDecodeError, ValueError, IndexError):
        pass
    if urls:
        interesting = [u for u in urls if re.search(r"(admin|login|api|backup|\.sql|\.zip|\.bak|config|\.json|token|key)", u, re.I)]
        store.add("wayback", "Archived URLs (Wayback)", host,
                  "%d archived URL(s); %d look interesting." % (len(urls), len(interesting)),
                  data={"urls": urls[:MAX_WAYBACK], "interesting": interesting[:50]})
        if interesting:
            store.add("wayback", "Interesting archived paths", host,
                      "Historically exposed: %s" % ", ".join(interesting[:10]), severity="info",
                      data={"interesting": interesting[:50]})
    return urls


# ── Shodan (InternetDB keyless, or authenticated host API) ─────────────────
def _shodan(ips: list[str], store: FindingStore) -> dict:
    """
    Passive host intel from Shodan — no packets hit the target. Uses the free,
    keyless InternetDB endpoint by default; if SHODAN_API_KEY is set, the richer
    authenticated host API is used instead (costs 1 query credit per IP).
    """
    out: dict = {}
    seen: set[str] = set()
    for ip in ips:
        if not ip or ip in seen or not _is_ip(ip) or _is_private_ip(ip):
            continue
        seen.add(ip)
        info = None
        if SHODAN_API_KEY:
            try:
                r = requests.get("https://api.shodan.io/shodan/host/%s" % ip,
                                 params={"key": SHODAN_API_KEY, "minify": "false"}, timeout=HTTP_TIMEOUT)
                if r.status_code == 200:
                    j = r.json()
                    cpes = sorted({c for d in j.get("data", []) for c in (d.get("cpe23") or d.get("cpe") or [])})
                    info = {"ports": sorted(j.get("ports", []) or []), "vulns": sorted(j.get("vulns", []) or []),
                            "cpes": cpes, "org": j.get("org"), "source": "shodan-api"}
            except (requests.RequestException, ValueError):
                info = None
        if info is None:
            try:
                r = requests.get("https://internetdb.shodan.io/%s" % ip, timeout=HTTP_TIMEOUT,
                                 headers={"User-Agent": USER_AGENT})
                if r.status_code == 200:
                    j = r.json()
                    info = {"ports": sorted(j.get("ports", []) or []), "vulns": sorted(j.get("vulns", []) or []),
                            "cpes": j.get("cpes", []) or [], "hostnames": j.get("hostnames", []) or [],
                            "tags": j.get("tags", []) or [], "source": "shodan-internetdb"}
            except (requests.RequestException, ValueError):
                continue
        if not info:
            continue
        out[ip] = info
        if info.get("ports"):
            store.add("shodan", "Shodan: exposed ports (%s)" % ip, ip,
                      "Shodan (%s) reports %d port(s): %s" % (info["source"], len(info["ports"]),
                      ", ".join(map(str, info["ports"]))), severity="info", data=info)
        if info.get("cpes"):
            store.add("shodan", "Shodan: software/CPEs (%s)" % ip, ip,
                      "%d CPE(s) known to Shodan: %s" % (len(info["cpes"]), ", ".join(info["cpes"][:15])),
                      severity="info", data={"cpes": info["cpes"]})
        if info.get("vulns"):
            store.add("shodan", "Shodan: reported CVEs (%s)" % ip, ip,
                      "Shodan lists %d known CVE(s) for this IP (reported, verify applicability): %s"
                      % (len(info["vulns"]), ", ".join(info["vulns"][:20])),
                      severity="medium", data={"vulns": info["vulns"]})
    return out


# ── VirusTotal (only when a key is configured) ─────────────────────────────
def _virustotal(domain: str, store: FindingStore) -> dict:
    if not VIRUSTOTAL_API_KEY or not domain or _is_ip(domain):
        return {}
    try:
        r = requests.get("https://www.virustotal.com/api/v3/domains/%s" % domain,
                         headers={"x-apikey": VIRUSTOTAL_API_KEY, "User-Agent": USER_AGENT},
                         timeout=HTTP_TIMEOUT)
        if r.status_code != 200:
            return {}
        attrs = r.json().get("data", {}).get("attributes", {}) or {}
    except (requests.RequestException, ValueError):
        return {}
    stats = attrs.get("last_analysis_stats", {}) or {}
    mal, susp = int(stats.get("malicious", 0) or 0), int(stats.get("suspicious", 0) or 0)
    rep = attrs.get("reputation")
    sev = "high" if mal else ("low" if susp else "info")
    store.add("osint", "VirusTotal domain reputation", domain,
              "VirusTotal: %d malicious / %d suspicious engine(s); reputation=%s." % (mal, susp, rep),
              severity=sev, data={"stats": stats, "reputation": rep})
    return {"stats": stats, "reputation": rep}


# ── helpers ────────────────────────────────────────────────────────────
def _is_ip(host: str) -> bool:
    import ipaddress
    try:
        ipaddress.ip_address(host)
        return True
    except ValueError:
        return False


# Multi-label public suffixes: when the last two labels are one of these, the
# registrable domain is the last THREE labels (e.g. nsbm.ac.lk, foo.co.uk),
# not the last two. Curated subset of the Public Suffix List covering the
# ccTLD second-levels GhostRecon meets most. For exhaustive coverage swap this
# for the `tldextract` library (bundles the full PSL); kept dependency-free here.
_MULTI_SUFFIXES = {
    "co.uk", "org.uk", "me.uk", "ltd.uk", "plc.uk", "net.uk", "sch.uk", "ac.uk",
    "gov.uk", "nhs.uk", "police.uk", "mod.uk",
    "com.au", "net.au", "org.au", "edu.au", "gov.au", "asn.au", "id.au",
    "com.lk", "org.lk", "edu.lk", "ac.lk", "gov.lk", "net.lk", "sch.lk", "mil.lk",
    "int.lk", "web.lk", "ngo.lk", "soc.lk", "grp.lk", "ltd.lk", "assn.lk", "hotel.lk",
    "co.nz", "net.nz", "org.nz", "edu.nz", "govt.nz", "ac.nz", "gen.nz", "school.nz", "cri.nz",
    "co.in", "net.in", "org.in", "gen.in", "firm.in", "ind.in", "ac.in", "edu.in",
    "gov.in", "mil.in", "res.in",
    "co.za", "org.za", "net.za", "gov.za", "ac.za", "edu.za", "web.za",
    "com.br", "net.br", "org.br", "gov.br", "edu.br",
    "co.jp", "or.jp", "ne.jp", "ac.jp", "go.jp", "ad.jp", "ed.jp", "gr.jp", "lg.jp",
    "co.kr", "or.kr", "ne.kr", "re.kr", "go.kr", "ac.kr", "hs.kr", "ms.kr", "es.kr",
    "com.sg", "edu.sg", "gov.sg", "net.sg", "org.sg",
    "com.my", "edu.my", "gov.my", "net.my", "org.my",
    "com.cn", "net.cn", "org.cn", "gov.cn", "edu.cn",
    "com.tr", "net.tr", "org.tr", "gov.tr", "edu.tr", "k12.tr",
    "com.tw", "net.tw", "org.tw", "edu.tw", "gov.tw",
    "com.hk", "edu.hk", "gov.hk", "net.hk", "org.hk",
    "com.ph", "edu.ph", "gov.ph", "net.ph", "org.ph",
    "com.pk", "edu.pk", "gov.pk", "net.pk", "org.pk",
    "com.bd", "edu.bd", "gov.bd", "net.bd", "org.bd", "ac.bd",
    "com.np", "edu.np", "gov.np", "net.np", "org.np",
    "co.id", "or.id", "go.id", "ac.id", "web.id", "sch.id", "my.id", "biz.id",
    "com.ng", "edu.ng", "gov.ng", "net.ng", "org.ng",
    "com.eg", "edu.eg", "gov.eg", "net.eg", "org.eg",
    "com.sa", "edu.sa", "gov.sa", "net.sa", "org.sa",
    "com.ua", "net.ua", "org.ua", "gov.ua", "edu.ua",
    "com.mx", "net.mx", "org.mx", "gob.mx", "edu.mx",
    "com.ar", "net.ar", "org.ar", "gob.ar", "edu.ar",
    "co.il", "org.il", "net.il", "ac.il", "gov.il", "muni.il", "k12.il",
}


def _registrable(host: str) -> str:
    """Registrable (root) domain, respecting multi-label public suffixes.

    `lms.nsbm.ac.lk` -> `nsbm.ac.lk`, `foo.bar.co.uk` -> `bar.co.uk`,
    `www.example.com` -> `example.com`.
    """
    host = (host or "").strip().rstrip(".").lower()
    if not host or _is_ip(host):
        return host
    parts = host.split(".")
    if len(parts) < 2:
        return host
    last2 = ".".join(parts[-2:])
    if len(parts) >= 3 and last2 in _MULTI_SUFFIXES:
        return ".".join(parts[-3:])
    return last2


def _looks_like_html(body: str) -> bool:
    head = (body or "").lstrip()[:600].lower()
    return any(tok in head for tok in ("<!doctype html", "<html", "<head", "<body", "<script"))


def _is_private_ip(ip: str) -> bool:
    import ipaddress
    try:
        a = ipaddress.ip_address(ip)
    except ValueError:
        return False
    return (a.is_private or a.is_loopback or a.is_link_local
            or a.is_reserved or a.is_multicast or a.is_unspecified)


def _flatten_cert_name(name) -> str:
    if not name:
        return ""
    try:
        return ", ".join("%s=%s" % (k, v) for rdn in name for (k, v) in rdn)
    except (TypeError, ValueError):
        return str(name)


def _stringify(v) -> str:
    if isinstance(v, (list, tuple, set)):
        return ", ".join(str(x) for x in v)[:300]
    return str(v)[:300]
