"""
GhostRecon — deep passive surface analysis.

Extends baseline passive recon without brute-forcing:
  1. Security header *value* & CORS reflection audit (catches weak HSTS/CSP and
     arbitrary Origin reflection with credentials).
  2. WAF / CDN edge fingerprinting (gives the AI planner context before active scans).
  3. Same-origin / in-scope JS bundle & source-map inspection (extracts API routes,
     cloud buckets, exposed .js.map files, and redacted high-confidence secrets).
  4. Dangling DNS CNAME / subdomain-takeover detection across crt.sh subdomains.
"""
from __future__ import annotations

import json
import re
from typing import Callable
from urllib.parse import urljoin, urlparse

import requests

from config import HTTP_TIMEOUT, MAX_JS_FILES, MAX_TAKEOVER_CHECKS, MAX_RESPONSE_BYTES
from recon.findings import FindingStore

try:
    import dns.resolver  # type: ignore
    _HAVE_DNS = True
except ImportError:
    _HAVE_DNS = False


# ── WAF / CDN signatures ────────────────────────────────────────────────────
_WAF_SIGNATURES: list[tuple[str, str, re.Pattern]] = [
    ("Cloudflare", "header:server", re.compile(r"cloudflare", re.I)),
    ("Cloudflare", "header:cf-ray", re.compile(r".+", re.I)),
    ("AWS CloudFront", "header:x-amz-cf-id", re.compile(r".+", re.I)),
    ("AWS CloudFront", "header:via", re.compile(r"cloudfront", re.I)),
    ("AWS WAF / ALB", "header:x-amzn-requestid", re.compile(r".+", re.I)),
    ("Akamai", "header:server", re.compile(r"AkamaiGHost", re.I)),
    ("Akamai", "header:x-akamai-transformed", re.compile(r".+", re.I)),
    ("Fastly", "header:x-served-by", re.compile(r"cache-", re.I)),
    ("Fastly", "header:via", re.compile(r"varnish", re.I)),
    ("Vercel", "header:x-vercel-id", re.compile(r".+", re.I)),
    ("Netlify", "header:server", re.compile(r"netlify", re.I)),
    ("Imperva / Incapsula", "header:x-iinfo", re.compile(r".+", re.I)),
    ("Imperva / Incapsula", "cookie", re.compile(r"(incap_ses_|visid_incap_)", re.I)),
    ("Sucuri WAF", "header:x-sucuri-id", re.compile(r".+", re.I)),
    ("F5 BIG-IP", "cookie", re.compile(r"BIGipServer", re.I)),
]

# ── High-confidence secret patterns (always redacted before storing) ────────
_SECRET_PATTERNS: list[tuple[str, str, re.Pattern]] = [
    ("AWS Access Key ID", "high", re.compile(r"\b(AKIA[0-9A-Z]{16})\b")),
    ("Stripe Live Secret Key", "critical", re.compile(r"\b(sk_live_[0-9a-zA-Z]{20,})\b")),
    ("Slack Token", "high", re.compile(r"\b(xox[baprs]-[0-9A-Za-z-]{20,})\b")),
    ("GitHub Personal Access Token", "high", re.compile(r"\b(gh[pousr]_[A-Za-z0-9_]{30,})\b")),
    ("OpenAI API Key", "high", re.compile(r"\b(sk-proj-[A-Za-z0-9_-]{32,})\b")),
    ("Anthropic API Key", "high", re.compile(r"\b(sk-ant-[A-Za-z0-9_-]{32,})\b")),
    ("Shopify Private/Admin Token", "critical", re.compile(r"\b(shpat_[a-fA-F0-9]{32})\b")),
    ("Private Key Block", "critical", re.compile(r"(-----BEGIN (?:RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----)")),
    # Google API keys in JS are often public Firebase/Maps keys — report as low to verify restrictions.
    ("Google API Key (verify restrictions)", "low", re.compile(r"\b(AIza[0-9A-Za-z_-]{35})\b")),
]

_ENDPOINT_RX = re.compile(
    r"""(?:"|'|`)((?:/api/|/v[1-4]/|/graphql\b|/trpc/|/admin\b|/internal/|/auth/|/oauth/|/webhooks?/)"""
    r"""[A-Za-z0-9_./:-]{0,90})(?:"|'|`|\?|\s)""",
    re.I,
)

_CLOUD_BUCKET_RX = re.compile(
    r"""https?://(?:[a-z0-9.-]+\.s3(?:[.-][a-z0-9-]+)?\.amazonaws\.com"""
    r"""|[a-z0-9.-]+\.blob\.core\.windows\.net"""
    r"""|storage\.googleapis\.com/[a-z0-9._-]+"""
    r"""|[a-z0-9-]+\.firebaseio\.com"""
    r"""|[a-z0-9-]+\.supabase\.co)""",
    re.I,
)

# ── Subdomain takeover provider fingerprints ────────────────────────────────
_TAKEOVER_PROVIDERS: list[tuple[str, tuple[str, ...], tuple[str, ...]]] = [
    ("GitHub Pages", (".github.io",), ("There isn't a GitHub Pages site here",)),
    ("Heroku", (".herokuapp.com", ".herokudns.com"), ("No such app", "herokucdn.com/error-pages/no-such-app")),
    ("Azure App Service / Cloud", (".azurewebsites.net", ".cloudapp.azure.com", ".trafficmanager.net"),
     ("404 Web Site not found", "Error 404 - Web app not found")),
    ("AWS S3 Bucket", (".s3.amazonaws.com", ".s3-website"), ("NoSuchBucket", "The specified bucket does not exist")),
    ("Shopify", (".myshopify.com",), ("Sorry, this shop is currently unavailable",)),
    ("Fastly", (".fastly.net",), ("Fastly error: unknown domain",)),
    ("Ghost.io", (".ghost.io",), ("The thing you were looking for is no longer here",)),
    ("Pantheon", (".pantheonsite.io",), ("404 error unknown site!",)),
    ("Surge.sh", (".surge.sh",), ("project not found",)),
    ("Zendesk", (".zendesk.com",), ("Help Center Closed",)),
    ("Bitbucket Pages", (".bitbucket.io",), ("Repository not found",)),
    ("Readme.io", (".readme.io",), ("Project doesnt exist... yet!",)),
]

_THIRD_PARTY_SCRIPT_HOSTS = (
    "googletagmanager.com", "google-analytics.com", "gstatic.com", "googleapis.com",
    "cloudflareinsights.com", "cdnjs.cloudflare.com", "jsdelivr.net", "unpkg.com",
    "facebook.net", "hotjar.com", "intercom.io", "stripe.com",
)


def redact_secret(val: str) -> str:
    val = val.strip()
    if val.startswith("-----BEGIN"):
        return val
    if len(val) <= 10:
        return val[:3] + "***"
    return "%s...%s (len=%d)" % (val[:6], val[-4:], len(val))


def redact_dotenv(body: str, limit_lines: int = 12) -> str:
    """Return KEY=<redacted> summary so raw secrets are never persisted to disk."""
    out: list[str] = []
    for line in (body or "").splitlines():
        s = line.strip()
        if not s or s.startswith("#") or "=" not in s:
            continue
        k, _, v = s.partition("=")
        k = k.strip()
        v = v.strip()
        if re.match(r"^[A-Za-z_][A-Za-z0-9_]*$", k):
            out.append("%s=%s" % (k, "<empty>" if not v else "<redacted len=%d>" % len(v)))
        if len(out) >= limit_lines:
            break
    return "; ".join(out)


# ── 1. WAF + Header Value + CORS Audit ──────────────────────────────────────
def detect_waf(host: str, hdr_lower: dict[str, str], store: FindingStore) -> list[str]:
    detected: list[str] = []
    cookies = hdr_lower.get("set-cookie", "")
    for name, where, rx in _WAF_SIGNATURES:
        if name in detected:
            continue
        if where == "cookie":
            if cookies and rx.search(cookies):
                detected.append(name)
        elif where.startswith("header:"):
            h = where.split(":", 1)[1]
            val = hdr_lower.get(h, "")
            if val and rx.search(val):
                detected.append(name)
    if detected:
        store.add("waf", "WAF / CDN detected", host,
                  "Edge/WAF fingerprint: %s" % ", ".join(detected),
                  severity="info", data={"waf": detected})
    return detected


def audit_header_values_and_cors(
    base_url: str,
    host: str,
    hdr_lower: dict[str, str],
    safe_get_fn: Callable,
    store: FindingStore,
) -> dict:
    out: dict = {}

    # HSTS strength check
    hsts = hdr_lower.get("strict-transport-security", "")
    if hsts:
        m = re.search(r"max-age\s*=\s*(\d+)", hsts, re.I)
        if m:
            age = int(m.group(1))
            out["hsts_max_age"] = age
            if age == 0:
                store.add("http-headers", "HSTS disabled (max-age=0)", host,
                          "Strict-Transport-Security sets max-age=0, disabling HSTS protection.",
                          severity="medium", data={"hsts": hsts})
            elif age < 10886400:  # < 18 weeks
                store.add("http-headers", "Weak HSTS max-age", host,
                          "HSTS max-age is %ds (< 18 weeks recommended)." % age,
                          severity="low", data={"hsts": hsts})

    # CSP quality check
    csp = hdr_lower.get("content-security-policy", "")
    if csp:
        weak: list[str] = []
        low_csp = csp.lower()
        if "'unsafe-eval'" in low_csp:
            weak.append("'unsafe-eval'")
        if "'unsafe-inline'" in low_csp and "nonce-" not in low_csp and "sha256-" not in low_csp:
            weak.append("'unsafe-inline' (without nonce/hash)")
        if re.search(r"(?:default-src|script-src)[^;]*\s\*(?:\s|;|$)", low_csp):
            weak.append("wildcard '*' script/default source")
        if weak:
            out["weak_csp"] = weak
            store.add("http-headers", "Weak Content-Security-Policy directives", host,
                      "CSP present but weakened by: %s" % ", ".join(weak),
                      severity="low", data={"weak": weak, "csp": csp[:300]})

    # Passive CORS check + single benign Origin probe
    acao = hdr_lower.get("access-control-allow-origin", "").strip()
    acac = hdr_lower.get("access-control-allow-credentials", "").strip().lower() == "true"
    if acao == "*" and acac:
        store.add("cors", "Misconfigured CORS (* with credentials)", host,
                  "Server sends Access-Control-Allow-Origin: * with Allow-Credentials: true.",
                  severity="medium", data={"acao": acao, "acac": acac})

    probe_origin = "https://ghostrecon-cors-check.invalid"
    try:
        r, _ = safe_get_fn(base_url, headers={"Origin": probe_origin}, timeout=HTTP_TIMEOUT)
        if r is not None:
            p_acao = (r.headers.get("Access-Control-Allow-Origin") or "").strip()
            p_acac = (r.headers.get("Access-Control-Allow-Credentials") or "").strip().lower() == "true"
            out["cors_probe"] = {"sent_origin": probe_origin, "acao": p_acao, "acac": p_acac}
            if p_acao == probe_origin and p_acac:
                store.add("cors", "Arbitrary CORS origin reflection with credentials", host,
                          "Reflected arbitrary Origin (%s) with Access-Control-Allow-Credentials: true "
                          "— cross-origin authenticated data read risk." % probe_origin,
                          severity="high", data=out["cors_probe"])
            elif p_acao == probe_origin:
                store.add("cors", "Arbitrary CORS origin reflection", host,
                          "Server reflects arbitrary Origin header (%s) without credentials." % probe_origin,
                          severity="low", data=out["cors_probe"])
    except requests.RequestException:
        pass

    return out


# ── 2. JS Bundle, Source-Map & Endpoint/Secret Surface ──────────────────────
def analyze_js_surface(
    base_url: str,
    host: str,
    html_body: str,
    safe_get_fn: Callable,
    enforcer,
    store: FindingStore,
) -> dict:
    out: dict = {"scripts": [], "endpoints": [], "buckets": [], "sourcemaps": [], "secrets": []}
    if not html_body:
        return out

    raw_srcs = re.findall(r"""<script[^>]+src=["']([^"']+)["']""", html_body, re.I)
    script_urls: list[str] = []
    for src in raw_srcs:
        full = urljoin(base_url, src.strip())
        parsed = urlparse(full)
        if parsed.scheme not in ("http", "https") or not parsed.hostname:
            continue
        shost = parsed.hostname.lower()
        if any(shost == tp or shost.endswith("." + tp) for tp in _THIRD_PARTY_SCRIPT_HOSTS):
            continue
        # Only inspect same-host or explicitly in-scope assets.
        if shost != host.lower():
            if enforcer is not None:
                try:
                    enforcer.check_target(shost)
                except Exception:
                    continue
            else:
                continue
        if full not in script_urls:
            script_urls.append(full)
        if len(script_urls) >= MAX_JS_FILES:
            break

    endpoints: set[str] = set()
    buckets: set[str] = set()
    sourcemaps: list[str] = []
    secrets_found: list[dict] = []

    # Also scan inline <script> blocks on the root page.
    inline_blocks = re.findall(r"<script(?![^>]+src=)[^>]*>(.*?)</script>", html_body, re.I | re.S)
    sources_to_scan: list[tuple[str, str]] = [(base_url + " (inline)", "\n".join(inline_blocks)[:MAX_RESPONSE_BYTES])]

    for surl in script_urls:
        try:
            r, _ = safe_get_fn(surl, timeout=HTTP_TIMEOUT, max_bytes=MAX_RESPONSE_BYTES)
        except requests.RequestException:
            continue
        if r is None or r.status_code != 200:
            continue
        js_text = getattr(r, "_bounded_text", None) or r.text[:MAX_RESPONSE_BYTES]
        if not js_text:
            continue
        out["scripts"].append(surl)
        sources_to_scan.append((surl, js_text))

        # Check for exposed source map (up to 5 total checks)
        if len(sourcemaps) < 5:
            sm_match = re.search(r"//[#@]\s*sourceMappingURL=(\S+)", js_text)
            map_url = urljoin(surl, sm_match.group(1).strip()) if sm_match else (surl + ".map")
            if not map_url.startswith("data:"):
                try:
                    mr, _ = safe_get_fn(map_url, timeout=HTTP_TIMEOUT, max_bytes=MAX_RESPONSE_BYTES)
                    if mr is not None and mr.status_code == 200:
                        mtxt = (getattr(mr, "_bounded_text", None) or mr.text[:65536]).lstrip()
                        if mtxt.startswith("{") and '"sources"' in mtxt and '"mappings"' in mtxt:
                            sourcemaps.append(map_url)
                except requests.RequestException:
                    pass

    for src_label, content in sources_to_scan:
        if not content:
            continue
        for m in _ENDPOINT_RX.finditer(content):
            ep = m.group(1).strip()
            if len(ep) > 4:
                endpoints.add(ep)
        for m in _CLOUD_BUCKET_RX.finditer(content):
            buckets.add(m.group(0).lower())
        for label, sev, rx in _SECRET_PATTERNS:
            for m in rx.finditer(content):
                redacted = redact_secret(m.group(1))
                entry = {"type": label, "severity": sev, "preview": redacted, "location": src_label}
                if entry not in secrets_found:
                    secrets_found.append(entry)

    out["endpoints"] = sorted(endpoints)[:80]
    out["buckets"] = sorted(buckets)[:30]
    out["sourcemaps"] = sourcemaps
    out["secrets"] = secrets_found[:20]

    if out["endpoints"]:
        store.add("js", "JS-referenced API/internal endpoints", host,
                  "Extracted %d endpoint(s) from %d JS bundle(s): %s"
                  % (len(out["endpoints"]), len(out["scripts"]), ", ".join(out["endpoints"][:12])),
                  severity="info", data={"endpoints": out["endpoints"], "scripts": out["scripts"]})

    if out["buckets"]:
        store.add("cloud", "Cloud storage / BaaS endpoints in JS", host,
                  "Referenced cloud resource(s): %s" % ", ".join(out["buckets"][:10]),
                  severity="info", data={"buckets": out["buckets"]})

    if sourcemaps:
        store.add("exposure", "Exposed JavaScript source map(s)", host,
                  "%d readable .map file(s) expose unminified client source code: %s"
                  % (len(sourcemaps), ", ".join(sourcemaps[:5])),
                  severity="medium", data={"sourcemaps": sourcemaps})

    for sec in out["secrets"]:
        store.add("secrets", "Frontend secret candidate: %s" % sec["type"], host,
                  "Matched %s (%s) in %s" % (sec["type"], sec["preview"], sec["location"]),
                  severity=sec["severity"], data=sec)

    return out


# ── 3. Dangling CNAME / Subdomain Takeover Check ────────────────────────────
def check_subdomain_takeovers(
    host: str,
    subdomains: list[str],
    safe_get_fn: Callable,
    store: FindingStore,
) -> list[dict]:
    if not _HAVE_DNS:
        return []
    candidates = [host] + [s for s in subdomains if s != host]
    candidates = candidates[:MAX_TAKEOVER_CHECKS]

    resolver = dns.resolver.Resolver()
    resolver.lifetime = min(HTTP_TIMEOUT, 6)

    hits: list[dict] = []
    for sub in candidates:
        try:
            ans = resolver.resolve(sub, "CNAME")
            cnames = [r.to_text().strip().rstrip(".").lower() for r in ans]
        except Exception:
            continue
        for cname in cnames:
            provider_match = None
            fingerprints: tuple[str, ...] = ()
            for pname, suffixes, fps in _TAKEOVER_PROVIDERS:
                if any(cname.endswith(sfx) for sfx in suffixes):
                    provider_match = pname
                    fingerprints = fps
                    break

            # Check whether the CNAME target itself fails to resolve (NXDOMAIN).
            cname_nxdomain = False
            try:
                resolver.resolve(cname, "A")
            except dns.resolver.NXDOMAIN:
                cname_nxdomain = True
            except Exception:
                pass

            if cname_nxdomain:
                rec = {"subdomain": sub, "cname": cname, "provider": provider_match or "external", "status": "nxdomain"}
                hits.append(rec)
                sev = "high" if provider_match else "medium"
                store.add("takeover", "Dangling CNAME (NXDOMAIN): %s" % sub, sub,
                          "%s points via CNAME to %s (%s), which returns NXDOMAIN — potential subdomain takeover."
                          % (sub, cname, provider_match or "unregistered target"),
                          severity=sev, data=rec)
                continue

            if provider_match and fingerprints:
                for scheme in ("https://", "http://"):
                    try:
                        r, _ = safe_get_fn(scheme + sub, timeout=6, max_bytes=65536)
                    except requests.RequestException:
                        continue
                    if r is None:
                        continue
                    body = getattr(r, "_bounded_text", None) or r.text[:65536]
                    if any(fp.lower() in body.lower() for fp in fingerprints):
                        rec = {"subdomain": sub, "cname": cname, "provider": provider_match, "status": "unclaimed-fingerprint"}
                        hits.append(rec)
                        store.add("takeover", "Unclaimed %s CNAME: %s" % (provider_match, sub), sub,
                                  "%s -> %s matched %s's unclaimed-resource response signature (subdomain takeover risk)."
                                  % (sub, cname, provider_match),
                                  severity="high", data=rec)
                        break

    return hits
