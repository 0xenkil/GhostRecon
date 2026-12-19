"""
Automated unit & integration tests for GhostRecon v1.1.
Run: python -m unittest discover -s tests -v
"""
from __future__ import annotations

import json
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import MagicMock, patch

import requests

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

import config
from ai import assessor, planner
from ai.backend import AIBackend
from core import consent, diff, report
from core.scope import ScopeEnforcer, ScopeViolation
from recon import active, passive, surface
from recon.findings import FindingStore


class _FakeResp:
    def __init__(self, status_code=200, text="", headers=None, url="https://target.test"):
        self.status_code = status_code
        self._raw_bytes = text.encode("utf-8")
        self.text = text
        self.headers = headers or {}
        self.url = url
        self.encoding = "utf-8"
        self.is_redirect = status_code in (301, 302, 303, 307, 308)
        self.is_permanent_redirect = status_code in (301, 308)

    def iter_content(self, chunk_size=16384):
        for i in range(0, len(self._raw_bytes), chunk_size):
            yield self._raw_bytes[i : i + chunk_size]

    def json(self):
        return json.loads(self.text)

    def raise_for_status(self):
        if self.status_code >= 400:
            raise requests.HTTPError("HTTP %d" % self.status_code)

    def close(self):
        pass


class GhostReconTests(unittest.TestCase):
    def test_registrable_multi_label_tlds(self):
        self.assertEqual(passive._registrable("lms.nsbm.ac.lk"), "nsbm.ac.lk")
        self.assertEqual(passive._registrable("shop.client.com.lk"), "client.com.lk")
        self.assertEqual(passive._registrable("api.portal.co.uk"), "portal.co.uk")
        self.assertEqual(passive._registrable("sub.vu.edu.au"), "vu.edu.au")
        self.assertEqual(passive._registrable("www.example.com"), "example.com")
        self.assertEqual(passive._registrable("93.184.216.34"), "93.184.216.34")

    def test_scope_and_redirect_ssrf_guards(self):
        enf = ScopeEnforcer(["target.test"], allow_private=False)
        self.assertTrue(enf.check_target("api.target.test"))
        with self.assertRaises(ScopeViolation):
            enf.check_target("evil.com")
        with self.assertRaises(ScopeViolation):
            enf.check_target("127.0.0.1")

        # Redirect to non-HTTP scheme must be refused.
        store = FindingStore()
        sess = MagicMock()
        sess.get.return_value = _FakeResp(302, headers={"location": "file:///etc/passwd"})
        with patch.object(enf, "check_resolved", return_value=["93.184.216.34"]):
            with self.assertRaises(requests.RequestException):
                passive._safe_get(sess, "https://target.test", store, enf)
        self.assertTrue(any("non-HTTP" in f.title for f in store.all()))

        # Redirect to globally blocked domain (e.g. google.com) must be refused.
        store2 = FindingStore()
        sess.get.return_value = _FakeResp(302, headers={"location": "https://metadata.google.com/"})
        with patch.object(enf, "check_resolved", return_value=["93.184.216.34"]):
            with self.assertRaises(requests.RequestException):
                passive._safe_get(sess, "https://target.test", store2, enf)
        self.assertTrue(any("protected domain" in f.title for f in store2.all()))

    def test_spa_false_positive_rejection_and_dotenv_redaction(self):
        spa_html = "<!DOCTYPE html><html><body><div id='root'></div></body></html>"
        real_env = "DB_PASSWORD=super_secret_prod_pw_123\nSTRIPE_KEY=sk_live_abcdefghijk\n"

        # 1) SPA catch-all returning 200 HTML for /.env and /.git/config
        store_spa = FindingStore()
        sess_spa = MagicMock()
        sess_spa.get.return_value = _FakeResp(200, text=spa_html, headers={"content-type": "text/html"})
        passive._well_known("https://target.test", sess_spa, store_spa, enforcer=None)
        crits = [f for f in store_spa.all() if f.severity in ("high", "critical")]
        self.assertEqual(crits, [], "SPA HTML should never trigger critical/high exposure")

        # 2) Real /.env leaks keys — must flag critical AND redact raw secret values
        store_real = FindingStore()
        sess_real = MagicMock()

        def _side_effect(url, **kw):
            if url.endswith("/.env"):
                return _FakeResp(200, text=real_env, headers={"content-type": "text/plain"}, url=url)
            return _FakeResp(404, text="", url=url)

        sess_real.get.side_effect = _side_effect
        wk = passive._well_known("https://target.test", sess_real, store_real, enforcer=None)
        crit_envs = [f for f in store_real.all() if f.severity == "critical" and f.title == "Exposed .env"]
        self.assertEqual(len(crit_envs), 1)
        self.assertNotIn("super_secret_prod_pw_123", crit_envs[0].detail)
        self.assertNotIn("super_secret_prod_pw_123", json.dumps(wk))
        self.assertIn("DB_PASSWORD=<redacted", crit_envs[0].detail)

    def test_waf_cors_and_js_bundle_surface(self):
        store = FindingStore()
        hdrs = {
            "server": "cloudflare",
            "cf-ray": "8888abc-CMB",
            "strict-transport-security": "max-age=0",
            "content-security-policy": "default-src * 'unsafe-inline' 'unsafe-eval'",
        }
        wafs = surface.detect_waf("target.test", hdrs, store)
        self.assertIn("Cloudflare", wafs)

        def _fake_cors_get(url, **kw):
            origin = (kw.get("headers") or {}).get("Origin", "")
            return _FakeResp(200, text="ok", headers={
                "Access-Control-Allow-Origin": origin,
                "Access-Control-Allow-Credentials": "true",
            }), []

        surface.audit_header_values_and_cors("https://target.test", "target.test", hdrs, _fake_cors_get, store)
        titles = {f.title for f in store.all()}
        self.assertIn("HSTS disabled (max-age=0)", titles)
        self.assertIn("Weak Content-Security-Policy directives", titles)
        self.assertIn("Arbitrary CORS origin reflection with credentials", titles)

        # JS surface + sourcemap + secret redaction
        html_doc = '<script src="/static/app.js"></script><script src="https://www.googletagmanager.com/gtm.js"></script>'
        js_code = (
            'const api = "/api/v2/users/export";\n'
            'const bucket = "https://zeylon-assets.s3.amazonaws.com";\n'
            'const aws = "AKIAIOSFODNN7EXAMPLE";\n'
            '//# sourceMappingURL=app.js.map\n'
        )
        map_code = '{"version":3,"sources":["src/App.tsx"],"mappings":"AAAA"}'

        def _fake_js_get(url, **kw):
            if url.endswith("/static/app.js"):
                r = _FakeResp(200, text=js_code, url=url)
                r._bounded_text = js_code
                return r, []
            if url.endswith("/static/app.js.map"):
                r = _FakeResp(200, text=map_code, url=url)
                r._bounded_text = map_code
                return r, []
            return _FakeResp(404, url=url), []

        enf = ScopeEnforcer(["target.test"])
        js_res = surface.analyze_js_surface("https://target.test", "target.test", html_doc, _fake_js_get, enf, store)
        self.assertIn("/api/v2/users/export", js_res["endpoints"])
        self.assertIn("https://zeylon-assets.s3.amazonaws.com", js_res["buckets"])
        self.assertEqual(len(js_res["sourcemaps"]), 1)
        self.assertEqual(len(js_res["secrets"]), 1)
        self.assertNotIn("AKIAIOSFODNN7EXAMPLE", json.dumps(js_res["secrets"]))

    def test_ai_citation_enforcement(self):
        with patch.object(config, "GOOGLE_API_KEY", "gkey1"):
            ai = AIBackend("gemini")

            def _mock_post(url, **kw):
                return _FakeResp(200, text=json.dumps({
                    "candidates": [{"content": {"parts": [{"text": json.dumps({
                        "overall_risk": "medium",
                        "executive_summary": "Summary text.",
                        "info_assessment": "Info text.",
                        "issues": [
                            {"title": "Real issue", "severity": "medium", "explanation": "Valid", "cited": ["F-001"], "recommendation": "Fix"},
                            {"title": "Hallucinated CVE-2099-9999", "severity": "critical", "explanation": "Fake", "cited": ["F-999"], "recommendation": "None"},
                        ],
                        "attack_surface": ["1 open port"],
                    })}]}}]
                }))

            store = FindingStore()
            store.add("http-headers", "Missing header: content-security-policy", "target.test", "No CSP", severity="medium")
            with patch("requests.post", side_effect=_mock_post):
                res = assessor.assess("https://target.test", store, ai)

            self.assertEqual(len(res["issues"]), 1)
            self.assertEqual(res["issues"][0]["title"], "Real issue")
            self.assertEqual(res["dropped_uncited_issues"], 1)

    def test_diff_and_interactive_html_report(self):
        with tempfile.TemporaryDirectory() as tmp:
            out_dir = Path(tmp)
            c = consent.ConsentRecord("enuka", ["target.test"], "passive", True, "flag", "2026-12-18T00:00:00Z")

            s1 = FindingStore()
            s1.add("subdomains", "Subdomains from crt.sh", "target.test", "1 sub", data={"subdomains": ["a.target.test"]})
            s1.add("http-headers", "Missing header: x-frame-options", "target.test", "No XFO", severity="low")
            a1 = assessor.assess("https://target.test", s1, None)
            r1 = report.build("https://target.test", s1, a1, c, {"mode": "passive"})
            p1 = report.write_all(r1, out_dir, s1)

            # Second scan: XFO fixed, new subdomain + new exposed port added
            s2 = FindingStore()
            s2.add("subdomains", "Subdomains from crt.sh", "target.test", "2 subs",
                   data={"subdomains": ["a.target.test", "admin.target.test"]})
            s2.add("ports", "Open port 6379/tcp", "target.test", "Service: redis", severity="medium", data={"port": 6379})
            a2 = assessor.assess("https://target.test", s2, None)

            prev_path = diff.resolve_previous("latest", "https://target.test", out_dir)
            self.assertEqual(prev_path, p1["json"])
            d = diff.compute_diff(s2.to_list(), a2["overall_risk"], diff.load_report(prev_path), prev_path.name)
            self.assertEqual(d["new_subdomains"], ["admin.target.test"])
            self.assertEqual(d["new_ports"], [6379])
            self.assertEqual(len(d["added"]), 1)
            self.assertEqual(len(d["removed"]), 1)

            r2 = report.build("https://target.test", s2, a2, c, {"mode": "full"}, diff_data=d)
            p2 = report.write_all(r2, out_dir, s2)
            html_out = p2["html"].read_text(encoding="utf-8")
            self.assertIn('id="finding-F-002"', html_out)
            self.assertIn('class="cite-chip"', html_out)
            self.assertIn("Attack-surface drift", html_out)

    def test_active_httpx_feeds_nuclei_targets(self):
        store = FindingStore()
        enf = ScopeEnforcer(["target.test"])
        fake_httpx_out = (
            '{"url":"https://target.test","status_code":200,"tech":["Nginx"]}\n'
            '{"url":"https://api.target.test","status_code":200,"tech":["FastAPI"]}\n'
        )
        seen_nuclei_targets = []

        def _fake_run(argv, timeout=None, input_text=None):
            tool = argv[0]
            res = MagicMock(ran=True, returncode=0, stderr="", timed_out=False, note="")
            if tool == "subfinder":
                res.stdout = "api.target.test\ndev.target.test\n"
            elif tool == "httpx":
                res.stdout = fake_httpx_out
            elif tool == "nuclei":
                if "-l" in argv:
                    idx = argv.index("-l") + 1
                    seen_nuclei_targets.extend(Path(argv[idx]).read_text(encoding="utf-8").splitlines())
                res.stdout = ""
            else:
                res.stdout = ""
            return res

        # Planner gave nuclei before subfinder/httpx — run_active must reorder dependencies automatically.
        with patch("recon.tools.run", side_effect=_fake_run):
            active.run_active("target.test", "https://target.test", enf, store, ["nuclei", "httpx", "subfinder"])

        self.assertIn("https://api.target.test", seen_nuclei_targets)
        self.assertIn("https://target.test", seen_nuclei_targets)

    def test_streaming_tool_runner_and_live_progress_callbacks(self):
        from recon import tools as rtools

        # 1) Real subprocess streaming + heartbeat tick via python -c
        py = Path(sys.executable).name.replace(".exe", "")
        if rtools.have(sys.executable) or rtools.have(py):
            exe = sys.executable if rtools.have(sys.executable) else py
            lines_seen: list[str] = []
            ticks_seen: list[float] = []
            code = (
                "import sys, time; "
                "print('hit-1', flush=True); "
                "time.sleep(0.35); "
                "print('hit-2', flush=True)"
            )
            res = rtools.run(
                [exe, "-c", code],
                timeout=10,
                on_line=lines_seen.append,
                on_tick=ticks_seen.append,
                tick_interval=0.15,
            )
            self.assertTrue(res.ran)
            self.assertFalse(res.timed_out)
            self.assertEqual(lines_seen, ["hit-1", "hit-2"])
            self.assertGreaterEqual(len(ticks_seen), 1)

        # 2) Passive progress emits 12 start + 12 done events in order
        p_events: list[dict] = []
        p_store = FindingStore()
        with (
            patch("recon.passive._dns", return_value={"A": ["93.184.216.34"]}),
            patch("recon.passive._whois_lookup", return_value={"registrar": "IANA"}),
            patch("recon.passive._tls", return_value={"protocol": "TLSv1.3"}),
            patch("recon.passive._http_fingerprint", return_value={"status": 200, "_body": ""}),
            patch("recon.passive._email_security", return_value={"spf": ["v=spf1 -all"], "dmarc": []}),
            patch("recon.passive._well_known", return_value={}),
            patch("recon.passive._crtsh", return_value=["api.target.test"]),
            patch("recon.passive._wayback", return_value=[]),
            patch("recon.surface.analyze_js_surface", return_value={"scripts": [], "endpoints": []}),
            patch("recon.surface.check_subdomain_takeovers", return_value=[]),
            patch("recon.passive._shodan", return_value={}),
            patch("recon.passive._virustotal", return_value={}),
        ):
            passive.run_passive("target.test", "https://target.test", p_store, progress=p_events.append)

        starts = [e for e in p_events if e["event"] == "start"]
        dones = [e for e in p_events if e["event"] == "done"]
        self.assertEqual(len(starts), 12)
        self.assertEqual(len(dones), 12)
        self.assertEqual([e["idx"] for e in starts], list(range(1, 13)))

        # 3) Active progress streams live hits + nuclei alerts as lines arrive
        a_events: list[dict] = []
        a_store = FindingStore()
        enf = ScopeEnforcer(["target.test"])

        def _fake_stream_run(argv, timeout=None, input_text=None, on_line=None, on_tick=None):
            tool = argv[0]
            res = MagicMock(ran=True, returncode=0, stderr="", timed_out=False, note="")
            if tool == "subfinder":
                out = "api.target.test\n"
            elif tool == "httpx":
                out = '{"url":"https://api.target.test","status_code":200,"tech":["FastAPI"]}\n'
            elif tool == "nuclei":
                out = '{"template-id":"missing-hsts","matched-at":"https://api.target.test","info":{"name":"Missing HSTS","severity":"medium"}}\n'
            else:
                out = ""
            if on_line:
                for ln in out.splitlines():
                    on_line(ln)
            res.stdout = out
            return res

        with patch("recon.tools.run", side_effect=_fake_stream_run):
            active.run_active(
                "target.test", "https://target.test", enf, a_store,
                ["subfinder", "httpx", "nuclei"], progress=a_events.append,
            )

        kinds = [e["event"] for e in a_events]
        self.assertIn("live", kinds)
        self.assertIn("alert", kinds)
        alerts = [e for e in a_events if e["event"] == "alert"]
        self.assertEqual(alerts[0]["severity"], "medium")
        self.assertIn("Missing HSTS", alerts[0]["text"])


if __name__ == "__main__":
    unittest.main()
