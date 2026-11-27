import unittest
import re
from unittest.mock import patch
from types import SimpleNamespace

from auditor import WEIGHTS, _cookie_records, _disclosure_records, _header_checks, _score, normalize_url
from html_report import write_report
from models import Check, SiteAudit
from pdf_report import build_pdf_report


class AuditorTests(unittest.TestCase):
    def test_normalize_url_defaults_to_https_and_rejects_other_schemes(self):
        self.assertEqual(normalize_url("example.org"), "https://example.org")
        with self.assertRaises(ValueError):
            normalize_url("ftp://example.org")

    def test_score_excludes_not_applicable_checks(self):
        checks = [Check("ok", "PASS", "", 10, 10), Check("skip", "N/A", "", 90, 0)]
        self.assertEqual(_score(checks), 100.0)

    def test_http_to_https_redirect_is_detected(self):
        redirect = SimpleNamespace(
            status_code=302,
            url="http://example.org",
            headers={"Location": "https://example.org/"},
        )
        checks = _header_checks(
            "http://example.org", "https://example.org/", {}, [redirect], [],
            {"ok": True, "version": "TLSv1.3"},
        )

        redirect_check = next(check for check in checks if check.name == "Redirection HTTP vers HTTPS")
        self.assertEqual(redirect_check.status, "PASS")
        self.assertIn("HTTP 302", redirect_check.detail)
        self.assertIn("https://example.org/", redirect_check.detail)

    def test_server_disclosure_detects_versions_and_recommends_mitigation(self):
        findings = _disclosure_records({"Server": "nginx/1.24.0", "X-Powered-By": "PHP/8.2.1"})

        self.assertTrue(findings["Server"]["has_version"])
        self.assertTrue(findings["X-Powered-By"]["has_version"])
        self.assertEqual(findings["Server"]["status"], "WARNING")
        self.assertIn("Masquer", findings["Server"]["recommendation"])
        self.assertIn("Supprimer", findings["X-Powered-By"]["recommendation"])

    def test_html_report_contains_individual_and_comparative_results(self):
        from tempfile import TemporaryDirectory
        from pathlib import Path

        results = [SiteAudit("https://one.example", score=80), SiteAudit("https://two.example", score=90)]
        with TemporaryDirectory() as directory:
            output = Path(directory) / "report.html"
            write_report(results, str(output))
            document = output.read_text(encoding="utf-8")

        self.assertIn("Comparaison", document)
        self.assertIn("https://one.example", document)
        self.assertIn("https://two.example", document)

    def test_html_and_pdf_share_report_sections_and_long_rows_wrap(self):
        from tempfile import TemporaryDirectory
        from pathlib import Path

        long_url = "https://example.org/" + "security-path-" * 35
        result = SiteAudit(
            initial_url=long_url,
            final_url=long_url,
            score=72.5,
            status_code=200,
            checks=[Check("HSTS", "FAIL", "Missing policy. " * 140, 10, 0)],
            cookies=[{"name": "session", "secure": True, "httponly": True, "samesite": "lax"}],
            disclosures={"Server": {"value": "nginx", "has_version": False, "recommendation": "Hide the server banner."}},
            tls={"ok": True, "version": "TLSv1.3", "subject": "example.org", "issuer": "Example CA", "hostname_verified": True},
        )
        with TemporaryDirectory() as directory:
            html_path = Path(directory) / "report.html"
            write_report([result], str(html_path))
            html = html_path.read_text(encoding="utf-8")
        pdf = build_pdf_report([result])

        for section in ("Contrôles de sécurité", "Cookies", "Connexion TLS", "Divulgation d’informations", "Redirections"):
            self.assertIn(section, html)
        self.assertIn("Recommandation</th>", html)
        self.assertTrue(pdf.startswith(b"%PDF-"))
        self.assertIn(b"/Font", pdf)
        pages = len(re.findall(rb"/Type\s*/Page\b", pdf))
        self.assertGreaterEqual(pages, 2)

    def test_cookie_parser_discards_cookie_values(self):
        raw_headers = SimpleNamespace(headers=SimpleNamespace(getlist=lambda _: ["session=private-value; Secure; HttpOnly; SameSite=Lax"]))
        response = SimpleNamespace(raw=raw_headers)

        records = _cookie_records(response)

        self.assertEqual(records, [{"name": "session", "secure": True, "httponly": True, "samesite": "lax"}])
        self.assertNotIn("value", records[0])

    def test_cookie_values_are_not_rendered_and_cookie_score_is_partial(self):
        headers = {"Content-Security-Policy": "default-src 'self'", "X-Content-Type-Options": "nosniff"}
        cookies = [{"name": "session", "secure": True, "httponly": False, "samesite": "lax"}]
        checks = _header_checks(
            "https://example.org", "https://example.org", headers, [], cookies,
            {"ok": True, "version": "TLSv1.3"},
        )
        cookie_check = next(check for check in checks if check.name == "Attributs des cookies")
        self.assertEqual(cookie_check.status, "PARTIAL")
        self.assertAlmostEqual(cookie_check.points, WEIGHTS[cookie_check.name] * 2 / 3)

        result = SiteAudit("https://example.org", cookies=cookies)
        with patch("html_report.datetime") as clock:
            clock.now.return_value.astimezone.return_value.strftime.return_value = "test"
            with self.subTest("HTML does not include cookie values"):
                from tempfile import TemporaryDirectory
                from pathlib import Path

                with TemporaryDirectory() as directory:
                    output = Path(directory) / "report.html"
                    write_report([result], str(output))
                    document = output.read_text(encoding="utf-8")
                    self.assertNotIn("secret-value", document)
                    self.assertIn("session", document)


if __name__ == "__main__":
    unittest.main()
