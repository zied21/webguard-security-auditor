import io
import json
import re
import tempfile
import time
import unittest
from datetime import datetime, timezone
from pathlib import Path
from unittest.mock import patch

from models import SiteAudit
from web_app.app import create_app


class WebAppTests(unittest.TestCase):
    def setUp(self):
        temporary_directory = tempfile.TemporaryDirectory()
        self.addCleanup(temporary_directory.cleanup)
        self.app = create_app({
            "TESTING": True,
            "AUDIT_STORAGE": temporary_directory.name,
            "AUDIT_WORKERS": 2,
            "AUDIT_JOB_WORKERS": 1,
        })
        executor = self.app.extensions["webguard_executor"]
        self.addCleanup(executor.shutdown, wait=True)
        self.client = self.app.test_client()

    def wait_for_audit(self, audit_id):
        deadline = time.monotonic() + 4
        while time.monotonic() < deadline:
            response = self.client.get(f"/api/audits/{audit_id}")
            payload = response.get_json()
            if payload["status"] != "running":
                return payload
            time.sleep(0.01)
        self.fail("Audit did not finish in time")

    @staticmethod
    def fake_audit(url, timeout):
        if not 0 < timeout <= 12:
            raise AssertionError("Audit timeout is outside the configured range")
        return SiteAudit(
            initial_url=url,
            final_url=url,
            status_code=200,
            score=88.0,
            disclosures={
                "Server": {"value": "nginx/1.24.0", "has_version": True, "status": "WARNING", "recommendation": "Masquer la version."},
                "X-Powered-By": {"value": "", "has_version": False, "status": "PASS", "recommendation": "Absent."},
            },
        )

    def test_dashboard_pages_render(self):
        for path in ("/", "/audit/new", "/reports"):
            with self.subTest(path=path):
                response = self.client.get(path)
                self.assertEqual(response.status_code, 200)
                self.assertIn(b"WebGuard", response.data)

    def test_submission_validates_urls_and_rejects_non_txt_uploads(self):
        bad_url = self.client.post("/api/audits", json={"urls": ["ftp://example.org"]})
        self.assertEqual(bad_url.status_code, 400)

        bad_file = self.client.post(
            "/api/audits",
            data={"file": (io.BytesIO(b"https://example.org"), "sites.csv")},
            content_type="multipart/form-data",
        )
        self.assertEqual(bad_file.status_code, 400)
        self.assertIn("TXT", bad_file.get_json()["error"])

    def test_txt_upload_creates_audit_and_persists_results(self):
        with patch("web_app.app.audit_site", side_effect=self.fake_audit):
            response = self.client.post(
                "/api/audits",
                data={"file": (io.BytesIO(b"https://one.example\n\n# ignored\nhttp://two.example\n"), "sites.txt")},
                content_type="multipart/form-data",
            )
            self.assertEqual(response.status_code, 202)
            job = self.wait_for_audit(response.get_json()["id"])

        self.assertEqual(job["status"], "completed")
        self.assertEqual([item["initial_url"] for item in job["results"]], ["https://one.example", "http://two.example"])
        self.assertTrue(all("private-value" not in json.dumps(item) for item in job["results"]))

    def test_json_audit_creates_comparative_and_individual_reports(self):
        with patch("web_app.app.audit_site", side_effect=self.fake_audit):
            response = self.client.post("/api/audits", json={"urls": ["one.example", "two.example"]})
            self.assertEqual(response.status_code, 202)
            audit_id = response.get_json()["id"]
            job = self.wait_for_audit(audit_id)

        self.assertEqual(job["status"], "completed")
        storage = Path(self.app.config["AUDIT_STORAGE"])
        global_report = storage / "reports" / f"global_{audit_id}.html"
        self.assertTrue(global_report.is_file())
        self.assertIn("https://one.example", global_report.read_text(encoding="utf-8"))
        self.assertIn("https://two.example", global_report.read_text(encoding="utf-8"))
        reports_page = self.client.get("/reports")
        self.assertEqual(reports_page.status_code, 200)
        self.assertIn("RAPPORT COMPARATIF".encode("utf-8"), reports_page.data)
        reports_page.close()
        generated_html = self.client.get(f"/reports/{audit_id}/global")
        generated_pdf = self.client.get(f"/reports/{audit_id}/global.pdf")
        self.assertEqual(generated_html.status_code, 200)
        self.assertIn(b"Comparaison des sites", generated_html.data)
        for section in ("Contrôles de sécurité", "Cookies", "Connexion TLS", "Divulgation d’informations", "Redirections"):
            self.assertIn(section.encode(), generated_html.data)
        self.assertEqual(generated_pdf.status_code, 200)
        self.assertEqual(generated_pdf.mimetype, "application/pdf")
        self.assertTrue(generated_pdf.data.startswith(b"%PDF-"))
        self.assertIn("attachment", generated_pdf.headers.get("Content-Disposition", ""))
        self.assertIn(b"/Font", generated_pdf.data)
        generated_html.close()
        generated_pdf.close()
        for path in (
            f"/reports/{audit_id}/global",
            f"/reports/{audit_id}/site/1",
            f"/results/{audit_id}",
        ):
            with self.subTest(path=path):
                response = self.client.get(path)
                self.assertEqual(response.status_code, 200)
                response.close()

    def test_public_archive_view_and_pdf_download_need_no_admin_token(self):
        class Archive:
            document = {
                "report_id": "a" * 32,
                "audit_id": "b" * 32,
                "audit_date": datetime.now(timezone.utc),
                "report_type": "individual",
                "target_url": "https://example.org",
                "target_urls": ["https://example.org"],
                "scan_results": [{"initial_url": "https://example.org", "final_url": "https://example.org", "status_code": 200, "score": 88.0, "checks": [], "disclosures": {}, "tls": {}}],
                "generated_report_content": "<!doctype html><title>Archived test report</title>",
                "risk_score": 12.0,
                "score": 88.0,
                "site_count": 1,
            }

            def ping(self):
                return None

            def search(self, *args):
                return [self.document]

            def audit_ids(self):
                return {self.document["audit_id"]}

            def get(self, report_id):
                return self.document if report_id == self.document["report_id"] else None

        self.app.extensions["webguard_report_archive"] = Archive()
        page = self.client.get("/reports")
        self.assertEqual(page.status_code, 200)
        self.assertIn(b"https://example.org", page.data)
        self.assertNotIn(b'name="admin_token"', page.data)
        self.assertNotIn(b"WEBGUARD_ADMIN_TOKEN", page.data)

        html = self.client.get(f"/database/reports/{'a' * 32}")
        self.assertEqual(html.status_code, 200)
        self.assertIn("text/html", html.content_type)
        pdf = self.client.get(f"/database/reports/{'a' * 32}.pdf")
        self.assertEqual(pdf.status_code, 200)
        self.assertEqual(pdf.mimetype, "application/pdf")
        self.assertTrue(pdf.data.startswith(b"%PDF-"))
        self.assertIn("attachment", pdf.headers.get("Content-Disposition", ""))

    def test_archive_mutations_require_admin_and_csrf(self):
        self.app.config["WEBGUARD_ADMIN_TOKEN"] = "test-admin-token-that-is-long-enough-123456"
        unauthorized_delete = self.client.post(f"/database/reports/{'a' * 32}/delete")
        unauthorized_migration = self.client.post("/database/migrate")
        self.assertEqual(unauthorized_delete.status_code, 403)
        self.assertEqual(unauthorized_migration.status_code, 403)

        login_page = self.client.get("/admin/login")
        csrf = re.search(rb'name="csrf" value="([^"]+)"', login_page.data).group(1).decode()
        rejected = self.client.post("/admin/login", data={"csrf": csrf, "admin_token": "wrong"})
        self.assertEqual(rejected.status_code, 302)
        self.assertTrue(rejected.headers["Location"].endswith("/admin/login"))
        login_page = self.client.get("/admin/login")
        csrf = re.search(rb'name="csrf" value="([^"]+)"', login_page.data).group(1).decode()
        accepted = self.client.post("/admin/login", data={"csrf": csrf, "admin_token": self.app.config["WEBGUARD_ADMIN_TOKEN"]})
        self.assertEqual(accepted.status_code, 302)
        cookie = accepted.headers.get("Set-Cookie", "")
        self.assertIn("HttpOnly", cookie)
        self.assertIn("SameSite=Lax", cookie)
        self.assertNotIn(self.app.config["WEBGUARD_ADMIN_TOKEN"], cookie)
        reports = self.client.get("/reports")
        self.assertIn("Session administrateur".encode(), reports.data)
        self.assertNotIn(self.app.config["WEBGUARD_ADMIN_TOKEN"].encode(), reports.data)

    def test_reports_page_hides_mongodb_archive_status_when_connected_or_disconnected(self):
        forbidden_texts = [
            "ARCHIVE DES RAPPORTS",
            "audit_db.reports",
            "Archive indisponible",
            "Archive momentanément indisponible",
            "Les rapports locaux restent consultables",
            "Stockage persistant actif",
            "Connectée",
        ]

        # Disconnected state
        disconnected_page = self.client.get("/reports")
        self.assertEqual(disconnected_page.status_code, 200)
        for text in forbidden_texts:
            self.assertNotIn(text.encode("utf-8"), disconnected_page.data)
        disconnected_page.close()

        # Connected state
        class Archive:
            document = {
                "report_id": "c" * 32,
                "audit_id": "d" * 32,
                "audit_date": datetime.now(timezone.utc),
                "report_type": "individual",
                "target_url": "https://connected.example",
                "target_urls": ["https://connected.example"],
                "scan_results": [],
                "generated_report_content": "<!doctype html><title>Connected test report</title>",
                "risk_score": 10.0,
                "score": 90.0,
                "site_count": 1,
            }

            def ping(self):
                return None

            def search(self, *args):
                return [self.document]

            def audit_ids(self):
                return {self.document["audit_id"]}

        self.app.extensions["webguard_report_archive"] = Archive()
        connected_page = self.client.get("/reports")
        self.assertEqual(connected_page.status_code, 200)
        self.assertIn(b"https://connected.example", connected_page.data)
        for text in forbidden_texts:
            self.assertNotIn(text.encode("utf-8"), connected_page.data)
        connected_page.close()


if __name__ == "__main__":
    unittest.main()
