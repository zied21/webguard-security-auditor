from __future__ import annotations

import json
import io
import logging
import os
import re
import secrets
import threading
import time
import uuid
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import asdict
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

from flask import Flask, abort, flash, jsonify, redirect, render_template, request, send_file, session, url_for
from flask.sessions import SessionInterface, SessionMixin
from werkzeug.datastructures import CallbackDict

from auditor import audit_site, normalize_url
from html_report import write_report
from models import Check, SiteAudit
from pdf_report import build_pdf_report
from report_archive import ReportArchive


logger = logging.getLogger(__name__)
AUDIT_ID_PATTERN = re.compile(r"^[0-9a-f]{32}$")
MAX_UPLOAD_BYTES = 64 * 1024


class _ServerSession(CallbackDict, SessionMixin):
    def __init__(self, initial: dict[str, Any] | None = None, sid: str | None = None):
        def on_update(_: dict[str, Any]) -> None:
            self.modified = True

        super().__init__(initial, on_update)
        self.sid = sid
        self.modified = False
        self.new = sid is None


class _ServerSessionInterface(SessionInterface):
    """Opaque browser cookie with session values held in this server process."""

    session_class = _ServerSession

    def open_session(self, app: Flask, request):
        sid = request.cookies.get(self.get_cookie_name(app))
        if sid:
            store = app.extensions["webguard_sessions"]
            lock = app.extensions["webguard_sessions_lock"]
            with lock:
                saved = store.get(sid)
                if saved:
                    values, expires = saved
                    if expires is None or expires > time.time():
                        return self.session_class(dict(values), sid)
                    store.pop(sid, None)
        return self.session_class()

    def save_session(self, app: Flask, session_obj, response) -> None:
        cookie_name = self.get_cookie_name(app)
        store = app.extensions["webguard_sessions"]
        lock = app.extensions["webguard_sessions_lock"]
        if not session_obj:
            if session_obj.modified and session_obj.sid:
                with lock:
                    store.pop(session_obj.sid, None)
                response.delete_cookie(cookie_name, path=self.get_cookie_path(app), domain=self.get_cookie_domain(app), secure=self.get_cookie_secure(app), httponly=self.get_cookie_httponly(app), samesite=self.get_cookie_samesite(app))
            return
        if session_obj.new or session_obj.sid is None:
            session_obj.sid = secrets.token_urlsafe(32)
        expires = self.get_expiration_time(app, session_obj)
        with lock:
            store[session_obj.sid] = (dict(session_obj), expires.timestamp() if expires else None)
        response.set_cookie(cookie_name, session_obj.sid, expires=expires, httponly=self.get_cookie_httponly(app), domain=self.get_cookie_domain(app), path=self.get_cookie_path(app), secure=self.get_cookie_secure(app), samesite=self.get_cookie_samesite(app))
RECOMMENDATIONS = {
    "Redirection HTTP vers HTTPS": "Configurez une redirection permanente HTTP vers HTTPS et vérifiez la destination finale.",
    "HSTS": "Ajoutez Strict-Transport-Security avec un max-age adapté; activez includeSubDomains uniquement après vérification.",
    "Content-Security-Policy": "Définissez une CSP restrictive adaptée aux ressources réellement utilisées et réduisez les directives permissives.",
    "X-Content-Type-Options": "Définissez X-Content-Type-Options: nosniff.",
    "Referrer-Policy": "Définissez une politique de référent prudente, par exemple strict-origin-when-cross-origin.",
    "Protection contre les frames": "Définissez X-Frame-Options: DENY/SAMEORIGIN ou une directive CSP frame-ancestors restrictive.",
    "Attributs des cookies": "Ajoutez Secure, HttpOnly et SameSite aux cookies selon leur usage.",
    "Certificat TLS": "Renouvelez ou corrigez le certificat et sa chaîne de confiance; vérifiez que le nom de domaine correspond.",
    "Version TLS": "Configurez le serveur pour négocier TLS 1.2 ou TLS 1.3.",
}


def _result_from_dict(data: dict[str, Any]) -> SiteAudit:
    result_data = dict(data)
    result_data["checks"] = [Check(**check) for check in result_data.get("checks", [])]
    return SiteAudit(**result_data)


def _create_report_files(
    app: Flask, audit_id: str, results: list[SiteAudit], job: dict[str, Any], *, preserve_existing: bool = False
) -> dict[str, str]:
    report_dir = Path(app.config["AUDIT_STORAGE"]) / "reports"
    report_dir.mkdir(parents=True, exist_ok=True)
    global_path = report_dir / f"global_{audit_id}.html"
    if not preserve_existing or not global_path.is_file():
        write_report(results, str(global_path), job.get("finished_at") or job.get("created_at"))
    html_by_key = {"comparative": global_path.read_text(encoding="utf-8")}
    for index, result in enumerate(results, start=1):
        site_path = report_dir / f"site_{audit_id}_{index}.html"
        if not preserve_existing or not site_path.is_file():
            write_report([result], str(site_path), job.get("finished_at") or job.get("created_at"))
        html_by_key[f"individual:{index}"] = site_path.read_text(encoding="utf-8")
    return html_by_key


def _connect_report_archive(app: Flask) -> ReportArchive | None:
    archive: ReportArchive | None = app.extensions.get("webguard_report_archive")
    if archive is not None:
        return archive
    uri = app.config.get("MONGODB_URI", "")
    if not uri:
        return None
    try:
        archive = ReportArchive(uri, "audit_db")
        app.extensions["webguard_report_archive"] = archive
        app.extensions["webguard_mongo_connected"] = True
        app.extensions["webguard_mongo_error"] = ""
        return archive
    except Exception as error:
        logger.error("MongoDB connection failed (%s)", type(error).__name__)
        app.extensions["webguard_mongo_connected"] = False
        app.extensions["webguard_mongo_error"] = "MongoDB n’est pas joignable. Les rapports locaux restent disponibles en attente de migration."
        return None


def _run_audit(app: Flask, audit_id: str) -> None:
    storage = Path(app.config["AUDIT_STORAGE"])
    lock: threading.RLock = app.extensions["webguard_lock"]
    job_path = storage / f"{audit_id}.json"
    try:
        with lock:
            job = json.loads(job_path.read_text(encoding="utf-8"))
        urls = job["urls"]
        results: list[dict[str, Any] | None] = [None] * len(urls)
        with ThreadPoolExecutor(max_workers=min(app.config["AUDIT_WORKERS"], len(urls))) as pool:
            futures = {pool.submit(audit_site, url, app.config["AUDIT_TIMEOUT"]): index for index, url in enumerate(urls)}
            for future in as_completed(futures):
                index = futures[future]
                try:
                    result = future.result()
                except Exception:
                    logger.exception("Unexpected audit failure for %s", urls[index])
                    result = SiteAudit(initial_url=urls[index], error="Audit impossible en raison d’une erreur interne.")
                results[index] = asdict(result)
                with lock:
                    job["results"] = [item for item in results if item is not None]
                    job["completed"] = sum(item is not None for item in results)
                    _save_job(job_path, job)

        complete_results = [_result_from_dict(item) for item in results if item is not None]
        with lock:
            job["results"] = [asdict(result) for result in complete_results]
            job["completed"] = len(complete_results)
            job["finished_at"] = datetime.now(timezone.utc).isoformat()
        html_by_key = _create_report_files(app, audit_id, complete_results, job)
        archive = _connect_report_archive(app)
        if archive is None:
            job["archive_status"] = "pending"
            job["archive_error"] = app.extensions.get("webguard_mongo_error", "MongoDB indisponible")
        else:
            try:
                archive.save_audit(job, html_by_key)
                job["archive_status"] = "saved"
                job.pop("archive_error", None)
            except Exception as error:
                logger.error("Could not persist audit %s in MongoDB (%s)", audit_id, type(error).__name__)
                job["archive_status"] = "pending"
                job["archive_error"] = "Échec d’archivage MongoDB. Utilisez le bouton de migration/réessai dans Rapports."
        with lock:
            job["status"] = "completed"
            _save_job(job_path, job)
    except Exception:
        logger.exception("Could not finish audit job %s", audit_id)
        with lock:
            try:
                job = json.loads(job_path.read_text(encoding="utf-8"))
                job["status"] = "failed"
                job["error"] = "Le rapport n’a pas pu être finalisé. Consultez les journaux du serveur."
                _save_job(job_path, job)
            except (OSError, json.JSONDecodeError):
                pass


def _save_job(path: Path, job: dict[str, Any]) -> None:
    temporary_path = path.with_suffix(".tmp")
    temporary_path.write_text(json.dumps(job, ensure_ascii=False), encoding="utf-8")
    temporary_path.replace(path)


def create_app(test_config: dict[str, Any] | None = None) -> Flask:
    app = Flask(__name__, template_folder="templates", static_folder="static")
    app.config.from_mapping(
        SECRET_KEY=os.environ.get("WEBGUARD_SECRET_KEY") or secrets.token_hex(32),
        AUDIT_STORAGE=os.environ.get("WEBGUARD_DATA_DIR") or str(Path(app.instance_path) / "webguard"),
        AUDIT_TIMEOUT=8.0,
        AUDIT_WORKERS=5,
        AUDIT_JOB_WORKERS=1,
        MAX_AUDIT_SITES=30,
        MAX_CONTENT_LENGTH=MAX_UPLOAD_BYTES,
        MONGODB_URI=os.environ.get("MONGODB_URI", ""),
        MONGODB_DATABASE="audit_db",
        WEBGUARD_ADMIN_TOKEN=os.environ.get("WEBGUARD_ADMIN_TOKEN", ""),
        SESSION_COOKIE_HTTPONLY=True,
        SESSION_COOKIE_SAMESITE="Lax",
        SESSION_COOKIE_SECURE=os.environ.get("WEBGUARD_COOKIE_SECURE", "0").lower() in {"1", "true", "yes"},
        PERMANENT_SESSION_LIFETIME=timedelta(hours=8),
    )
    if test_config:
        app.config.update(test_config)

    app.session_interface = _ServerSessionInterface()

    storage = Path(app.config["AUDIT_STORAGE"])
    storage.mkdir(parents=True, exist_ok=True)
    app.extensions["webguard_lock"] = threading.RLock()
    app.extensions["webguard_sessions"] = {}
    app.extensions["webguard_sessions_lock"] = threading.RLock()
    app.extensions["webguard_executor"] = ThreadPoolExecutor(max_workers=app.config["AUDIT_JOB_WORKERS"])
    app.extensions["webguard_report_archive"] = None
    app.extensions["webguard_mongo_connected"] = False
    app.extensions["webguard_mongo_error"] = "MONGODB_URI n’est pas configurée."
    if app.config["MONGODB_URI"]:
        _connect_report_archive(app)

    def csrf_token() -> str:
        token = session.get("csrf_token")
        if not token:
            token = secrets.token_urlsafe(32)
            session["csrf_token"] = token
        return token

    app.jinja_env.globals["csrf_token"] = csrf_token

    def archive_admin_authenticated() -> bool:
        return bool(len(app.config["WEBGUARD_ADMIN_TOKEN"]) >= 32 and session.get("reports_admin") is True)

    def require_archive_admin() -> None:
        if not archive_admin_authenticated():
            abort(403)

    def valid_csrf() -> bool:
        return secrets.compare_digest(request.form.get("csrf", ""), session.get("csrf_token", ""))

    @app.after_request
    def security_headers(response):
        response.headers.setdefault("X-Content-Type-Options", "nosniff")
        response.headers.setdefault("X-Frame-Options", "DENY")
        response.headers.setdefault("Referrer-Policy", "no-referrer")
        return response

    def read_job(audit_id: str) -> dict[str, Any] | None:
        if not AUDIT_ID_PATTERN.fullmatch(audit_id):
            return None
        path = storage / f"{audit_id}.json"
        try:
            return json.loads(path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            return None

    def all_jobs() -> list[dict[str, Any]]:
        jobs = []
        for path in storage.glob("[0-9a-f]" * 32 + ".json"):
            try:
                jobs.append(json.loads(path.read_text(encoding="utf-8")))
            except (OSError, json.JSONDecodeError):
                logger.warning("Skipping unreadable audit data file %s", path.name)
        return sorted(jobs, key=lambda job: job.get("created_at", ""), reverse=True)

    def audit_payload(job: dict[str, Any]) -> dict[str, Any]:
        return {
            "id": job["id"],
            "status": job["status"],
            "created_at": job["created_at"],
            "total": job["total"],
            "completed": job["completed"],
            "results": job.get("results", []),
            "error": job.get("error"),
        }

    @app.get("/")
    def dashboard():
        jobs = all_jobs()
        recent = []
        for job in jobs:
            for index, result in enumerate(job.get("results", []), start=1):
                recent.append({
                    "audit_id": job["id"],
                    "index": index,
                    "url": result.get("initial_url", ""),
                    "score": result.get("score"),
                    "status_code": result.get("status_code"),
                    "error": result.get("error", ""),
                    "created_at": job.get("created_at", ""),
                })
        recent.sort(key=lambda item: item["created_at"], reverse=True)
        return render_template("dashboard.html", active_page="dashboard", recent=recent)

    @app.get("/audit/new")
    def new_audit():
        return render_template("new_audit.html", active_page="new_audit")

    @app.post("/api/audits")
    def create_audit_api():
        uploaded_file = request.files.get("file")
        if request.is_json:
            payload = request.get_json(silent=True) or {}
            provided_urls = payload.get("urls", payload.get("url", []))
        else:
            payload = request.form
            provided_urls = payload.get("urls", payload.get("url", ""))

        if isinstance(provided_urls, str):
            url_values = provided_urls.splitlines()
        elif isinstance(provided_urls, list) and all(isinstance(value, str) for value in provided_urls):
            url_values = provided_urls
        else:
            return jsonify(error="Le champ URLs doit contenir du texte ou une liste de chaînes."), 400

        if uploaded_file and uploaded_file.filename:
            if Path(uploaded_file.filename).suffix.lower() != ".txt":
                return jsonify(error="Seuls les fichiers TXT sont acceptés."), 400
            try:
                file_contents = uploaded_file.read(MAX_UPLOAD_BYTES + 1)
                if len(file_contents) > MAX_UPLOAD_BYTES:
                    return jsonify(error="Le fichier TXT dépasse la taille maximale autorisée."), 413
                url_values.extend(file_contents.decode("utf-8-sig").splitlines())
            except UnicodeDecodeError:
                return jsonify(error="Le fichier TXT doit être encodé en UTF-8."), 400

        values = [value.strip() for value in url_values if value.strip() and not value.lstrip().startswith("#")]
        if not values:
            return jsonify(error="Saisissez au moins une URL ou téléversez un fichier TXT."), 400
        if len(values) > app.config["MAX_AUDIT_SITES"]:
            return jsonify(error=f"Une analyse est limitée à {app.config['MAX_AUDIT_SITES']} sites."), 400
        try:
            urls = [normalize_url(value) for value in values]
        except ValueError as error:
            return jsonify(error=str(error)), 400

        audit_id = uuid.uuid4().hex
        job = {
            "id": audit_id,
            "status": "running",
            "created_at": datetime.now(timezone.utc).isoformat(),
            "total": len(urls),
            "completed": 0,
            "urls": urls,
            "results": [],
        }
        lock: threading.RLock = app.extensions["webguard_lock"]
        with lock:
            _save_job(storage / f"{audit_id}.json", job)
        app.extensions["webguard_executor"].submit(_run_audit, app, audit_id)
        return jsonify(id=audit_id, status="running", status_url=url_for("audit_status_api", audit_id=audit_id)), 202

    @app.get("/api/audits")
    def audits_api():
        return jsonify(audits=[audit_payload(job) for job in all_jobs()])

    @app.get("/api/audits/<audit_id>")
    def audit_status_api(audit_id: str):
        job = read_job(audit_id)
        if job is None:
            abort(404)
        return jsonify(audit_payload(job))

    @app.get("/results/<audit_id>")
    def audit_results(audit_id: str):
        job = read_job(audit_id)
        if job is None:
            abort(404)
        rendered_results = []
        for result in job.get("results", []):
            result = dict(result)
            result["checks"] = [
                {
                    **check,
                    "recommendation": RECOMMENDATIONS.get(check["name"], "Consultez la configuration correspondante."),
                    "display_status": "NOT APPLICABLE" if check["status"] == "N/A" else check["status"],
                }
                for check in result.get("checks", [])
            ]
            rendered_results.append(result)
        return render_template(
            "results.html", active_page="results", job=job,
            results=rendered_results, recommendation_statuses={"FAIL", "PARTIAL", "WARNING"},
        )

    @app.get("/reports")
    def reports():
        archive = _connect_report_archive(app)
        archived_reports = []
        archived_audit_ids: set[str] = set()
        mongo_connected = False
        if archive is not None:
            try:
                archive.ping()
                mongo_connected = True
                query = request.args.get("q", "").strip()[:100]
                report_type = request.args.get("type", "all")
                if report_type not in {"all", "individual", "comparative"}:
                    report_type = "all"
                sort = request.args.get("sort", "date")
                if sort not in {"date", "type"}:
                    sort = "date"
                direction = request.args.get("direction", "desc")
                if direction not in {"asc", "desc"}:
                    direction = "desc"
                archived_audit_ids = archive.audit_ids()
                archived_reports = archive.search(query, report_type, sort, direction)
            except Exception as error:
                logger.error("Could not access MongoDB report archive (%s)", type(error).__name__)
                app.extensions["webguard_mongo_connected"] = False
                app.extensions["webguard_mongo_error"] = "La connexion ou la lecture MongoDB a échoué. Les rapports restent dans le stockage local."
        app.extensions["webguard_mongo_connected"] = mongo_connected
        csrf = csrf_token()
        return render_template(
            "reports.html",
            active_page="reports",
            jobs=[job for job in all_jobs() if job.get("status") == "completed" and job.get("id") not in archived_audit_ids],
            mongo_enabled=mongo_connected,
            mongo_error=app.extensions.get("webguard_mongo_error", ""),
            archived_reports=archived_reports,
            search_query=request.args.get("q", "")[:100],
            report_type=request.args.get("type", "all"),
            report_sort=request.args.get("sort", "date"),
            csrf=csrf,
            archive_notice=app.extensions.pop("webguard_archive_notice", ""),
            admin_authenticated=archive_admin_authenticated(),
            report_direction=request.args.get("direction", "desc") if request.args.get("direction") in {"asc", "desc"} else "desc",
        )

    @app.post("/database/login")
    def database_login():
        return redirect(url_for("admin_login"))

    @app.route("/admin/login", methods=["GET", "POST"])
    def admin_login():
        if request.method == "GET":
            return render_template("admin_login.html", csrf=csrf_token(), active_page="reports")
        if not valid_csrf():
            abort(400, description="Jeton CSRF invalide")
        configured_token = app.config["WEBGUARD_ADMIN_TOKEN"] if len(app.config["WEBGUARD_ADMIN_TOKEN"]) >= 32 else ""
        supplied_token = request.form.get("admin_token", "")
        if configured_token and len(supplied_token) <= 512 and secrets.compare_digest(supplied_token, configured_token):
            session.clear()
            session.sid = None
            session.new = True
            session.modified = True
            session.permanent = True
            session["reports_admin"] = True
            csrf_token()
            flash("Session administrateur ouverte.", "success")
        else:
            session.pop("reports_admin", None)
            flash("Authentification invalide.", "warning")
            return redirect(url_for("admin_login"))
        return redirect(url_for("reports"))

    @app.post("/database/logout")
    def database_logout():
        if not valid_csrf():
            abort(400, description="Jeton CSRF invalide")
        session.pop("reports_admin", None)
        flash("Session de gestion fermée.", "success")
        return redirect(url_for("reports"))

    @app.post("/database/migrate")
    def migrate_local_reports():
        require_archive_admin()
        if not valid_csrf():
            abort(400, description="Jeton CSRF invalide")
        archive = _connect_report_archive(app)
        if archive is None:
            abort(503, description="MongoDB n’est pas connecté")
        imported = 0
        failures = 0
        for job in all_jobs():
            if job.get("status") != "completed":
                continue
            try:
                results = [_result_from_dict(result) for result in job.get("results", [])]
                html_by_key = _create_report_files(app, job["id"], results, job, preserve_existing=True)
                imported += archive.save_audit(job, html_by_key)
                job["archive_status"] = "saved"
                job.pop("archive_error", None)
                _save_job(storage / f"{job['id']}.json", job)
            except Exception:
                failures += 1
                logger.exception("Could not migrate local reports for audit %s", job.get("id"))
                job["archive_status"] = "pending"
                job["archive_error"] = "Échec de migration. Consultez les journaux puis réessayez."
                _save_job(storage / f"{job['id']}.json", job)
        message = f"{imported} document(s) importé(s); {failures} audit(s) en échec."
        flash(message, "success" if failures == 0 else "warning")
        return redirect(url_for("reports"))

    @app.get("/database/reports/<report_id>")
    def archived_report(report_id: str):
        if not re.fullmatch(r"[0-9a-f]{32}", report_id):
            abort(404)
        archive = _connect_report_archive(app)
        if archive is None:
            abort(503)
        try:
            document = archive.get(report_id)
        except Exception:
            logger.exception("Could not retrieve archived report %s", report_id)
            abort(503)
        if document is None:
            abort(404)
        return document.get("generated_report_content", ""), 200, {"Content-Type": "text/html; charset=utf-8"}

    @app.get("/database/reports/<report_id>.pdf")
    def archived_report_pdf(report_id: str):
        if not re.fullmatch(r"[0-9a-f]{32}", report_id):
            abort(404)
        archive = _connect_report_archive(app)
        if archive is None:
            abort(503)
        try:
            document = archive.get(report_id)
        except Exception:
            logger.exception("Could not retrieve archived PDF source %s", report_id)
            abort(503)
        if document is None:
            abort(404)
        results = [_result_from_dict(result) for result in document.get("scan_results", [])]
        pdf_data = build_pdf_report(results, audit_date=document.get("audit_date"))
        return send_file(io.BytesIO(pdf_data), mimetype="application/pdf", as_attachment=True, download_name=f"webguard-{document['report_type']}-{report_id[:8]}.pdf")

    @app.post("/database/reports/<report_id>/delete")
    def delete_archived_report(report_id: str):
        require_archive_admin()
        if not valid_csrf():
            abort(400, description="Jeton CSRF invalide")
        if not re.fullmatch(r"[0-9a-f]{32}", report_id):
            abort(404)
        archive = _connect_report_archive(app)
        if archive is None:
            abort(503)
        try:
            archive.delete(report_id)
        except Exception:
            logger.exception("Could not delete archived report %s", report_id)
            abort(503)
        return redirect(url_for("reports"))

    @app.get("/reports/<audit_id>/global")
    def global_report(audit_id: str):
        job = read_job(audit_id)
        if job is None or job.get("status") != "completed":
            abort(404)
        path = storage / "reports" / f"global_{audit_id}.html"
        if not path.is_file():
            abort(404)
        return send_file(path, as_attachment=request.args.get("download") == "1", download_name="webguard-comparatif.html")

    def _pdf_results(audit_id: str, site_index: int | None = None):
        job = read_job(audit_id)
        if job is None or job.get("status") != "completed":
            abort(404)
        results = job.get("results", [])
        if site_index is not None:
            if not 1 <= site_index <= len(results):
                abort(404)
            results = [results[site_index - 1]]
        timestamp = job.get("finished_at") or job.get("created_at")
        audit_date = datetime.fromisoformat(timestamp) if timestamp else None
        pdf_data = build_pdf_report([_result_from_dict(result) for result in results], audit_date=audit_date)
        filename = f"webguard-site-{site_index}.pdf" if site_index is not None else "webguard-comparatif.pdf"
        return send_file(io.BytesIO(pdf_data), mimetype="application/pdf", as_attachment=True, download_name=filename)

    @app.get("/reports/<audit_id>/global.pdf")
    def global_report_pdf(audit_id: str):
        return _pdf_results(audit_id)

    @app.get("/database/reports/<audit_id>/global")
    def archived_global_report(audit_id: str):
        archive = _connect_report_archive(app)
        if archive is None or not AUDIT_ID_PATTERN.fullmatch(audit_id):
            abort(404)
        try:
            document = archive.get_for_audit(audit_id, "comparative")
        except Exception:
            logger.exception("Could not read archived comparative report %s", audit_id)
            abort(503)
        if not document:
            abort(404)
        return document.get("generated_report_content", ""), 200, {"Content-Type": "text/html; charset=utf-8"}

    @app.get("/database/reports/<audit_id>/site/<int:index>")
    def archived_site_report(audit_id: str, index: int):
        archive = _connect_report_archive(app)
        if archive is None or not AUDIT_ID_PATTERN.fullmatch(audit_id) or index < 1:
            abort(404)
        try:
            document = archive.get_for_audit(audit_id, "individual", index)
        except Exception:
            logger.exception("Could not read archived individual report %s site %s", audit_id, index)
            abort(503)
        if not document:
            abort(404)
        return document.get("generated_report_content", ""), 200, {"Content-Type": "text/html; charset=utf-8"}

    @app.get("/reports/<audit_id>/site/<int:index>")
    def site_report(audit_id: str, index: int):
        job = read_job(audit_id)
        if job is None or job.get("status") != "completed" or not 1 <= index <= len(job.get("results", [])):
            abort(404)
        path = storage / "reports" / f"site_{audit_id}_{index}.html"
        if not path.is_file():
            abort(404)
        return send_file(path, as_attachment=request.args.get("download") == "1", download_name=f"webguard-site-{index}.html")

    @app.get("/reports/<audit_id>/site/<int:index>.pdf")
    def site_report_pdf(audit_id: str, index: int):
        return _pdf_results(audit_id, index)

    @app.errorhandler(413)
    def request_too_large(error):
        return jsonify(error="La requête dépasse la taille maximale autorisée."), error.code

    return app


app = create_app()


if __name__ == "__main__":
    app.run(host="127.0.0.1", port=int(os.environ.get("PORT", "5000")), debug=False)
