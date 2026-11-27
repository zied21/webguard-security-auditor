from __future__ import annotations

import re
import uuid
from datetime import datetime, timezone
from typing import Any

from models import Check, SiteAudit
from auditor import normalize_url


RECOMMENDATIONS = {
    "Redirection HTTP vers HTTPS": "Configurez une redirection permanente HTTP vers HTTPS.",
    "HSTS": "Ajoutez Strict-Transport-Security avec un max-age adapté.",
    "Content-Security-Policy": "Définissez une CSP restrictive adaptée aux ressources réellement utilisées.",
    "X-Content-Type-Options": "Définissez X-Content-Type-Options: nosniff.",
    "Referrer-Policy": "Définissez une politique de référent prudente.",
    "Protection contre les frames": "Ajoutez X-Frame-Options ou une directive CSP frame-ancestors restrictive.",
    "Attributs des cookies": "Ajoutez Secure, HttpOnly et SameSite selon l’usage de chaque cookie.",
    "Certificat TLS": "Corrigez ou renouvelez le certificat et vérifiez son nom d’hôte.",
    "Version TLS": "Configurez TLS 1.2 ou TLS 1.3.",
}


def _stable_report_id(audit_id: str, report_type: str, site_index: int | None) -> str:
    return uuid.uuid5(uuid.NAMESPACE_URL, f"webguard:{audit_id}:{report_type}:{site_index or 0}").hex


def _findings(results: list[dict[str, Any]]) -> list[dict[str, Any]]:
    findings = []
    for result in results:
        target = str(result.get("initial_url", ""))
        for check in result.get("checks", []):
            status = str(check.get("status", ""))
            if status in {"FAIL", "PARTIAL", "WARNING"}:
                weight = float(check.get("weight", 0) or 0)
                findings.append({
                    "target_url": target,
                    "name": str(check.get("name", "Contrôle")),
                    "status": status,
                    "severity": "high" if weight >= 15 else "medium" if weight >= 10 else "low",
                    "detail": str(check.get("detail", "")),
                    "recommendation": RECOMMENDATIONS.get(str(check.get("name", "")), "Consultez la configuration correspondante."),
                })
        for name, disclosure in (result.get("disclosures") or {}).items():
            if disclosure.get("status") == "WARNING":
                findings.append({
                    "target_url": target,
                    "name": str(name),
                    "status": "WARNING",
                    "severity": "low",
                    "detail": str(disclosure.get("value", "Divulgation détectée")),
                    "recommendation": str(disclosure.get("recommendation", "Masquez les informations de version.")),
                })
    return findings


class ReportArchive:
    """MongoDB report store with deterministic, retry-safe report IDs."""

    def __init__(self, uri: str, database_name: str = "audit_db", timeout_ms: int = 2500):
        from pymongo import ASCENDING, MongoClient

        self.client = MongoClient(uri, serverSelectionTimeoutMS=timeout_ms, connectTimeoutMS=timeout_ms, tz_aware=True)
        self.database = self.client[database_name]
        self.reports = self.database["reports"]
        self.client.admin.command("ping")
        self.reports.create_index("report_id", unique=True)
        self.reports.create_index([("audit_date", ASCENDING)])
        self.reports.create_index([("report_type", ASCENDING), ("audit_date", ASCENDING)])
        self.database_name = database_name

    def ping(self) -> None:
        self.client.admin.command("ping")

    def save_audit(self, job: dict[str, Any], html_by_key: dict[str, str]) -> int:
        audit_id = str(job.get("id", ""))
        if not re.fullmatch(r"[0-9a-f]{32}", audit_id):
            raise ValueError("Identifiant d’audit invalide")
        raw_results = job.get("results")
        if not isinstance(raw_results, list) or not raw_results:
            raise ValueError("Résultats d’audit absents ou invalides")
        try:
            audit_date = datetime.fromisoformat(str(job.get("finished_at") or job.get("created_at"))).astimezone(timezone.utc)
        except (TypeError, ValueError) as error:
            raise ValueError("Date d’audit invalide") from error

        docs = []
        for report_type, site_index in [("comparative", None), *(('individual', index) for index in range(1, len(raw_results) + 1))]:
            selected = raw_results if site_index is None else [raw_results[site_index - 1]]
            if any(not isinstance(result, dict) or not isinstance(result.get("initial_url"), str) for result in selected):
                raise ValueError("Un résultat d’audit contient une cible invalide")
            for result in selected:
                normalize_url(result["initial_url"])
            scores = [float(result["score"]) for result in selected if isinstance(result.get("score"), (int, float)) and 0 <= result["score"] <= 100]
            mean_score = sum(scores) / len(scores) if scores else None
            report_id = _stable_report_id(audit_id, report_type, site_index)
            html_key = "comparative" if site_index is None else f"individual:{site_index}"
            html = html_by_key.get(html_key)
            if not isinstance(html, str) or not html:
                raise ValueError(f"Contenu HTML manquant pour {html_key}")
            docs.append({
                "_id": report_id,
                "report_id": report_id,
                "audit_id": audit_id,
                "audit_date": audit_date,
                "target_url": selected[0]["initial_url"] if site_index is not None else None,
                "target_urls": [result["initial_url"] for result in selected],
                "scan_results": selected,
                "security_findings": _findings(selected),
                "risk_score": round(100 - mean_score, 1) if mean_score is not None else None,
                "score": round(mean_score, 1) if mean_score is not None else None,
                "report_type": report_type,
                "site_index": site_index,
                "site_count": len(raw_results),
                "generated_report_content": html,
                "updated_at": datetime.now(timezone.utc),
            })

        inserted = 0
        for document in docs:
            result = self.reports.update_one(
                {"report_id": document["report_id"]},
                {"$setOnInsert": document},
                upsert=True,
            )
            if result.upserted_id is not None:
                inserted += 1
        return inserted

    def search(self, query: str = "", report_type: str = "all", sort: str = "date", direction: str = "desc") -> list[dict[str, Any]]:
        from pymongo import DESCENDING

        selector: dict[str, Any] = {}
        if report_type in {"individual", "comparative"}:
            selector["report_type"] = report_type
        if query:
            safe_query = re.escape(query[:100])
            selector["$or"] = [
                {"target_url": {"$regex": safe_query, "$options": "i"}},
                {"target_urls": {"$regex": safe_query, "$options": "i"}},
                {"audit_id": {"$regex": safe_query, "$options": "i"}},
            ]
        sort_field = "report_type" if sort == "type" else "audit_date"
        order = DESCENDING if direction == "desc" else 1
        projection = {"generated_report_content": 0, "scan_results": 0, "security_findings": 0}
        return list(self.reports.find(selector, projection).sort([(sort_field, order), ("audit_date", order)]))

    def get(self, report_id: str, include_content: bool = True) -> dict[str, Any] | None:
        selector = {"report_id": report_id}
        projection = None if include_content else {"generated_report_content": 0}
        return self.reports.find_one(selector, projection)

    def audit_ids(self) -> set[str]:
        return set(self.reports.distinct("audit_id"))

    def get_for_audit(self, audit_id: str, report_type: str, site_index: int | None = None) -> dict[str, Any] | None:
        report_id = _stable_report_id(audit_id, report_type, site_index)
        return self.get(report_id)

    def delete(self, report_id: str) -> bool:
        return self.reports.delete_one({"report_id": report_id}).deleted_count == 1

