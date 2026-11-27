from __future__ import annotations

from datetime import datetime, timezone
from html import unescape
from io import BytesIO
from xml.sax.saxutils import escape

from reportlab.lib import colors
from reportlab.lib.enums import TA_CENTER
from reportlab.lib.pagesizes import A4, landscape
from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
from reportlab.lib.units import mm
from reportlab.platypus import (
    PageBreak,
    Paragraph,
    SimpleDocTemplate,
    Spacer,
    Table,
    TableStyle,
)

from models import SiteAudit


RECOMMENDATIONS = {
    "Redirection HTTP vers HTTPS": "Configurez une redirection HTTP permanente vers HTTPS.",
    "HSTS": "Ajoutez Strict-Transport-Security avec un max-age adapté.",
    "Content-Security-Policy": "Définissez une CSP restrictive adaptée aux ressources utilisées.",
    "X-Content-Type-Options": "Définissez X-Content-Type-Options: nosniff.",
    "Referrer-Policy": "Définissez une politique de référent prudente.",
    "Protection contre les frames": "Ajoutez X-Frame-Options ou CSP frame-ancestors restrictive.",
    "Attributs des cookies": "Ajoutez Secure, HttpOnly et SameSite selon l’usage du cookie.",
    "Certificat TLS": "Corrigez le certificat et validez son identité et sa chaîne.",
    "Version TLS": "Configurez le serveur pour utiliser TLS 1.2 ou TLS 1.3.",
}


NAVY = colors.HexColor("#153858")
PALE = colors.HexColor("#eef4f8")
MUTED = colors.HexColor("#63778c")


def _safe(value: object) -> str:
    return escape(unescape(str(value or "—"))).replace("\n", "<br/>")


def _table(data, widths, header=True):
    formatted = []
    for row_index, row in enumerate(data):
        formatted.append([
            Paragraph(_safe(value), ParagraphStyle(
                f"cell-{row_index}", fontName="Helvetica-Bold" if header and row_index == 0 else "Helvetica",
                fontSize=8, leading=10, textColor=colors.white if header and row_index == 0 else NAVY,
            )) for value in row
        ])
    table = Table(formatted, colWidths=widths, repeatRows=1 if header else 0, hAlign="LEFT")
    commands = [
        ("VALIGN", (0, 0), (-1, -1), "TOP"),
        ("GRID", (0, 0), (-1, -1), .35, colors.HexColor("#d8e2eb")),
        ("LEFTPADDING", (0, 0), (-1, -1), 7),
        ("RIGHTPADDING", (0, 0), (-1, -1), 7),
        ("TOPPADDING", (0, 0), (-1, -1), 6),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 6),
    ]
    if header:
        commands.extend([
            ("BACKGROUND", (0, 0), (-1, 0), NAVY),
            ("ROWBACKGROUNDS", (0, 1), (-1, -1), [colors.white, PALE]),
        ])
    table.setStyle(TableStyle(commands))
    return table


def build_pdf_report(results: list[SiteAudit], title: str = "Rapport d’audit de sécurité", audit_date: datetime | None = None) -> bytes:
    buffer = BytesIO()
    doc = SimpleDocTemplate(
        buffer, pagesize=landscape(A4), rightMargin=16 * mm, leftMargin=16 * mm,
        topMargin=17 * mm, bottomMargin=17 * mm, title=title, author="WebGuard",
    )
    styles = getSampleStyleSheet()
    styles.add(ParagraphStyle(name="ReportTitle", parent=styles["Title"], fontName="Helvetica-Bold", fontSize=25, leading=30, textColor=NAVY, alignment=TA_CENTER, spaceAfter=7))
    styles.add(ParagraphStyle(name="ReportSub", parent=styles["Normal"], fontSize=9, textColor=MUTED, alignment=TA_CENTER, spaceAfter=14))
    styles.add(ParagraphStyle(name="Section", parent=styles["Heading2"], fontSize=13, leading=16, textColor=NAVY, spaceBefore=10, spaceAfter=7, keepWithNext=True))
    styles.add(ParagraphStyle(name="Site", parent=styles["Heading1"], fontSize=17, leading=21, textColor=NAVY, spaceAfter=6, wordWrap="CJK"))
    styles.add(ParagraphStyle(name="BodySmall", parent=styles["Normal"], fontSize=8, leading=11, textColor=MUTED))

    scored = [result.score for result in results if result.score is not None]
    average = f"{sum(scored) / len(scored):.1f}/100" if scored else "N/A"
    timestamp = (audit_date or datetime.now(timezone.utc)).astimezone(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
    average_risk = f"{100 - sum(scored) / len(scored):.1f}/100" if scored else "N/A"
    story = [
        Paragraph("AUDIT DE CONFIGURATION", styles["ReportTitle"]),
        Paragraph(f"Rapport individuel et comparatif · Date d’audit : {_safe(timestamp)} · Contrôles N/A exclus de la note", styles["ReportSub"]),
        _table([["Sites analysés", "Note moyenne", "Risque moyen", "Notes ≥ 80/100"], [str(len(results)), average, average_risk, str(sum(score >= 80 for score in scored))]], [64 * mm, 64 * mm, 64 * mm, 64 * mm]),
        Spacer(1, 7 * mm),
        Paragraph("Comparaison des sites", styles["Section"]),
    ]
    comparison = [["#", "Site", "Note / 100", "HTTP", "État"]]
    for index, result in enumerate(results, 1):
        score = f"{result.score:.1f}" if result.score is not None else "N/A"
        state = "Injoignable" if result.error else ("Réussi" if result.score is not None and result.score >= 80 else "À corriger")
        comparison.append([str(index), result.initial_url, score, result.status_code or "Erreur", state])
    story.extend([_table(comparison, [12 * mm, 130 * mm, 28 * mm, 25 * mm, 35 * mm]), Spacer(1, 8 * mm)])

    for index, result in enumerate(results, 1):
        story.append(PageBreak())
        story.append(Paragraph(f"Site {index:02d} · {_safe(result.initial_url)}", styles["Site"]))
        site_risk = f"{100 - result.score:.1f}/100" if result.score is not None else "N/A"
        metadata = [["URL finale", "Statut HTTP", "Note", "Risque", "Date d’audit"], [result.final_url or "Indisponible", result.status_code or "Erreur", f"{result.score:.1f}/100" if result.score is not None else "Non calculée", site_risk, timestamp]]
        story.append(_table(metadata, [105 * mm, 30 * mm, 28 * mm, 28 * mm, 65 * mm]))
        if result.error:
            story.extend([Spacer(1, 3 * mm), Paragraph(f"Erreur : {_safe(result.error)}", styles["BodySmall"])])

        story.append(Paragraph("Contrôles de sécurité", styles["Section"]))
        checks = [["Contrôle", "Gravité", "État", "Détail", "Recommandation", "Points"]]
        for check in result.checks:
            severity = "Élevée" if check.status == "FAIL" and check.weight >= 15 else "Moyenne" if check.status in {"FAIL", "PARTIAL", "WARNING"} and check.weight >= 10 else "Faible" if check.status in {"FAIL", "PARTIAL", "WARNING"} else "—"
            recommendation = RECOMMENDATIONS.get(check.name, "Voir la configuration correspondante.") if check.status in {"FAIL", "PARTIAL", "WARNING"} else "Aucune action requise."
            checks.append([check.name, severity, check.status, check.detail, recommendation, f"{check.points:.1f}/{check.weight:.1f}"])
        story.append(_table(checks, [42 * mm, 21 * mm, 20 * mm, 87 * mm, 72 * mm, 23 * mm]))

        story.append(Paragraph("Cookies · valeurs non affichées", styles["Section"]))
        cookies = [["Nom", "Secure", "HttpOnly", "SameSite"]]
        cookies.extend([[str(cookie["name"]), "Oui" if cookie["secure"] else "Non", "Oui" if cookie["httponly"] else "Non", str(cookie["samesite"]) or "Absent"] for cookie in result.cookies])
        if len(cookies) == 1:
            cookies.append(["Aucun cookie observé", "—", "—", "—"])
        story.append(_table(cookies, [100 * mm, 42 * mm, 42 * mm, 42 * mm]))

        story.append(Paragraph("Connexion TLS", styles["Section"]))
        tls = result.tls or {}
        tls_data = [["Résultat", "Version", "Valide à partir du", "Expiration", "Sujet", "Émetteur"]]
        if tls.get("ok"):
            tls_data.append(["Certificat validé", tls.get("version", "N/A"), tls.get("not_before", "N/A"), tls.get("not_after", "N/A"), tls.get("subject", "N/A"), tls.get("issuer", "N/A")])
        elif tls:
            tls_data.append(["Échec", "—", "—", "—", tls.get("error", "Erreur TLS"), "—"])
        else:
            tls_data.append(["Non applicable", "—", "—", "—", "—", "—"])
        story.append(_table(tls_data, [32 * mm, 20 * mm, 32 * mm, 30 * mm, 80 * mm, 45 * mm]))

        story.append(Paragraph("Divulgation d’informations", styles["Section"]))
        disclosures = [["En-tête", "Gravité", "Valeur", "Version", "Recommandation"]]
        disclosures.extend([[name, "Faible" if item.get("status") == "WARNING" else "—", item.get("value") or "Absent", "Détectée" if item.get("has_version") else "Non détectée", item.get("recommendation", "")] for name, item in result.disclosures.items()])
        if len(disclosures) == 1:
            disclosures.append(["Aucune donnée", "—", "—", "—", "—"])
        story.append(_table(disclosures, [28 * mm, 22 * mm, 48 * mm, 31 * mm, 118 * mm]))

        story.append(Paragraph("Historique des redirections", styles["Section"]))
        redirects = [["Code", "URL source", "Destination"]]
        redirects.extend([[f"HTTP {item['status_code']}", item["url"], item["location"]] for item in result.redirects])
        if len(redirects) == 1:
            redirects.append(["Aucune redirection", "—", "—"])
        story.append(_table(redirects, [25 * mm, 115 * mm, 115 * mm]))

    def add_page_number(canvas, document):
        canvas.saveState()
        width, _ = document.pagesize
        canvas.setStrokeColor(colors.HexColor("#d8e2eb"))
        canvas.line(16 * mm, 12 * mm, width - 16 * mm, 12 * mm)
        canvas.setFont("Helvetica", 8)
        canvas.setFillColor(MUTED)
        canvas.drawString(16 * mm, 7.5 * mm, "WebGuard · Audit passif de configuration HTTP/TLS")
        canvas.drawRightString(width - 16 * mm, 7.5 * mm, f"Page {document.page}")
        canvas.restoreState()

    doc.build(story, onFirstPage=add_page_number, onLaterPages=add_page_number)
    return buffer.getvalue()
