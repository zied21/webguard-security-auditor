from __future__ import annotations

from datetime import datetime, timezone
from html import unescape
from io import BytesIO
from xml.sax.saxutils import escape

from reportlab.lib import colors
from reportlab.lib.enums import TA_CENTER, TA_RIGHT
from reportlab.lib.pagesizes import A4, landscape
from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
from reportlab.lib.units import mm
from reportlab.platypus import (
    LongTable,
    PageBreak,
    Paragraph,
    SimpleDocTemplate,
    Spacer,
    Table,
    TableStyle,
)

from html_report import recommendation_for_check
from models import SiteAudit


# The palette mirrors the current HTML report: deep blue hero, cool gray canvas,
# clean white cards, and green/amber/red state indicators.
INK = colors.HexColor("#172b45")
MUTED = colors.HexColor("#61738a")
LINE = colors.HexColor("#dce5ee")
CANVAS = colors.HexColor("#f2f6fa")
BLUE = colors.HexColor("#1769aa")
HERO_DARK = colors.HexColor("#102b49")
HERO_MID = colors.HexColor("#174c78")
HERO_LIGHT = colors.HexColor("#2079a0")
GREEN = colors.HexColor("#147d5a")
RED = colors.HexColor("#b6424c")
AMBER = colors.HexColor("#94620b")
PALE_BLUE = colors.HexColor("#edf4fa")
PALE_GREEN = colors.HexColor("#e5f5ee")
PALE_RED = colors.HexColor("#fdebed")
PALE_AMBER = colors.HexColor("#fff3dc")
WHITE = colors.white

PAGE_SIZE = landscape(A4)
LEFT = RIGHT = 14 * mm
TOP = 18 * mm
BOTTOM = 17 * mm


def _text(value: object, *, fallback: str = "—") -> str:
    raw = fallback if value is None or value == "" else str(value)
    return escape(unescape(raw)).replace("\n", "<br/>")


def _styles():
    base = getSampleStyleSheet()
    return {
        "eyebrow": ParagraphStyle("Eyebrow", fontName="Helvetica-Bold", fontSize=7.5, leading=9, textColor=BLUE, tracking=1.1, spaceAfter=3),
        "hero_eyebrow": ParagraphStyle("HeroEyebrow", fontName="Helvetica-Bold", fontSize=8, leading=10, textColor=colors.HexColor("#a9d8f2"), tracking=1.1, spaceAfter=6),
        "hero_title": ParagraphStyle("HeroTitle", fontName="Helvetica-Bold", fontSize=24, leading=28, textColor=WHITE, spaceAfter=5),
        "hero_copy": ParagraphStyle("HeroCopy", fontName="Helvetica", fontSize=9.5, leading=13, textColor=colors.HexColor("#d4e4f1")),
        "hero_meta": ParagraphStyle("HeroMeta", fontName="Helvetica", fontSize=7.5, leading=10, textColor=colors.HexColor("#d8e8f4")),
        "summary_label": ParagraphStyle("SummaryLabel", fontName="Helvetica-Bold", fontSize=7, leading=9, textColor=MUTED, tracking=.45),
        "summary_value": ParagraphStyle("SummaryValue", fontName="Helvetica-Bold", fontSize=18, leading=22, textColor=INK),
        "card_title": ParagraphStyle("CardTitle", fontName="Helvetica-Bold", fontSize=13, leading=16, textColor=INK, spaceAfter=3),
        "subtle": ParagraphStyle("Subtle", fontName="Helvetica", fontSize=8, leading=11, textColor=MUTED),
        "site_eyebrow": ParagraphStyle("SiteEyebrow", fontName="Helvetica-Bold", fontSize=7.5, leading=9, textColor=BLUE, tracking=1),
        "site_title": ParagraphStyle("SiteTitle", fontName="Helvetica-Bold", fontSize=14, leading=18, textColor=INK, wordWrap="CJK", splitLongWords=1),
        "final_url": ParagraphStyle("FinalUrl", fontName="Helvetica", fontSize=8, leading=11, textColor=colors.HexColor("#50647b"), wordWrap="CJK", splitLongWords=1),
        "score": ParagraphStyle("Score", fontName="Helvetica-Bold", fontSize=25, leading=27, alignment=TA_RIGHT),
        "score_caption": ParagraphStyle("ScoreCaption", fontName="Helvetica-Bold", fontSize=6.5, leading=8, textColor=MUTED, alignment=TA_RIGHT, tracking=.5),
        "section_number": ParagraphStyle("SectionNumber", fontName="Helvetica-Bold", fontSize=7, leading=10, textColor=BLUE, alignment=TA_CENTER),
        "section_title": ParagraphStyle("SectionTitle", fontName="Helvetica-Bold", fontSize=10, leading=12, textColor=INK),
        "section_subtitle": ParagraphStyle("SectionSubtitle", fontName="Helvetica", fontSize=7.5, leading=9, textColor=MUTED),
        "table_header": ParagraphStyle("TableHeader", fontName="Helvetica-Bold", fontSize=7, leading=9, textColor=colors.HexColor("#5e7085"), tracking=.25),
        "table_header_white": ParagraphStyle("TableHeaderWhite", fontName="Helvetica-Bold", fontSize=7, leading=9, textColor=WHITE),
        "cell": ParagraphStyle("Cell", fontName="Helvetica", fontSize=7.2, leading=9.3, textColor=INK, wordWrap="CJK", splitLongWords=1),
        "cell_bold": ParagraphStyle("CellBold", fontName="Helvetica-Bold", fontSize=7.2, leading=9.3, textColor=INK, wordWrap="CJK", splitLongWords=1),
        "cell_muted": ParagraphStyle("CellMuted", fontName="Helvetica", fontSize=7, leading=9, textColor=MUTED, wordWrap="CJK", splitLongWords=1),
        "cell_center": ParagraphStyle("CellCenter", fontName="Helvetica-Bold", fontSize=7, leading=9, textColor=INK, alignment=TA_CENTER),
        "pill": ParagraphStyle("Pill", fontName="Helvetica-Bold", fontSize=6.8, leading=8, alignment=TA_CENTER),
        "fact_label": ParagraphStyle("FactLabel", fontName="Helvetica-Bold", fontSize=6, leading=8, textColor=MUTED, tracking=.35),
        "fact_value": ParagraphStyle("FactValue", fontName="Helvetica", fontSize=7.5, leading=10, textColor=INK, wordWrap="CJK", splitLongWords=1),
        "error": ParagraphStyle("Error", fontName="Helvetica", fontSize=8, leading=11, textColor=RED, wordWrap="CJK", splitLongWords=1),
        "empty": ParagraphStyle("Empty", fontName="Helvetica", fontSize=7.2, leading=10, textColor=MUTED, alignment=TA_CENTER),
        "footer": ParagraphStyle("Footer", fontName="Helvetica", fontSize=7, leading=9, textColor=MUTED),
    }


def _p(value: object, style: ParagraphStyle, *, fallback: str = "—") -> Paragraph:
    return Paragraph(_text(value, fallback=fallback), style)


def _status_style(status: str) -> tuple[colors.Color, colors.Color]:
    if status == "PASS":
        return GREEN, PALE_GREEN
    if status == "FAIL":
        return RED, PALE_RED
    if status in {"PARTIAL", "WARNING"}:
        return AMBER, PALE_AMBER
    return MUTED, colors.HexColor("#eef1f4")


def _pill(status: str, styles) -> Table:
    fg, bg = _status_style(status)
    label = ParagraphStyle(f"Pill-{status}", parent=styles["pill"], textColor=fg)
    table = Table([[Paragraph(_text(status), label)]], hAlign="LEFT")
    table.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, -1), bg),
        ("BOX", (0, 0), (-1, -1), .35, bg),
        ("LEFTPADDING", (0, 0), (-1, -1), 6),
        ("RIGHTPADDING", (0, 0), (-1, -1), 6),
        ("TOPPADDING", (0, 0), (-1, -1), 3),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 3),
    ]))
    return table


def _table(rows, widths, styles, *, header=True, repeat_rows=1, row_background=True, font_style="cell"):
    data = []
    for row_index, row in enumerate(rows):
        cells = []
        for value in row:
            if isinstance(value, (Paragraph, Table)):
                cells.append(value)
            elif header and row_index == 0:
                cells.append(_p(value, styles["table_header_white" if row_background else "table_header"]))
            else:
                cells.append(_p(value, styles[font_style]))
        data.append(cells)
    table = LongTable(data, colWidths=widths, repeatRows=repeat_rows if header else 0, hAlign="LEFT", splitByRow=1, splitInRow=1)
    commands = [
        ("VALIGN", (0, 0), (-1, -1), "TOP"),
        ("GRID", (0, 0), (-1, -1), .35, LINE),
        ("LEFTPADDING", (0, 0), (-1, -1), 6),
        ("RIGHTPADDING", (0, 0), (-1, -1), 6),
        ("TOPPADDING", (0, 0), (-1, -1), 5),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 5),
    ]
    if header and row_background:
        commands += [("BACKGROUND", (0, 0), (-1, 0), HERO_DARK), ("ROWBACKGROUNDS", (0, 1), (-1, -1), [WHITE, CANVAS])]
    elif header:
        commands += [("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#f4f7fa")), ("ROWBACKGROUNDS", (0, 1), (-1, -1), [WHITE, CANVAS])]
    else:
        commands += [("ROWBACKGROUNDS", (0, 0), (-1, -1), [WHITE, CANVAS])]
    table.setStyle(TableStyle(commands))
    return table


def _section(number: str, title: str, subtitle: str, styles) -> Table:
    badge = Table([[_p(number, styles["section_number"])]], colWidths=[23], rowHeights=[23])
    badge.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, -1), PALE_BLUE),
        ("BOX", (0, 0), (-1, -1), .25, PALE_BLUE),
        ("VALIGN", (0, 0), (-1, -1), "MIDDLE"),
        ("LEFTPADDING", (0, 0), (-1, -1), 2),
        ("RIGHTPADDING", (0, 0), (-1, -1), 2),
        ("TOPPADDING", (0, 0), (-1, -1), 2),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 2),
    ]))
    copy = [_p(title, styles["section_title"]), _p(subtitle, styles["section_subtitle"])]
    table = Table([[badge, copy]], colWidths=[31, PAGE_SIZE[0] - LEFT - RIGHT - 31])
    table.setStyle(TableStyle([
        ("VALIGN", (0, 0), (-1, -1), "MIDDLE"),
        ("LEFTPADDING", (0, 0), (-1, -1), 0),
        ("RIGHTPADDING", (0, 0), (-1, -1), 0),
        ("TOPPADDING", (0, 0), (-1, -1), 0),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 0),
    ]))
    return table


def _draw_page(canvas, document):
    canvas.saveState()
    width, height = document.pagesize
    canvas.setFillColor(CANVAS)
    canvas.rect(0, 0, width, height, stroke=0, fill=1)
    canvas.setFillColor(HERO_DARK)
    canvas.rect(0, height - 4, width, 4, stroke=0, fill=1)
    canvas.setStrokeColor(LINE)
    canvas.setLineWidth(.55)
    canvas.line(LEFT, 12 * mm, width - RIGHT, 12 * mm)
    canvas.setFont("Helvetica-Bold", 7)
    canvas.setFillColor(MUTED)
    canvas.drawString(LEFT, 7.5 * mm, "WebGuard  |  Rapport de sécurité web")
    canvas.setFont("Helvetica", 7)
    canvas.drawRightString(width - RIGHT, 7.5 * mm, f"Page {document.page}")
    canvas.restoreState()


def _summary_card(label: str, value: str, styles) -> Table:
    card = Table([[_p(label.upper(), styles["summary_label"])], [_p(value, styles["summary_value"])]], colWidths=[None])
    card.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, -1), WHITE),
        ("BOX", (0, 0), (-1, -1), .7, LINE),
        ("LEFTPADDING", (0, 0), (-1, -1), 13),
        ("RIGHTPADDING", (0, 0), (-1, -1), 13),
        ("TOPPADDING", (0, 0), (-1, 0), 10),
        ("BOTTOMPADDING", (0, 0), (-1, 0), 2),
        ("TOPPADDING", (0, 1), (-1, 1), 1),
        ("BOTTOMPADDING", (0, 1), (-1, 1), 10),
    ]))
    return card


def _format_timestamp(audit_date: datetime | None) -> str:
    value = audit_date or datetime.now(timezone.utc)
    if value.tzinfo is None:
        value = value.replace(tzinfo=timezone.utc)
    return value.astimezone().strftime("%Y-%m-%d %H:%M %Z")


def build_pdf_report(
    results: list[SiteAudit],
    title: str = "Rapport d’audit de sécurité",
    audit_date: datetime | None = None,
) -> bytes:
    """Render a selectable-text PDF using the same hierarchy and data as html_report."""
    buffer = BytesIO()
    page_width, _ = PAGE_SIZE
    usable_width = page_width - LEFT - RIGHT
    doc = SimpleDocTemplate(
        buffer,
        pagesize=PAGE_SIZE,
        leftMargin=LEFT,
        rightMargin=RIGHT,
        topMargin=TOP,
        bottomMargin=BOTTOM,
        title=title,
        author="WebGuard",
        pageCompression=1,
    )
    styles = _styles()
    story = []
    scores = [float(result.score) for result in results if result.score is not None]
    average = sum(scores) / len(scores) if scores else None
    average_text = f"{average:.1f}" if average is not None else "—"
    secure_count = sum(score >= 80 for score in scores)
    generated_at = _format_timestamp(audit_date)

    hero_text = [
        _p("RAPPORT DE SÉCURITÉ WEB", styles["hero_eyebrow"]),
        _p("Audit de configuration", styles["hero_title"]),
        _p("Synthèse des contrôles HTTP, des attributs de cookies, des redirections et de la connexion TLS pour les sites analysés.", styles["hero_copy"]),
        Spacer(1, 6),
        _p(f"Généré le {generated_at}  |  {len(results)} site(s) analysé(s)  |  Contrôles non applicables exclus de la note", styles["hero_meta"]),
    ]
    hero = Table([[hero_text]], colWidths=[usable_width])
    hero.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, -1), HERO_MID),
        ("BOX", (0, 0), (-1, -1), 0, HERO_DARK),
        ("LEFTPADDING", (0, 0), (-1, -1), 22),
        ("RIGHTPADDING", (0, 0), (-1, -1), 22),
        ("TOPPADDING", (0, 0), (-1, -1), 19),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 18),
    ]))
    story.extend([hero, Spacer(1, 8 * mm)])

    summary_width = usable_width / 3
    summary = Table([[
        _summary_card("Note moyenne", average_text + (" /100" if average is not None else ""), styles),
        _summary_card("Sites analysés", str(len(results)), styles),
        _summary_card("Notes >= 80/100", f"{secure_count} sur {len(results)}", styles),
    ]], colWidths=[summary_width] * 3)
    summary.setStyle(TableStyle([
        ("VALIGN", (0, 0), (-1, -1), "TOP"),
        ("LEFTPADDING", (0, 0), (-1, -1), 0),
        ("RIGHTPADDING", (0, 0), (-1, -1), 7),
        ("TOPPADDING", (0, 0), (-1, -1), 0),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 0),
    ]))
    story.extend([summary, Spacer(1, 8 * mm)])

    story.extend([
        _p("VUE D’ENSEMBLE", styles["eyebrow"]),
        _p("Comparaison des sites", styles["card_title"]),
        _p("Consultez la note, la réponse HTTP et l’état général de chaque site.", styles["subtle"]),
        Spacer(1, 3 * mm),
    ])
    comparison = [["#", "Site", "Note", "Réponse", "État"]]
    for index, result in enumerate(results, 1):
        score = f"{result.score:.1f}" if result.score is not None else "—"
        state = "Injoignable" if result.error else ("Réussi" if result.score is not None and result.score >= 80 else "À corriger")
        comparison.append([str(index).zfill(2), result.initial_url, f"{score}/100", result.status_code if result.status_code is not None else "Erreur", state])
    comparison_widths = [usable_width * x for x in (.06, .48, .13, .12, .21)]
    story.append(_table(comparison, comparison_widths, styles, header=True, row_background=False))

    for index, result in enumerate(results, 1):
        story.append(PageBreak())
        score_text = f"{result.score:.1f}" if result.score is not None else "—"
        score_color = GREEN if result.score is not None and result.score >= 80 else AMBER
        site_header_copy = [
            _p(f"SITE {index:02d}", styles["site_eyebrow"]),
            _p(result.initial_url, styles["site_title"]),
            Paragraph(f"<font color='#8291a3'><b>URL FINALE</b></font>  {_text(result.final_url, fallback='Indisponible')}", styles["final_url"]),
        ]
        score_paragraph = Paragraph(f"<font color='{score_color.hexval()}'>{_text(score_text)}</font><font size='9' color='#8190a0'>/100</font>", styles["score"])
        site_header = Table([[site_header_copy, [score_paragraph, Spacer(1, 3), _p("NOTE DE SÉCURITÉ", styles["score_caption"])] ]], colWidths=[usable_width * .78, usable_width * .22])
        site_header.setStyle(TableStyle([
            ("BACKGROUND", (0, 0), (-1, -1), WHITE),
            ("BOX", (0, 0), (-1, -1), .7, LINE),
            ("VALIGN", (0, 0), (-1, -1), "MIDDLE"),
            ("ALIGN", (1, 0), (1, 0), "RIGHT"),
            ("LEFTPADDING", (0, 0), (-1, -1), 15),
            ("RIGHTPADDING", (0, 0), (-1, -1), 15),
            ("TOPPADDING", (0, 0), (-1, -1), 13),
            ("BOTTOMPADDING", (0, 0), (-1, -1), 12),
        ]))
        http_status = str(result.status_code) if result.status_code is not None else "Erreur"
        tls_status = "Certificat validé" if result.tls and result.tls.get("ok") else ("Échec de validation" if result.tls else "Non applicable ou indisponible")
        meta = Table([[
            _p(f"HTTP {http_status}", styles["cell_bold"]),
            _p(f"{len(result.redirects)} redirection(s)", styles["cell"]),
            _p(tls_status, styles["cell_bold"] if result.tls and result.tls.get("ok") else styles["error"] if result.tls else styles["cell_muted"]),
        ]], colWidths=[usable_width * x for x in (.22, .24, .54)])
        meta.setStyle(TableStyle([
            ("VALIGN", (0, 0), (-1, -1), "MIDDLE"),
            ("LEFTPADDING", (0, 0), (-1, -1), 0),
            ("RIGHTPADDING", (0, 0), (-1, -1), 8),
            ("TOPPADDING", (0, 0), (-1, -1), 9),
            ("BOTTOMPADDING", (0, 0), (-1, -1), 9),
        ]))
        story.extend([site_header, meta])
        if result.error:
            error = Table([[_p(result.error, styles["error"])]], colWidths=[usable_width])
            error.setStyle(TableStyle([
                ("BACKGROUND", (0, 0), (-1, -1), colors.HexColor("#fff5f5")),
                ("BOX", (0, 0), (-1, -1), .6, colors.HexColor("#f1c8cd")),
                ("LEFTPADDING", (0, 0), (-1, -1), 10),
                ("RIGHTPADDING", (0, 0), (-1, -1), 10),
                ("TOPPADDING", (0, 0), (-1, -1), 8),
                ("BOTTOMPADDING", (0, 0), (-1, -1), 8),
            ]))
            story.extend([Spacer(1, 2 * mm), error])

        story.extend([Spacer(1, 5 * mm), _section("01", "Contrôles de sécurité", "En-têtes HTTP et redirection HTTPS", styles), Spacer(1, 2 * mm)])
        check_rows = [["Contrôle", "État", "Détail", "Recommandation", "Points"]]
        for check in result.checks:
            check_rows.append([
                check.name,
                _pill(check.status, styles),
                check.detail,
                recommendation_for_check(check),
                f"{check.points:.1f} / {check.weight:.1f}",
            ])
        if len(check_rows) == 1:
            check_rows.append(["Aucun contrôle disponible.", "—", "—", "—", "—"])
        story.extend([_table(check_rows, [usable_width * x for x in (.17, .10, .30, .32, .11)], styles), Spacer(1, 5 * mm)])

        story.extend([_section("02", "Cookies", "Attributs de sécurité · valeurs masquées", styles), Spacer(1, 2 * mm)])
        cookie_rows = [["Nom", "Secure", "HttpOnly", "SameSite"]]
        cookie_rows.extend([[str(cookie.get("name", "—")), "Oui" if cookie.get("secure") else "Non", "Oui" if cookie.get("httponly") else "Non", str(cookie.get("samesite") or "Absent")] for cookie in result.cookies])
        if len(cookie_rows) == 1:
            cookie_rows.append(["Aucun cookie observé.", "—", "—", "—"])
        story.extend([_table(cookie_rows, [usable_width * x for x in (.42, .18, .18, .20)], styles), Spacer(1, 5 * mm)])

        story.extend([_section("03", "Connexion TLS", "Certificat, identité et protocole négocié", styles), Spacer(1, 2 * mm)])
        tls_facts = []
        if result.tls and result.tls.get("ok"):
            facts = [
                ("Version TLS", result.tls.get("version", "Inconnue")),
                ("Valide à partir du", result.tls.get("not_before", "Indisponible")),
                ("Expiration", result.tls.get("not_after", "Indisponible")),
                ("Sujet", result.tls.get("subject", "Indisponible")),
                ("Émetteur", result.tls.get("issuer", "Indisponible")),
                ("Nom d’hôte", "Vérifié" if result.tls.get("hostname_verified") else "Non vérifié"),
            ]
            fact_cells = []
            for label, value in facts:
                cell = Table([[_p(label.upper(), styles["fact_label"])], [_p(value, styles["fact_value"])]], colWidths=[None])
                cell.setStyle(TableStyle([
                    ("BACKGROUND", (0, 0), (-1, -1), colors.HexColor("#fafcfe")),
                    ("BOX", (0, 0), (-1, -1), .5, LINE),
                    ("LEFTPADDING", (0, 0), (-1, -1), 8),
                    ("RIGHTPADDING", (0, 0), (-1, -1), 8),
                    ("TOPPADDING", (0, 0), (-1, 0), 7),
                    ("BOTTOMPADDING", (0, 0), (-1, 0), 2),
                    ("TOPPADDING", (0, 1), (-1, 1), 1),
                    ("BOTTOMPADDING", (0, 1), (-1, 1), 7),
                ]))
                fact_cells.append(cell)
            fact_width = usable_width / 3
            for offset in range(0, len(fact_cells), 3):
                row = fact_cells[offset:offset + 3]
                while len(row) < 3:
                    row.append("")
                tls_facts.append(row)
            fact_table = Table(tls_facts, colWidths=[fact_width] * 3)
            fact_table.setStyle(TableStyle([
                ("VALIGN", (0, 0), (-1, -1), "TOP"),
                ("LEFTPADDING", (0, 0), (-1, -1), 0),
                ("RIGHTPADDING", (0, 0), (-1, -1), 6),
                ("TOPPADDING", (0, 0), (-1, -1), 0),
                ("BOTTOMPADDING", (0, 0), (-1, -1), 5),
            ]))
            story.append(fact_table)
        elif result.tls:
            story.append(_p(f"Échec de validation : {result.tls.get('error', 'Échec TLS.')}", styles["error"]))
        else:
            story.append(_p("Non applicable ou indisponible", styles["cell_muted"]))
        story.append(Spacer(1, 5 * mm))

        story.extend([_section("04", "Divulgation d’informations", "En-têtes Server et X-Powered-By", styles), Spacer(1, 2 * mm)])
        disclosure_rows = [["En-tête", "Valeur", "Version", "Recommandation"]]
        disclosure_rows.extend([[name, item.get("value") or "Absent", "Version détectée" if item.get("has_version") else "Aucune version détectée", item.get("recommendation", "")] for name, item in result.disclosures.items()])
        if len(disclosure_rows) == 1:
            disclosure_rows.append(["Aucune information de divulgation disponible.", "—", "—", "—"])
        story.extend([_table(disclosure_rows, [usable_width * x for x in (.19, .28, .23, .30)], styles), Spacer(1, 5 * mm)])

        story.extend([_section("05", "Redirections", "Chaîne de redirection observée", styles), Spacer(1, 2 * mm)])
        redirect_rows = [["Code", "URL source", "Destination"]]
        redirect_rows.extend([[f"HTTP {item.get('status_code', '—')}", item.get("url", "—"), item.get("location", "—")] for item in result.redirects])
        if len(redirect_rows) == 1:
            redirect_rows.append(["Aucune redirection observée.", "—", "—"])
        story.append(_table(redirect_rows, [usable_width * x for x in (.14, .43, .43)], styles))

    story.extend([Spacer(1, 6 * mm), _p("Rapport généré automatiquement par WebGuard  |  Requêtes HTTP standard  |  Vérification des certificats activée", styles["footer"])])
    doc.build(story, onFirstPage=_draw_page, onLaterPages=_draw_page)
    return buffer.getvalue()
