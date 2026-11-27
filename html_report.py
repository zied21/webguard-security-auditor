from datetime import datetime
from html import escape
from pathlib import Path

from models import SiteAudit


def _status_class(status: str) -> str:
    return {
        "PASS": "pass",
        "FAIL": "fail",
        "PARTIAL": "warning",
        "WARNING": "warning",
        "N/A": "na",
    }.get(status, "na")


RECOMMENDATIONS = {
    "Redirection HTTP vers HTTPS": "Configurez une redirection permanente HTTP vers HTTPS.",
    "HSTS": "Ajoutez Strict-Transport-Security avec un max-age adapté.",
    "Content-Security-Policy": "Définissez une CSP restrictive adaptée aux ressources utilisées.",
    "X-Content-Type-Options": "Définissez X-Content-Type-Options: nosniff.",
    "Referrer-Policy": "Définissez une politique de référent prudente.",
    "Protection contre les frames": "Ajoutez X-Frame-Options ou CSP frame-ancestors restrictive.",
    "Attributs des cookies": "Ajoutez Secure, HttpOnly et SameSite selon l’usage du cookie.",
    "Certificat TLS": "Corrigez le certificat et validez son identité et sa chaîne.",
    "Version TLS": "Configurez le serveur pour utiliser TLS 1.2 ou TLS 1.3.",
}


def recommendation_for_check(check) -> str:
    if check.status in {"FAIL", "PARTIAL", "WARNING"}:
        return RECOMMENDATIONS.get(check.name, "Consultez la configuration correspondante.")
    return "Aucune action requise."


def write_report(results: list[SiteAudit], output_path: str, generated_at: datetime | str | None = None) -> None:
    rows = []
    details = []
    scores = [result.score for result in results if result.score is not None]
    average_score = f"{sum(scores) / len(scores):.1f}" if scores else "—"
    secure_count = sum(result.score is not None and result.score >= 80 for result in results)
    if isinstance(generated_at, str):
        try:
            generated_at = datetime.fromisoformat(generated_at)
        except ValueError:
            generated_at = None
    generated_at_text = escape((generated_at or datetime.now().astimezone()).astimezone().strftime("%Y-%m-%d %H:%M %Z"))

    for index, result in enumerate(results, start=1):
        score = f"{result.score:.1f}" if result.score is not None else "—"
        score_class = "pass" if result.score is not None and result.score >= 80 else "warning"
        status_code = str(result.status_code) if result.status_code is not None else "Erreur"
        state_text = "Injoignable" if result.error else ("Réussi" if result.score is not None and result.score >= 80 else "À corriger")
        state_class = "fail" if result.error else score_class
        rows.append(
            f'<tr><td class="index-cell">{index:02d}</td>'
            f'<td class="url-cell">{escape(result.initial_url)}</td>'
            f'<td><span class="score-pill {score_class}">{escape(score)}<small>/100</small></span></td>'
            f'<td><span class="http-pill">{escape(status_code)}</span></td>'
            f'<td><span class="state-pill {state_class}">{escape(state_text)}</span></td></tr>'
        )

        check_rows = "".join(
            f'<tr><td class="control-name">{escape(check.name)}</td>'
            f'<td><span class="state-pill {_status_class(check.status)}">{escape(check.status)}</span></td>'
            f'<td>{escape(check.detail)}</td>'
            f'<td>{escape(recommendation_for_check(check))}</td>'
            f'<td class="points-cell">{check.points:.1f} / {check.weight:.1f}</td></tr>'
            for check in result.checks
        ) or '<tr><td colspan="5" class="empty-cell">Aucun contrôle disponible.</td></tr>'

        cookie_rows = "".join(
            f'<tr><td class="control-name">{escape(str(cookie["name"]))}</td>'
            f'<td><span class="state-pill {"pass" if cookie["secure"] else "fail"}">{"Oui" if cookie["secure"] else "Non"}</span></td>'
            f'<td><span class="state-pill {"pass" if cookie["httponly"] else "fail"}">{"Oui" if cookie["httponly"] else "Non"}</span></td>'
            f'<td>{escape(str(cookie["samesite"]) or "Absent")}</td></tr>'
            for cookie in result.cookies
        ) or '<tr><td colspan="4" class="empty-cell">Aucun cookie observé.</td></tr>'

        tls_summary = '<span class="state-pill na">Non applicable ou indisponible</span>'
        tls_facts = ""
        if result.tls:
            if result.tls.get("ok"):
                tls_summary = '<span class="state-pill pass">Certificat validé</span>'
                facts = [
                    ("Version TLS", result.tls.get("version", "Inconnue")),
                    ("Valide à partir du", result.tls.get("not_before", "Indisponible")),
                    ("Expiration", result.tls.get("not_after", "Indisponible")),
                    ("Sujet", result.tls.get("subject", "Indisponible")),
                    ("Émetteur", result.tls.get("issuer", "Indisponible")),
                    ("Nom d’hôte", "Vérifié" if result.tls.get("hostname_verified") else "Non vérifié"),
                ]
                tls_facts = '<dl class="fact-grid">' + "".join(
                    f'<div><dt>{escape(label)}</dt><dd>{escape(str(value))}</dd></div>' for label, value in facts
                ) + "</dl>"
            else:
                tls_summary = '<span class="state-pill fail">Échec de validation</span>'
                tls_facts = f'<p class="error-note">{escape(str(result.tls.get("error", "Échec TLS.")))}</p>'

        disclosures = getattr(result, "disclosures", {})
        disclosure_rows = "".join(
            f'<tr><td class="control-name">{escape(name)}</td>'
            f'<td class="url-cell">{escape(str(item.get("value") or "Absent"))}</td>'
            f'<td>{"Version détectée" if item.get("has_version") else "Aucune version détectée"}</td>'
            f'<td>{escape(str(item.get("recommendation", "")))}</td></tr>'
            for name, item in disclosures.items()
        ) or '<tr><td colspan="4" class="empty-cell">Aucune information de divulgation disponible.</td></tr>'

        redirect_rows = "".join(
            f'<tr><td><span class="http-pill">HTTP {redirect["status_code"]}</span></td>'
            f'<td class="url-cell">{escape(str(redirect["url"]))}</td>'
            f'<td class="url-cell">{escape(str(redirect["location"]))}</td></tr>'
            for redirect in result.redirects
        ) or '<tr><td colspan="3" class="empty-cell">Aucune redirection observée.</td></tr>'
        error = f'<p class="error-note">{escape(result.error)}</p>' if result.error else ""
        final_url = escape(result.final_url or "Indisponible")

        details.append(f'''
        <section class="site-card" id="site-{index}">
          <header class="site-heading">
            <div class="site-heading-copy"><span class="eyebrow">SITE {index:02d}</span><h2>{escape(result.initial_url)}</h2>
              <p class="final-url"><span>URL finale</span>{final_url}</p></div>
            <div class="score-block"><span class="score-number {score_class}">{escape(score)}<small>/100</small></span><span class="score-caption">NOTE DE SÉCURITÉ</span></div>
          </header>
          <div class="site-meta"><span class="http-pill">HTTP {escape(status_code)}</span><span>{len(result.redirects)} redirection(s)</span>{tls_summary}</div>
          {error}
          <section class="report-section"><div class="section-heading"><span class="section-number">01</span><div><h3>Contrôles de sécurité</h3><p>En-têtes HTTP et redirection HTTPS</p></div></div>
            <div class="table-wrap"><table><thead><tr><th>Contrôle</th><th>État</th><th>Détail</th><th>Recommandation</th><th>Points</th></tr></thead><tbody>{check_rows}</tbody></table></div>
          </section>
          <section class="report-section"><div class="section-heading"><span class="section-number">02</span><div><h3>Cookies</h3><p>Attributs de sécurité · valeurs masquées</p></div></div>
            <div class="table-wrap"><table><thead><tr><th>Nom</th><th>Secure</th><th>HttpOnly</th><th>SameSite</th></tr></thead><tbody>{cookie_rows}</tbody></table></div>
          </section>
          <section class="report-section"><div class="section-heading"><span class="section-number">03</span><div><h3>Connexion TLS</h3><p>Certificat, identité et protocole négocié</p></div></div>{tls_facts}</section>
          <section class="report-section"><div class="section-heading"><span class="section-number">04</span><div><h3>Divulgation d’informations</h3><p>En-têtes Server et X-Powered-By</p></div></div>
            <div class="table-wrap"><table><thead><tr><th>En-tête</th><th>Valeur</th><th>Version</th><th>Recommandation</th></tr></thead><tbody>{disclosure_rows}</tbody></table></div>
          </section>
          <section class="report-section"><div class="section-heading"><span class="section-number">05</span><div><h3>Redirections</h3><p>Chaîne de redirection observée</p></div></div>
            <div class="table-wrap"><table><thead><tr><th>Code</th><th>URL source</th><th>Destination</th></tr></thead><tbody>{redirect_rows}</tbody></table></div>
          </section>
        </section>''')

    document = f'''<!doctype html>
<html lang="fr"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<title>Rapport d’audit de sécurité</title>
<style>
:root{{--ink:#172b45;--muted:#61738a;--line:#dce5ee;--surface:#fff;--canvas:#f2f6fa;--blue:#1769aa;--green:#147d5a;--red:#b6424c;--amber:#94620b}}
*{{box-sizing:border-box}}body{{margin:0;background:var(--canvas);color:var(--ink);font:14px/1.55 Inter,"Segoe UI",Arial,sans-serif}}
.report-shell{{max-width:1120px;margin:0 auto;padding:36px 26px 60px}}.hero{{position:relative;overflow:hidden;padding:34px 38px;border-radius:18px;background:linear-gradient(120deg,#102b49,#174c78 65%,#2079a0);color:#fff;box-shadow:0 18px 42px #193b5a20}}
.hero:after{{position:absolute;right:-65px;top:-110px;width:340px;height:340px;border:1px solid #ffffff20;border-radius:50%;content:"";box-shadow:0 0 0 34px #ffffff09,0 0 0 70px #ffffff06}}
.eyebrow{{font:700 10px/1.4 "Segoe UI",Arial,sans-serif;letter-spacing:1.5px;text-transform:uppercase;color:#4d7da8}}.hero .eyebrow{{color:#a9d8f2}}h1{{position:relative;z-index:1;margin:8px 0 7px;font-size:clamp(25px,4vw,38px);line-height:1.15;letter-spacing:-.8px}}.hero-copy{{position:relative;z-index:1;max-width:650px;margin:0;color:#d4e4f1}}.hero-meta{{position:relative;z-index:1;display:flex;gap:10px;flex-wrap:wrap;margin-top:23px;color:#d8e8f4;font-size:12px}}
.hero-meta span{{padding:7px 11px;border:1px solid #ffffff26;border-radius:999px;background:#ffffff0c}}.summary-grid{{display:grid;grid-template-columns:repeat(3,minmax(0,1fr));gap:13px;margin:18px 0 30px}}.summary-card{{padding:17px 19px;border:1px solid var(--line);border-radius:12px;background:var(--surface)}}.summary-label{{color:var(--muted);font-size:11px;font-weight:650;text-transform:uppercase;letter-spacing:.5px}}.summary-value{{margin-top:3px;color:var(--ink);font-size:25px;font-weight:750;letter-spacing:-.5px}}.summary-value small{{margin-left:3px;color:var(--muted);font-size:12px;font-weight:600}}
.comparison-card,.site-card{{border:1px solid var(--line);border-radius:15px;background:var(--surface);box-shadow:0 8px 25px #2039540a}}.comparison-card{{overflow:hidden;margin-bottom:22px}}.card-heading{{display:flex;align-items:flex-end;justify-content:space-between;gap:16px;padding:21px 23px 16px}}h2,h3,p{{margin-top:0}}.card-heading h2,.site-heading h2{{margin:4px 0;font-size:20px;line-height:1.3;overflow-wrap:anywhere}}.subtle{{margin:0;color:var(--muted);font-size:12px}}.table-wrap{{width:100%;overflow-x:auto}}table{{width:100%;border-collapse:collapse;font-size:12px}}th{{padding:11px 14px;background:#f4f7fa;color:#5e7085;text-align:left;font-size:10px;font-weight:700;letter-spacing:.55px;text-transform:uppercase;white-space:nowrap}}td{{padding:12px 14px;border-top:1px solid #e8edf2;vertical-align:top}}tbody tr:hover{{background:#f8fafc}}.index-cell{{width:55px;color:#75869a;font:700 11px ui-monospace,Consolas,monospace}}.url-cell{{min-width:180px;overflow-wrap:anywhere}}.http-pill,.state-pill{{display:inline-flex;align-items:center;justify-content:center;min-height:23px;padding:3px 8px;border-radius:999px;font-size:10px;font-weight:750;white-space:nowrap}}.http-pill{{background:#edf3f8;color:#37536e;font-family:ui-monospace,Consolas,monospace}}.state-pill.pass{{background:#e5f5ee;color:var(--green)}}.state-pill.fail{{background:#fdebed;color:var(--red)}}.state-pill.warning{{background:#fff3dc;color:var(--amber)}}.state-pill.na{{background:#eef1f4;color:#627183}}.score-pill{{color:var(--green);font-size:14px;font-weight:800;white-space:nowrap}}.score-pill.warning{{color:var(--amber)}}.score-pill small{{color:#718198;font-size:10px;font-weight:600}}
.site-card{{margin:24px 0;overflow:hidden}}.site-heading{{display:flex;justify-content:space-between;align-items:center;gap:20px;padding:24px 26px 19px}}.site-heading h2{{max-width:780px;margin:5px 0 9px;font-size:19px}}.final-url{{display:flex;gap:8px;margin:0;color:#50647b;font-size:12px;overflow-wrap:anywhere}}.final-url span{{color:#8291a3;font-weight:700;text-transform:uppercase;font-size:10px;letter-spacing:.5px}}.score-block{{min-width:115px;text-align:right}}.score-number{{display:block;color:var(--green);font-size:35px;font-weight:800;line-height:1;letter-spacing:-1px}}.score-number.warning{{color:var(--amber)}}.score-number small{{margin-left:3px;color:#8190a0;font-size:12px;font-weight:650;letter-spacing:0}}.score-caption{{display:block;margin-top:7px;color:#74849a;font-size:9px;font-weight:700;letter-spacing:.8px}}.site-meta{{display:flex;flex-wrap:wrap;align-items:center;gap:9px;padding:0 26px 18px;color:var(--muted);font-size:11px}}.error-note{{margin:0 26px 15px;padding:11px 13px;border:1px solid #f1c8cd;border-radius:8px;background:#fff5f5;color:var(--red);overflow-wrap:anywhere}}
.report-section{{padding:19px 26px;border-top:1px solid #e9eef3}}.section-heading{{display:flex;align-items:center;gap:12px;margin-bottom:13px}}.section-number{{display:grid;width:31px;height:31px;place-items:center;border-radius:9px;background:#edf4fa;color:var(--blue);font:700 10px ui-monospace,Consolas,monospace}}.section-heading h3{{margin:0;color:var(--ink);font-size:14px}}.section-heading p{{margin:2px 0 0;color:var(--muted);font-size:11px}}.control-name{{min-width:155px;font-weight:650}}.points-cell{{min-width:92px;color:#52667c;font:11px ui-monospace,Consolas,monospace;white-space:nowrap}}.empty-cell{{padding:17px;color:var(--muted);text-align:center}}.fact-grid{{display:grid;grid-template-columns:repeat(3,minmax(0,1fr));gap:10px;margin:0}}.fact-grid div{{min-width:0;padding:12px;border:1px solid #e3eaf0;border-radius:9px;background:#fafcfe}}.fact-grid dt{{margin-bottom:4px;color:#72839a;font-size:9px;font-weight:750;letter-spacing:.55px;text-transform:uppercase}}.fact-grid dd{{margin:0;color:#263a51;font-size:12px;overflow-wrap:anywhere}}.footer{{padding:14px 2px;color:#718197;font-size:10px;text-align:center}}.footer strong{{color:#425872}}
@media(max-width:700px){{.report-shell{{padding:18px 12px 34px}}.hero{{padding:26px 22px;border-radius:13px}}.summary-grid{{gap:8px;margin:12px 0 20px}}.summary-card{{padding:12px}}.summary-value{{font-size:20px}}.card-heading{{padding:17px}}.site-heading{{align-items:flex-start;padding:19px 17px 14px}}.score-block{{min-width:83px}}.score-number{{font-size:28px}}.site-meta{{padding:0 17px 14px}}.report-section{{padding:16px 17px}}.fact-grid{{grid-template-columns:repeat(2,minmax(0,1fr))}}.report-section table{{min-width:810px}}.comparison-card table{{min-width:590px}}}}
@media(max-width:420px){{.summary-grid{{grid-template-columns:1fr}}.site-heading{{display:block}}.score-block{{margin-top:16px;text-align:left}}.fact-grid{{grid-template-columns:1fr}}}}
@media print{{body{{background:#fff}}.report-shell{{max-width:none;padding:0}}.hero{{box-shadow:none;print-color-adjust:exact;-webkit-print-color-adjust:exact}}.comparison-card,.site-card{{break-inside:avoid;box-shadow:none}}.site-card{{break-before:page}}.table-wrap{{overflow:visible}}tr{{break-inside:avoid}}}}
</style></head><body><main class="report-shell">
<header class="hero"><div class="eyebrow">Rapport de sécurité web</div><h1>Audit de configuration</h1>
<p class="hero-copy">Synthèse des contrôles HTTP, des attributs de cookies, des redirections et de la connexion TLS pour les sites analysés.</p>
<div class="hero-meta"><span>Généré le {generated_at_text}</span><span>{len(results)} site(s) analysé(s)</span><span>Contrôles non applicables exclus de la note</span></div></header>
<section class="summary-grid" aria-label="Résumé"><article class="summary-card"><div class="summary-label">Note moyenne</div><div class="summary-value">{average_score}<small>/100</small></div></article>
<article class="summary-card"><div class="summary-label">Sites analysés</div><div class="summary-value">{len(results)}</div></article>
<article class="summary-card"><div class="summary-label">Notes ≥ 80/100</div><div class="summary-value">{secure_count}<small>sur {len(results)}</small></div></article></section>
<section class="comparison-card"><header class="card-heading"><div><div class="eyebrow">VUE D’ENSEMBLE</div><h2>Comparaison des sites</h2><p class="subtle">Consultez la note, la réponse HTTP et l’état général de chaque site.</p></div></header>
<div class="table-wrap"><table><thead><tr><th>#</th><th>Site</th><th>Note</th><th>Réponse</th><th>État</th></tr></thead><tbody>{''.join(rows)}</tbody></table></div></section>
{''.join(details)}<footer class="footer">Rapport généré automatiquement par <strong>WebGuard</strong> · Requêtes HTTP standard · Vérification des certificats activée</footer>
</main></body></html>'''
    Path(output_path).write_text(document, encoding="utf-8")
