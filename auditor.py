import re
from http.cookies import SimpleCookie
from urllib.parse import urljoin, urlsplit

import requests

from models import Check, SiteAudit
from tls_audit import audit_tls


WEIGHTS = {
    "Redirection HTTP vers HTTPS": 10,
    "HSTS": 10,
    "Content-Security-Policy": 15,
    "X-Content-Type-Options": 5,
    "Referrer-Policy": 5,
    "Protection contre les frames": 10,
    "Attributs des cookies": 15,
    "Certificat TLS": 20,
    "Version TLS": 10,
}


def normalize_url(value: str) -> str:
    value = value.strip()
    if not value:
        raise ValueError("URL vide")
    if "://" not in value:
        value = f"https://{value}"
    parsed = urlsplit(value)
    if parsed.scheme.lower() not in {"http", "https"} or not parsed.hostname:
        raise ValueError("URL invalide: seuls HTTP et HTTPS sont acceptés")
    if parsed.username or parsed.password:
        raise ValueError("Les identifiants intégrés à l’URL ne sont pas acceptés")
    return value


def _cookie_records(response: requests.Response) -> list[dict[str, object]]:
    raw_headers = getattr(response.raw, "headers", None)
    if raw_headers is not None and hasattr(raw_headers, "getlist"):
        set_cookie_headers = raw_headers.getlist("Set-Cookie")
    else:
        header_value = response.headers.get("Set-Cookie", "")
        set_cookie_headers = [header_value] if header_value else []

    records: list[dict[str, object]] = []
    for header in set_cookie_headers:
        parsed = SimpleCookie()
        try:
            parsed.load(header)
        except Exception:
            continue
        for name, morsel in parsed.items():
            records.append({
                "name": name,
                "secure": bool(morsel["secure"]),
                "httponly": bool(morsel["httponly"]),
                "samesite": morsel["samesite"].lower(),
            })
    return records


def _add_check(
    checks: list[Check], name: str, status: str, detail: str, weight: float,
    fraction: float = 1.0,
) -> None:
    points = weight * fraction if status in {"PASS", "PARTIAL"} else 0.0
    checks.append(Check(name, status, detail, weight, points))


def _score(checks: list[Check]) -> float | None:
    applicable = [check for check in checks if check.status != "N/A"]
    total_weight = sum(check.weight for check in applicable)
    if not total_weight:
        return None
    return round(100 * sum(check.points for check in applicable) / total_weight, 1)


def _disclosure_records(headers: requests.structures.CaseInsensitiveDict) -> dict[str, dict[str, str | bool]]:
    version_pattern = re.compile(r"\b\d+(?:\.\d+){1,3}(?:[-+._][\w.-]+)?\b")
    recommendations = {
        "Server": "Masquer le nom du serveur et supprimer les informations de version si elles ne sont pas nécessaires.",
        "X-Powered-By": "Supprimer cet en-tête ou masquer le nom et la version de la technologie exposée.",
    }
    records: dict[str, dict[str, str | bool]] = {}
    for name in ("Server", "X-Powered-By"):
        value = headers.get(name, "").strip()
        if value:
            records[name] = {
                "value": value,
                "has_version": bool(version_pattern.search(value)),
                "status": "WARNING",
                "recommendation": recommendations[name],
            }
        else:
            records[name] = {
                "value": "",
                "has_version": False,
                "status": "PASS",
                "recommendation": "Aucune divulgation détectée.",
            }
    return records


def _header_checks(
    initial_url: str,
    final_url: str,
    headers: requests.structures.CaseInsensitiveDict,
    history: list[requests.Response],
    cookies: list[dict[str, object]],
    tls: dict[str, object] | None,
) -> list[Check]:
    checks: list[Check] = []
    initial = urlsplit(initial_url)
    final = urlsplit(final_url)

    if initial.scheme.lower() == "https":
        _add_check(checks, "Redirection HTTP vers HTTPS", "N/A", "URL initiale déjà en HTTPS.", WEIGHTS["Redirection HTTP vers HTTPS"])
    else:
        upgrade_response = next((
            response for response in history
            if response.status_code in {301, 302}
            and urlsplit(urljoin(response.url, response.headers.get("Location", ""))).scheme.lower() == "https"
        ), None)
        upgraded = upgrade_response is not None
        redirect_detail = (
            f"Redirection HTTP {upgrade_response.status_code} vers HTTPS détectée; URL finale: {final_url}."
            if upgrade_response else f"Aucune redirection HTTP 301/302 vers HTTPS détectée; URL finale: {final_url}."
        )
        _add_check(
            checks, "Redirection HTTP vers HTTPS", "PASS" if upgraded else "FAIL",
            redirect_detail,
            WEIGHTS["Redirection HTTP vers HTTPS"],
        )

    hsts = headers.get("Strict-Transport-Security", "").strip()
    if final.scheme.lower() != "https":
        _add_check(checks, "HSTS", "N/A", "HSTS ne s’applique qu’à une réponse HTTPS.", WEIGHTS["HSTS"])
    else:
        max_age = re.search(r"(?:^|;)\s*max-age\s*=\s*(\d+)", hsts, re.IGNORECASE)
        valid_hsts = bool(max_age and int(max_age.group(1)) > 0)
        _add_check(checks, "HSTS", "PASS" if valid_hsts else "FAIL", hsts or "En-tête absent.", WEIGHTS["HSTS"])

    csp = headers.get("Content-Security-Policy", "").strip()
    weak_csp_tokens = ("'unsafe-inline'", "'unsafe-eval'", " *")
    weak_csp = any(token in csp.lower() for token in weak_csp_tokens)
    _add_check(
        checks, "Content-Security-Policy", "FAIL" if not csp or weak_csp else "PASS",
        "Politique absente." if not csp else ("Politique présente; directives permissives détectées." if weak_csp else "Politique présente."),
        WEIGHTS["Content-Security-Policy"],
    )

    content_type = headers.get("X-Content-Type-Options", "").strip().lower()
    _add_check(
        checks, "X-Content-Type-Options", "PASS" if content_type == "nosniff" else "FAIL",
        content_type or "En-tête absent; valeur attendue: nosniff.", WEIGHTS["X-Content-Type-Options"],
    )

    referrer = headers.get("Referrer-Policy", "").strip().lower()
    valid_policies = {
        "no-referrer", "no-referrer-when-downgrade", "origin", "origin-when-cross-origin",
        "same-origin", "strict-origin", "strict-origin-when-cross-origin", "unsafe-url",
    }
    _add_check(
        checks, "Referrer-Policy", "PASS" if referrer in valid_policies - {"unsafe-url"} else "FAIL",
        referrer or "En-tête absent.", WEIGHTS["Referrer-Policy"],
    )

    x_frame = headers.get("X-Frame-Options", "").strip().lower()
    frame_directive = re.search(r"(?:^|;)\s*frame-ancestors\s+([^;]+)", csp, re.IGNORECASE)
    frame_allowed = x_frame in {"deny", "sameorigin"} or bool(
        frame_directive and "*" not in frame_directive.group(1)
    )
    _add_check(
        checks, "Protection contre les frames", "PASS" if frame_allowed else "FAIL",
        "Protection X-Frame-Options ou CSP frame-ancestors détectée." if frame_allowed else "Aucune politique X-Frame-Options/frame-ancestors restrictive détectée.",
        WEIGHTS["Protection contre les frames"],
    )

    if not cookies:
        _add_check(checks, "Attributs des cookies", "N/A", "Aucun cookie défini dans la réponse.", WEIGHTS["Attributs des cookies"])
    else:
        attribute_count = len(cookies) * 3
        secure_count = sum(bool(cookie["secure"]) for cookie in cookies)
        httponly_count = sum(bool(cookie["httponly"]) for cookie in cookies)
        samesite_count = sum(bool(cookie["samesite"]) for cookie in cookies)
        secured = secure_count + httponly_count + samesite_count
        fraction = secured / attribute_count
        status = "PASS" if secured == attribute_count else ("PARTIAL" if secured else "FAIL")
        detail = (
            f"{len(cookies)} cookie(s); Secure {secure_count}/{len(cookies)}, "
            f"HttpOnly {httponly_count}/{len(cookies)}, SameSite {samesite_count}/{len(cookies)}."
        )
        _add_check(checks, "Attributs des cookies", status, detail, WEIGHTS["Attributs des cookies"], fraction)

    if final.scheme.lower() != "https" or tls is None:
        _add_check(checks, "Certificat TLS", "N/A", "Aucune connexion TLS vérifiable pour l’URL finale.", WEIGHTS["Certificat TLS"])
        _add_check(checks, "Version TLS", "N/A", "Aucune connexion TLS vérifiable pour l’URL finale.", WEIGHTS["Version TLS"])
    else:
        tls_ok = bool(tls.get("ok"))
        _add_check(
            checks, "Certificat TLS", "PASS" if tls_ok else "FAIL",
            "Certificat et nom d’hôte validés par la chaîne de confiance." if tls_ok else str(tls.get("error", "Échec de validation TLS.")),
            WEIGHTS["Certificat TLS"],
        )
        version = str(tls.get("version", ""))
        _add_check(
            checks, "Version TLS", "PASS" if tls_ok and version in {"TLSv1.2", "TLSv1.3"} else "FAIL",
            version if tls_ok else "Version non vérifiée car la négociation TLS a échoué.", WEIGHTS["Version TLS"],
        )

    return checks


def audit_site(value: str, timeout: float = 8.0) -> SiteAudit:
    try:
        url = normalize_url(value)
    except ValueError as error:
        return SiteAudit(initial_url=value, error=str(error))

    result = SiteAudit(initial_url=url)
    try:
        response = requests.get(
            url,
            timeout=timeout,
            allow_redirects=True,
            stream=True,
            headers={"User-Agent": "ConfigurationSecurityAuditor/1.0"},
        )
        try:
            result.final_url = response.url
            result.status_code = response.status_code
            responses = [*response.history, response]
            result.redirects = [
                {
                    "status_code": item.status_code,
                    "url": item.url,
                    "location": urljoin(item.url, item.headers.get("Location", "")),
                }
                for item in response.history
            ]
            result.cookies = [cookie for item in responses for cookie in _cookie_records(item)]
            final = urlsplit(response.url)
            tls_target = final if final.scheme.lower() == "https" else urlsplit(url)
            if tls_target.scheme.lower() == "https" and tls_target.hostname:
                port = tls_target.port or 443
                result.tls = audit_tls(tls_target.hostname, port, timeout)
            result.checks = _header_checks(url, response.url, response.headers, response.history, result.cookies, result.tls)
            result.disclosures = _disclosure_records(response.headers)
            result.score = _score(result.checks)
        finally:
            response.close()
    except requests.RequestException as error:
        result.error = f"{type(error).__name__}: {error}"
    return result