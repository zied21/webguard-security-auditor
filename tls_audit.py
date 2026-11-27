import socket
import ssl


def _name_parts(name: tuple) -> str:
    return ", ".join(f"{key}={value}" for group in name for key, value in group)


def audit_tls(host: str, port: int, timeout: float) -> dict[str, object]:
    """Connect with normal CA and hostname verification; never disable TLS checks."""
    context = ssl.create_default_context()
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    try:
        with socket.create_connection((host, port), timeout=timeout) as raw_socket:
            with context.wrap_socket(raw_socket, server_hostname=host) as tls_socket:
                certificate = tls_socket.getpeercert()
                return {
                    "ok": True,
                    "version": tls_socket.version(),
                    "subject": _name_parts(certificate.get("subject", ())),
                    "issuer": _name_parts(certificate.get("issuer", ())),
                    "not_before": certificate.get("notBefore", "Indisponible"),
                    "not_after": certificate.get("notAfter", "Indisponible"),
                    "sans": [value for kind, value in certificate.get("subjectAltName", ()) if kind == "DNS"],
                    "hostname_verified": True,
                    "chain_verified": True,
                }
    except (OSError, ssl.SSLError, ValueError) as error:
        return {"ok": False, "error": f"{type(error).__name__}: {error}"}