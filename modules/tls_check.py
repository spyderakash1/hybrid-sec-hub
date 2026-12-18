from datetime import datetime, timezone
import socket
import ssl
from urllib.parse import urlparse

from cryptography import x509


def clean_hostname(raw: str) -> str:
    text = raw.strip()
    if "://" in text:
        return urlparse(text).hostname or ""
    return text.split("/")[0].split(":")[0]


def inspect_tls(host_input: str, port: int = 443, timeout: int = 5) -> dict:
    host = clean_hostname(host_input)
    if not host:
        return {"host": host_input, "status": "ERROR", "detail": "Invalid hostname"}

    try:
        ctx = ssl.create_default_context()
        with socket.create_connection((host, port), timeout=timeout) as sock:
            with ctx.wrap_socket(sock, server_hostname=host) as ssock:
                tls_version = ssock.version()
                cipher = ssock.cipher()[0]
                der_cert = ssock.getpeercert(binary_form=True)

        cert = x509.load_der_x509_certificate(der_cert)
        expiry = cert.not_valid_after_utc
        days_left = (expiry - datetime.now(timezone.utc)).days

        risk = "PASS"
        notes = []
        if tls_version not in {"TLSv1.2", "TLSv1.3"}:
            risk = "HIGH"
            notes.append(f"Deprecated protocol: {tls_version}")
        if days_left <= 30:
            risk = "CRITICAL" if days_left <= 7 else "HIGH"
            notes.append(f"Certificate expires in {days_left} days")

        return {
            "host": host,
            "tls_version": tls_version,
            "cipher": cipher,
            "days_remaining": days_left,
            "expires_utc": expiry.strftime("%Y-%m-%d"),
            "issuer": cert.issuer.rfc4514_string(),
            "status": risk,
            "notes": "; ".join(notes) if notes else "Encryption hygiene OK",
        }
    except Exception as exc:
        return {"host": host, "status": "ERROR", "notes": str(exc)}
