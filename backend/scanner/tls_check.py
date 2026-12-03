import socket
import ssl
from datetime import datetime, timezone
from typing import Any, Dict, List

from .ssrf_guard import is_public_ip, safe_fetch_with_redirect_validation


def _flatten_x509_name(tuples) -> Dict[str, str]:
    result: Dict[str, str] = {}
    for item in tuples or ():
        for k, v in item:
            result[str(k)] = str(v)
    return result


def run_tls_check(hostname: str, primary_ip: str) -> Dict[str, Any]:
    findings: List[Dict[str, Any]] = []
    if not is_public_ip(primary_ip):
        raise ValueError("SSRF guard blocked non-public IP in TLS inspection.")

    tls_info: Dict[str, Any] = {
        "available": False,
        "authorized": False,
        "protocol": None,
        "cipher": None,
        "subject": {},
        "issuer": {},
        "validFrom": None,
        "validTo": None,
        "daysRemaining": None,
        "error": None,
    }

    try:
        ctx = ssl.create_default_context()
        with socket.create_connection((primary_ip, 443), timeout=4.5) as sock:
            with ctx.wrap_socket(sock, server_hostname=hostname) as ssock:
                cert = ssock.getpeercert()
                cipher = ssock.cipher()
                tls_info["available"] = True
                tls_info["authorized"] = True
                tls_info["protocol"] = ssock.version()
                tls_info["cipher"] = cipher[0] if cipher else None
                tls_info["subject"] = _flatten_x509_name(cert.get("subject"))
                tls_info["issuer"] = _flatten_x509_name(cert.get("issuer"))
                tls_info["validFrom"] = cert.get("notBefore")
                tls_info["validTo"] = cert.get("notAfter")
                if cert.get("notAfter"):
                    expiry = datetime.strptime(cert["notAfter"], "%b %d %H:%M:%S %Y %Z").replace(
                        tzinfo=timezone.utc
                    )
                    tls_info["daysRemaining"] = (expiry - datetime.now(timezone.utc)).days
    except ssl.SSLCertVerificationError as exc:
        tls_info["available"] = True
        tls_info["authorized"] = False
        tls_info["error"] = str(exc)
    except Exception as exc:
        tls_info["available"] = False
        tls_info["error"] = str(exc)

    # HTTP availability & redirect check
    http_info: Dict[str, Any] = {"reachable": False, "redirectsToHttps": False, "statusCode": None}
    try:
        final_url, resp, chain, _ = safe_fetch_with_redirect_validation(f"http://{hostname}/", timeout=4.5, max_redirects=3)
        http_info["reachable"] = True
        http_info["statusCode"] = chain[0]["status"] if chain else resp.status_code
        http_info["redirectsToHttps"] = final_url.startswith("https://") or (
            bool(chain) and str(chain[0]["location"]).startswith("https://")
        )
    except Exception as exc:
        http_info["error"] = str(exc)

    if not tls_info["available"]:
        findings.append(
            {
                "category": "HTTPS / TLS",
                "title": "HTTPS Service Unavailable on Port 443",
                "severity": "Critical",
                "status": "Open",
                "description": "The target domain did not complete a TLS handshake on port 443.",
                "evidence": tls_info.get("error") or "TLS handshake failed.",
                "recommendation": "Enable HTTPS on port 443 with a valid CA-signed TLS certificate.",
            }
        )
        return {
            "findings": findings,
            "module": {"status": "failed", "summary": "HTTPS unavailable on port 443.", "details": {"tls": tls_info, "http": http_info}},
        }

    module_status = "passed"
    if not tls_info["authorized"]:
        module_status = "failed"
        findings.append(
            {
                "category": "HTTPS / TLS",
                "title": "Invalid or Untrusted TLS Certificate",
                "severity": "Critical",
                "status": "Open",
                "description": "The TLS certificate failed verification against trusted root authorities.",
                "evidence": tls_info.get("error") or "Certificate verification error.",
                "recommendation": "Install a valid certificate signed by a trusted Certificate Authority.",
            }
        )
    elif tls_info["daysRemaining"] is not None and tls_info["daysRemaining"] <= 0:
        module_status = "failed"
        findings.append(
            {
                "category": "HTTPS / TLS",
                "title": "Expired TLS Certificate",
                "severity": "Critical",
                "status": "Open",
                "description": "The server TLS certificate has expired.",
                "evidence": f'Expired on {tls_info["validTo"]}',
                "recommendation": "Renew the TLS certificate immediately and automate renewal.",
            }
        )
    elif tls_info["daysRemaining"] is not None and tls_info["daysRemaining"] <= 30:
        module_status = "warning"
        findings.append(
            {
                "category": "HTTPS / TLS",
                "title": "TLS Certificate Expiring Soon",
                "severity": "Medium",
                "status": "Open",
                "description": "The TLS certificate expires within 30 days.",
                "evidence": f'Valid until {tls_info["validTo"]} ({tls_info["daysRemaining"]} days remaining)',
                "recommendation": "Renew the certificate ahead of expiry.",
            }
        )

    if tls_info["protocol"] in ("TLSv1", "TLSv1.1"):
        module_status = "failed"
        findings.append(
            {
                "category": "HTTPS / TLS",
                "title": f'Deprecated TLS Protocol Negotiated ({tls_info["protocol"]})',
                "severity": "High",
                "status": "Open",
                "description": "An obsolete TLS protocol version was negotiated.",
                "evidence": f'Protocol: {tls_info["protocol"]} | Cipher: {tls_info["cipher"]}',
                "recommendation": "Disable TLS 1.0/1.1 and enforce TLS 1.2 and TLS 1.3.",
            }
        )

    if http_info["reachable"] and not http_info["redirectsToHttps"]:
        if module_status == "passed":
            module_status = "warning"
        findings.append(
            {
                "category": "HTTPS / TLS",
                "title": "HTTP Does Not Redirect to HTTPS",
                "severity": "Medium",
                "status": "Open",
                "description": "Port 80 (HTTP) responded without redirecting to HTTPS.",
                "evidence": f'HTTP status: {http_info["statusCode"]}',
                "recommendation": "Configure a permanent 301/308 redirect from HTTP to HTTPS.",
            }
        )

    summary = (
        f'Valid {tls_info["protocol"] or "TLS"} certificate ({tls_info["daysRemaining"]} days remaining).'
        if tls_info["authorized"]
        else f'Certificate validation issue: {tls_info.get("error") or "Untrusted"}.'
    )
    return {
        "findings": findings,
        "module": {"status": module_status, "summary": summary, "details": {"tls": tls_info, "http": http_info}},
    }
