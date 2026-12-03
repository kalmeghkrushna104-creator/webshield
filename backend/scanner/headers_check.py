import re
from typing import Any, Dict, List


def run_headers_check(headers: Dict[str, str], final_url: str, status_code: int) -> Dict[str, Any]:
    normalized = {k.lower(): v for k, v in headers.items()}
    csp = normalized.get("content-security-policy")
    hsts = normalized.get("strict-transport-security")
    xfo = normalized.get("x-frame-options")
    xcto = normalized.get("x-content-type-options")
    referrer = normalized.get("referrer-policy")
    permissions = normalized.get("permissions-policy")

    findings: List[Dict[str, Any]] = []
    missing_count = 0

    if not csp:
        missing_count += 1
        findings.append(
            {
                "category": "Security Headers",
                "title": "Missing Content-Security-Policy (CSP) Header",
                "severity": "High",
                "status": "Open",
                "description": "No Content-Security-Policy header was detected to mitigate XSS and script injection.",
                "evidence": f"HTTP {status_code} response from {final_url} lacked Content-Security-Policy.",
                "recommendation": "Define a strict Content-Security-Policy header limiting script and frame sources.",
            }
        )

    if final_url.startswith("https://") and not hsts:
        missing_count += 1
        findings.append(
            {
                "category": "Security Headers",
                "title": "Missing Strict-Transport-Security (HSTS) Header",
                "severity": "High",
                "status": "Open",
                "description": "HSTS prevents protocol downgrade and SSL-stripping attacks.",
                "evidence": f"HTTPS response from {final_url} lacked Strict-Transport-Security.",
                "recommendation": "Add Strict-Transport-Security: max-age=31536000; includeSubDomains.",
            }
        )

    has_frame_ancestors = bool(csp and re.search(r"frame-ancestors", csp, re.IGNORECASE))
    if not xfo and not has_frame_ancestors:
        missing_count += 1
        findings.append(
            {
                "category": "Security Headers",
                "title": "Missing Clickjacking Protection (X-Frame-Options)",
                "severity": "Medium",
                "status": "Open",
                "description": "Neither X-Frame-Options nor CSP frame-ancestors was present.",
                "evidence": "X-Frame-Options header missing and no frame-ancestors directive in CSP.",
                "recommendation": "Set X-Frame-Options: DENY (or SAMEORIGIN) and CSP frame-ancestors.",
            }
        )

    if not xcto or xcto.strip().lower() != "nosniff":
        missing_count += 1
        findings.append(
            {
                "category": "Security Headers",
                "title": "Missing or Misconfigured X-Content-Type-Options Header",
                "severity": "Medium",
                "status": "Open",
                "description": "Without nosniff, browsers may MIME-sniff responses.",
                "evidence": f'Observed X-Content-Type-Options: {xcto or "Not present"}',
                "recommendation": "Return X-Content-Type-Options: nosniff.",
            }
        )

    if not referrer:
        missing_count += 1
        findings.append(
            {
                "category": "Security Headers",
                "title": "Missing Referrer-Policy Header",
                "severity": "Low",
                "status": "Open",
                "description": "No Referrer-Policy header was returned.",
                "evidence": "Referrer-Policy header absent in response.",
                "recommendation": "Configure Referrer-Policy: strict-origin-when-cross-origin.",
            }
        )

    if not permissions:
        missing_count += 1
        findings.append(
            {
                "category": "Security Headers",
                "title": "Missing Permissions-Policy Header",
                "severity": "Low",
                "status": "Open",
                "description": "Permissions-Policy restricts access to browser APIs like camera and geolocation.",
                "evidence": "Permissions-Policy header absent in response.",
                "recommendation": "Add a Permissions-Policy header disabling unused browser features.",
            }
        )

    status = "passed" if missing_count == 0 else ("warning" if missing_count <= 2 else "failed")
    summary = (
        "All 6 core HTTP security headers are configured."
        if missing_count == 0
        else f"{missing_count} of 6 recommended security headers missing or misconfigured."
    )
    return {
        "findings": findings,
        "module": {
            "status": status,
            "summary": summary,
            "details": {
                "statusCode": status_code,
                "finalUrl": final_url,
                "headers": {
                    "Content-Security-Policy": csp,
                    "Strict-Transport-Security": hsts,
                    "X-Frame-Options": xfo,
                    "X-Content-Type-Options": xcto,
                    "Referrer-Policy": referrer,
                    "Permissions-Policy": permissions,
                },
            },
        },
    }
