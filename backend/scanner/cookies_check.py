import re
from typing import Any, Dict, List


def run_cookies_check(set_cookie_headers: List[str], is_https: bool) -> Dict[str, Any]:
    parsed = []
    findings: List[Dict[str, Any]] = []

    for raw in set_cookie_headers:
        parts = [p.strip() for p in raw.split(";") if p.strip()]
        if not parts:
            continue
        name = parts[0].split("=", 1)[0].strip()
        attrs = [p.lower() for p in parts[1:]]
        has_secure = "secure" in attrs
        has_httponly = "httponly" in attrs
        same_site_attr = next((a for a in attrs if a.startswith("samesite=")), None)
        same_site = same_site_attr.split("=", 1)[1] if same_site_attr else None

        parsed.append(
            {
                "name": name,
                "hasSecure": has_secure,
                "hasHttpOnly": has_httponly,
                "sameSite": same_site,
            }
        )

        missing = []
        if not has_secure:
            missing.append("Secure")
        if not has_httponly:
            missing.append("HttpOnly")
        if not same_site:
            missing.append("SameSite")

        if missing:
            is_sensitive = bool(re.search(r"sess|token|auth|sid|jwt|csrf|id", name, re.IGNORECASE))
            severity = "High" if ((not has_secure and is_https) or is_sensitive) else "Medium"
            findings.append(
                {
                    "category": "Cookie Security",
                    "title": f'Cookie "{name}" Missing Security Attributes ({", ".join(missing)})',
                    "severity": severity,
                    "status": "Open",
                    "description": "Missing cookie security attributes weaken transport, XSS, and CSRF protections.",
                    "evidence": f'Cookie: {name} | Secure={has_secure} | HttpOnly={has_httponly} | SameSite={same_site or "missing"}',
                    "recommendation": "Set Secure, HttpOnly, and SameSite=Lax (or Strict) on session cookies.",
                }
            )

    if not parsed:
        return {
            "findings": [],
            "module": {
                "status": "passed",
                "summary": "No Set-Cookie headers were returned on the initial GET request.",
                "details": {"cookies": []},
            },
        }

    status = "passed" if not findings else "warning"
    summary = (
        f"Analyzed {len(parsed)} cookie(s); all security flags present."
        if not findings
        else f"{len(findings)} of {len(parsed)} cookie(s) missing recommended security attributes."
    )
    return {
        "findings": findings,
        "module": {"status": status, "summary": summary, "details": {"cookies": parsed}},
    }
