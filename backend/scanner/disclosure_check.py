import re
from typing import Any, Dict, List


def run_disclosure_check(headers: Dict[str, str]) -> Dict[str, Any]:
    normalized = {k.lower(): v for k, v in headers.items()}
    watch_headers = ("server", "x-powered-by", "x-aspnet-version", "x-aspnetmvc-version", "x-generator", "via")
    exposed = [{"header": h, "value": normalized[h]} for h in watch_headers if h in normalized and normalized[h]]

    findings: List[Dict[str, Any]] = []
    for item in exposed:
        has_version = bool(re.search(r"\d+\.\d+", item["value"]))
        if item["header"] == "x-powered-by" or item["header"].startswith("x-aspnet") or has_version:
            severity = "Medium" if (item["header"] == "x-powered-by" or item["header"].startswith("x-aspnet")) else "Low"
            findings.append(
                {
                    "category": "Information Disclosure",
                    "title": f'Technology Header Exposed ({item["header"]})',
                    "severity": severity,
                    "status": "Open",
                    "description": "Response headers expose server software or runtime versions.",
                    "evidence": f'{item["header"]}: {item["value"]}',
                    "recommendation": f'Suppress or strip the "{item["header"]}" header at the web server or reverse proxy.',
                }
            )

    status = "passed" if not findings else "warning"
    summary = (
        "No server or framework fingerprinting headers detected."
        if not exposed
        else f"{len(exposed)} technology header(s) observed ({len(findings)} exposing version/runtime details)."
    )
    return {
        "findings": findings,
        "module": {"status": status, "summary": summary, "details": {"exposedHeaders": exposed}},
    }
