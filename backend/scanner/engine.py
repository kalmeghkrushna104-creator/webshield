from typing import Any, Dict, List

from .cookies_check import run_cookies_check
from .disclosure_check import run_disclosure_check
from .dns_check import run_dns_check
from .headers_check import run_headers_check
from .port_check import run_authorized_port_check
from .scoring import calculate_webshield_score
from .ssrf_guard import ValidatedTarget, safe_fetch_with_redirect_validation
from .tls_check import run_tls_check


def execute_security_assessment(target: ValidatedTarget, checks: Dict[str, bool]) -> Dict[str, Any]:
    findings: List[Dict[str, Any]] = []
    check_results: Dict[str, Any] = {}

    final_url = target.normalized_url
    primary_ip = target.primary_ip
    response = None
    fetch_error = None

    if any(checks.get(k, False) for k in ("https_tls", "security_headers", "cookies", "info_disclosure")):
        try:
            final_url, response, _, final_validated = safe_fetch_with_redirect_validation(target.normalized_url)
            primary_ip = final_validated.primary_ip
        except Exception as exc:
            fetch_error = str(exc)

    if checks.get("https_tls", True):
        try:
            tls_res = run_tls_check(target.hostname, primary_ip)
            findings.extend(tls_res["findings"])
            check_results["https_tls"] = tls_res["module"]
        except Exception as exc:
            check_results["https_tls"] = {"status": "unavailable", "summary": str(exc), "details": {}}
    else:
        check_results["https_tls"] = {"status": "skipped", "summary": "Not selected for this assessment.", "details": {}}

    if checks.get("security_headers", True):
        if response is None:
            check_results["security_headers"] = {
                "status": "unavailable",
                "summary": fetch_error or "Target HTTP endpoint unreachable.",
                "details": {},
            }
        else:
            hdr_res = run_headers_check(dict(response.headers), final_url, response.status_code)
            findings.extend(hdr_res["findings"])
            check_results["security_headers"] = hdr_res["module"]
    else:
        check_results["security_headers"] = {"status": "skipped", "summary": "Not selected for this assessment.", "details": {}}

    if checks.get("cookies", True):
        if response is None:
            check_results["cookies"] = {
                "status": "unavailable",
                "summary": fetch_error or "Target HTTP endpoint unreachable.",
                "details": {},
            }
        else:
            raw_cookies = response.raw.headers.getlist("Set-Cookie") if hasattr(response.raw, "headers") and hasattr(response.raw.headers, "getlist") else (
                [response.headers["Set-Cookie"]] if "Set-Cookie" in response.headers else []
            )
            cookie_res = run_cookies_check(raw_cookies, final_url.startswith("https://"))
            findings.extend(cookie_res["findings"])
            check_results["cookies"] = cookie_res["module"]
    else:
        check_results["cookies"] = {"status": "skipped", "summary": "Not selected for this assessment.", "details": {}}

    if checks.get("info_disclosure", True):
        if response is None:
            check_results["info_disclosure"] = {
                "status": "unavailable",
                "summary": fetch_error or "Target HTTP endpoint unreachable.",
                "details": {},
            }
        else:
            disc_res = run_disclosure_check(dict(response.headers))
            findings.extend(disc_res["findings"])
            check_results["info_disclosure"] = disc_res["module"]
    else:
        check_results["info_disclosure"] = {"status": "skipped", "summary": "Not selected for this assessment.", "details": {}}

    if checks.get("dns_info", True):
        try:
            dns_res = run_dns_check(target.hostname, target.resolved_ips)
            findings.extend(dns_res["findings"])
            check_results["dns_info"] = dns_res["module"]
        except Exception as exc:
            check_results["dns_info"] = {"status": "unavailable", "summary": str(exc), "details": {}}
    else:
        check_results["dns_info"] = {"status": "skipped", "summary": "Not selected for this assessment.", "details": {}}

    if checks.get("port_assessment", False):
        try:
            port_res = run_authorized_port_check(primary_ip)
            findings.extend(port_res["findings"])
            check_results["port_assessment"] = port_res["module"]
        except Exception as exc:
            check_results["port_assessment"] = {"status": "unavailable", "summary": str(exc), "details": {}}
    else:
        check_results["port_assessment"] = {
            "status": "skipped",
            "summary": "Disabled by default (requires explicit opt-in).",
            "details": {},
        }

    score_summary = calculate_webshield_score(findings)
    return {
        "final_url": final_url,
        "resolved_ip": primary_ip,
        "findings": findings,
        "check_results": check_results,
        "score_summary": score_summary,
    }
