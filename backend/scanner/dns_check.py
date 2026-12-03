from typing import Any, Dict, List

import dns.resolver


def _query_records(name: str, rtype: str) -> List[Any]:
    try:
        answers = dns.resolver.resolve(name, rtype, lifetime=3.5)
        return [r.to_text().strip('"') for r in answers]
    except Exception:
        return []


def run_dns_check(hostname: str, public_ips: List[str]) -> Dict[str, Any]:
    a_records = _query_records(hostname, "A")
    aaaa_records = _query_records(hostname, "AAAA")
    mx_records = _query_records(hostname, "MX")
    txt_records = _query_records(hostname, "TXT")
    ns_records = _query_records(hostname, "NS")
    cname_records = _query_records(hostname, "CNAME")
    dmarc_records = _query_records(f"_dmarc.{hostname}", "TXT")

    has_spf = any("v=spf1" in t.lower() for t in txt_records)
    has_dmarc = any("v=dmarc1" in t.lower() for t in dmarc_records)

    findings: List[Dict[str, Any]] = []
    if mx_records and (not has_spf or not has_dmarc):
        findings.append(
            {
                "category": "DNS / Domain",
                "title": "Incomplete Email Authentication DNS Records (SPF / DMARC)",
                "severity": "Low",
                "status": "Open",
                "description": "The domain publishes MX records without complete SPF and DMARC TXT records.",
                "evidence": f"MX count: {len(mx_records)} | SPF present: {has_spf} | DMARC present: {has_dmarc}",
                "recommendation": "Publish valid SPF (v=spf1) and DMARC (v=DMARC1) TXT records.",
            }
        )

    return {
        "findings": findings,
        "module": {
            "status": "passed",
            "summary": f"Resolved {len(a_records)} IPv4, {len(aaaa_records)} IPv6, {len(mx_records)} MX, and {len(ns_records)} NS records.",
            "details": {
                "hostname": hostname,
                "publicIps": public_ips,
                "a": a_records,
                "aaaa": aaaa_records,
                "mx": mx_records,
                "txt": txt_records[:10],
                "ns": ns_records,
                "cname": cname_records,
                "hasSpf": has_spf,
                "hasDmarc": has_dmarc,
            },
        },
    }
