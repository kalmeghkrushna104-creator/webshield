from typing import Any, Dict, List

SEVERITY_DEDUCTIONS = {
    "Critical": 25,
    "High": 15,
    "Medium": 8,
    "Low": 3,
}


def calculate_webshield_score(findings: List[Dict[str, Any]]) -> Dict[str, Any]:
    critical = 0
    high = 0
    medium = 0
    low = 0
    total_deductions = 0

    for finding in findings:
        if finding.get("status", "Open") != "Open":
            continue
        severity = finding["severity"]
        total_deductions += SEVERITY_DEDUCTIONS.get(severity, 0)
        if severity == "Critical":
            critical += 1
        elif severity == "High":
            high += 1
        elif severity == "Medium":
            medium += 1
        elif severity == "Low":
            low += 1

    score = max(0, 100 - total_deductions)
    if score >= 90:
        risk_level = "Low Risk"
    elif score >= 70:
        risk_level = "Moderate Risk"
    elif score >= 40:
        risk_level = "High Risk"
    else:
        risk_level = "Critical Risk"

    return {
        "security_score": score,
        "risk_level": risk_level,
        "total_findings": critical + high + medium + low,
        "critical_count": critical,
        "high_count": high,
        "medium_count": medium,
        "low_count": low,
        "total_deductions": total_deductions,
        "scoring_note": (
            "Proposed WebShield Scoring Method (Initial 100; Critical -25, High -15, Medium -8, Low -3). "
            "Educational risk heuristic, not an industry-standard CVSS or compliance rating."
        ),
    }
