import socket
import time
from typing import Any, Dict, List

from .ssrf_guard import is_public_ip

RESTRICTED_COMMON_PORTS = [
    {"port": 21, "service": "FTP", "risk": "High", "note": "Cleartext file transfer protocol exposed publicly."},
    {"port": 22, "service": "SSH", "risk": "Low", "note": "Remote shell port reachable from public internet."},
    {"port": 25, "service": "SMTP", "risk": "Low", "note": "Mail transfer port exposed."},
    {"port": 53, "service": "DNS", "risk": "Info", "note": "DNS service port open."},
    {"port": 80, "service": "HTTP", "risk": "Info", "note": "Standard unencrypted web port."},
    {"port": 443, "service": "HTTPS", "risk": "Info", "note": "Standard encrypted web port."},
    {"port": 3306, "service": "MySQL", "risk": "High", "note": "Database port should not be publicly accessible."},
    {"port": 5432, "service": "PostgreSQL", "risk": "High", "note": "Database port should not be publicly accessible."},
    {"port": 8080, "service": "HTTP-Alt", "risk": "Medium", "note": "Alternate web/proxy port exposed."},
    {"port": 8443, "service": "HTTPS-Alt", "risk": "Low", "note": "Alternate HTTPS admin port exposed."},
]


def run_authorized_port_check(primary_ip: str) -> Dict[str, Any]:
    if not is_public_ip(primary_ip):
        raise ValueError("Port assessment rejected non-public IP address.")

    findings: List[Dict[str, Any]] = []
    port_results: List[Dict[str, Any]] = []

    family = socket.AF_INET6 if ":" in primary_ip else socket.AF_INET
    for entry in RESTRICTED_COMMON_PORTS:
        state = "closed"
        sock = socket.socket(family, socket.SOCK_STREAM)
        sock.settimeout(1.1)
        try:
            res = sock.connect_ex((primary_ip, entry["port"]))
            state = "open" if res == 0 else "closed"
        except socket.timeout:
            state = "timeout"
        except OSError:
            state = "closed"
        finally:
            sock.close()

        port_results.append(
            {
                "port": entry["port"],
                "service": entry["service"],
                "state": state,
                "note": entry["note"],
            }
        )

        if state == "open" and entry["risk"] in ("High", "Medium", "Low"):
            findings.append(
                {
                    "category": "Authorized Ports",
                    "title": f'Publicly Reachable {entry["service"]} Port ({entry["port"]}/TCP)',
                    "severity": entry["risk"],
                    "status": "Open",
                    "description": entry["note"],
                    "evidence": f'Authorized TCP connect succeeded to {primary_ip}:{entry["port"]}.',
                    "recommendation": f'Restrict port {entry["port"]} ({entry["service"]}) using firewall allowlists or private VPN access.',
                }
            )

        time.sleep(0.08)

    open_ports = [p for p in port_results if p["state"] == "open"]
    has_high_risk_port = any(p["port"] in (21, 3306, 5432) for p in open_ports)
    return {
        "findings": findings,
        "module": {
            "status": "failed" if has_high_risk_port else "passed",
            "summary": f'Checked {len(port_results)} predefined common ports; {len(open_ports)} open.',
            "details": {"targetIp": primary_ip, "ports": port_results},
        },
    }
