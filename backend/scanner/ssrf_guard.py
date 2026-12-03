import ipaddress
import socket
from dataclasses import dataclass
from typing import Dict, List, Optional, Tuple
from urllib.parse import urljoin, urlparse

import requests

BLOCKED_HOSTNAMES = {
    "localhost",
    "localhost.localdomain",
    "ip6-localhost",
    "ip6-loopback",
    "metadata",
    "metadata.google.internal",
    "metadata.aws.internal",
    "169.254.169.254",
}

BLOCKED_SUFFIXES = (
    ".localhost",
    ".local",
    ".internal",
    ".localdomain",
    ".home.arpa",
    ".lan",
    ".corp",
    ".intranet",
)


@dataclass
class ValidatedTarget:
    normalized_url: str
    hostname: str
    scheme: str
    port: int
    resolved_ips: List[str]
    primary_ip: str


def is_public_ip(raw_ip: str) -> bool:
    try:
        ip_str = raw_ip.split("%")[0].strip()
        ip_obj = ipaddress.ip_address(ip_str)
    except ValueError:
        return False

    if ip_obj.version == 6 and ip_obj.ipv4_mapped is not None:
        ip_obj = ip_obj.ipv4_mapped

    return bool(
        ip_obj.is_global
        and not ip_obj.is_private
        and not ip_obj.is_loopback
        and not ip_obj.is_link_local
        and not ip_obj.is_multicast
        and not ip_obj.is_reserved
        and not ip_obj.is_unspecified
    )


def normalize_target_url(raw_input: str):
    trimmed = (raw_input or "").strip()
    if not trimmed:
        raise ValueError("Please enter a website URL.")

    if "://" not in trimmed:
        trimmed = f"https://{trimmed}"

    parsed = urlparse(trimmed)
    if parsed.scheme not in ("http", "https"):
        raise ValueError("Only HTTP and HTTPS protocols are permitted.")
    if parsed.username or parsed.password:
        raise ValueError("Embedded credentials in URLs are not allowed.")
    if parsed.port is not None and parsed.port not in (80, 443):
        raise ValueError("Only standard web ports (80 and 443) are permitted.")
    if not parsed.hostname:
        raise ValueError("Target hostname is missing.")

    return parsed


def validate_and_resolve_target(raw_input: str) -> ValidatedTarget:
    parsed = normalize_target_url(raw_input)
    hostname = parsed.hostname.lower().rstrip(".")

    if hostname in BLOCKED_HOSTNAMES or any(hostname.endswith(sfx) for sfx in BLOCKED_SUFFIXES):
        raise ValueError(f'Target "{hostname}" is blocked by SSRF policy (local or internal host).')

    # Literal IP address check
    try:
        ipaddress.ip_address(hostname)
        if not is_public_ip(hostname):
            raise ValueError(f'Target IP "{hostname}" is private, loopback, or reserved.')
        port = parsed.port or (443 if parsed.scheme == "https" else 80)
        return ValidatedTarget(
            normalized_url=parsed.geturl(),
            hostname=hostname,
            scheme=parsed.scheme,
            port=port,
            resolved_ips=[hostname],
            primary_ip=hostname,
        )
    except ValueError as err:
        if "private, loopback, or reserved" in str(err):
            raise

    if "." not in hostname:
        raise ValueError("Single-label internal hostnames are not permitted.")

    try:
        addr_info = socket.getaddrinfo(hostname, None, proto=socket.IPPROTO_TCP)
    except socket.gaierror as exc:
        raise ValueError(f'DNS resolution failed for "{hostname}".') from exc

    resolved_ips: List[str] = []
    for item in addr_info:
        ip_str = item[4][0]
        if ip_str not in resolved_ips:
            if not is_public_ip(ip_str):
                raise ValueError(f'SSRF protection blocked "{hostname}": resolved to non-public IP ({ip_str}).')
            resolved_ips.append(ip_str)

    if not resolved_ips:
        raise ValueError(f'No DNS address records found for "{hostname}".')

    ipv4 = next((ip for ip in resolved_ips if ":" not in ip), resolved_ips[0])
    port = parsed.port or (443 if parsed.scheme == "https" else 80)

    return ValidatedTarget(
        normalized_url=parsed.geturl(),
        hostname=hostname,
        scheme=parsed.scheme,
        port=port,
        resolved_ips=resolved_ips,
        primary_ip=ipv4,
    )


def safe_fetch_with_redirect_validation(
    raw_url: str, timeout: float = 7.0, max_redirects: int = 5
) -> Tuple[str, requests.Response, List[Dict[str, object]], ValidatedTarget]:
    current_url = raw_url
    redirect_chain: List[Dict[str, object]] = []

    for hop in range(max_redirects + 1):
        validated = validate_and_resolve_target(current_url)
        response = requests.get(
            validated.normalized_url,
            allow_redirects=False,
            timeout=timeout,
            stream=True,
            headers={
                "User-Agent": "WebShield-Security-Assessor/1.0 (+Non-Destructive-Audit)",
                "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
            },
        )
        response.close()

        is_redirect = 300 <= response.status_code < 400
        location: Optional[str] = response.headers.get("Location")

        if is_redirect and location:
            next_url = urljoin(validated.normalized_url, location)
            validate_and_resolve_target(next_url)
            redirect_chain.append(
                {
                    "url": validated.normalized_url,
                    "status": response.status_code,
                    "location": next_url,
                }
            )
            if hop == max_redirects:
                raise ValueError(f"Exceeded maximum redirect hops ({max_redirects}).")
            current_url = next_url
            continue

        return validated.normalized_url, response, redirect_chain, validated

    raise ValueError("Unexpected redirect resolution termination.")
