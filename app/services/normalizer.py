from __future__ import annotations

import ipaddress
import re
from dataclasses import dataclass
from urllib.parse import urlparse, urlunparse

from app.config import get_settings
from app.schemas import IOCType

# Patterns for safe extraction from arbitrary text (including defanged IOCs)
_URL_RE = re.compile(
    r"(?:https?|hxxps?|ftp)://[^\s<>\"'\)]+",
    re.IGNORECASE,
)
_IPV4_RE = re.compile(
    r"\b(?:(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)(?:\[\.\]|\.)){3}"
    r"(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\b"
)
_IPV6_RE = re.compile(r"(?<![:\w])(?:[0-9a-fA-F]{0,4}:){2,7}[0-9a-fA-F]{0,4}(?![:\w])")
_SHA256_RE = re.compile(r"\b[a-fA-F0-9]{64}\b")
_SHA1_RE = re.compile(r"\b[a-fA-F0-9]{40}\b")
_MD5_RE = re.compile(r"\b[a-fA-F0-9]{32}\b")
_CVE_RE = re.compile(r"\bCVE-\d{4}-\d{4,7}\b", re.IGNORECASE)
_DOMAIN_RE = re.compile(
    r"\b(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?(?:\[\.\]|\.))+"
    r"[a-zA-Z]{2,24}\b"
)

_STRICT_DOMAIN_RE = re.compile(
    r"^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+(?:[a-z]{2,24}|xn--[a-z0-9]{2,59})$"
)
_STRICT_CVE_RE = re.compile(r"^CVE-\d{4}-\d{4,7}$")


@dataclass(frozen=True, slots=True)
class NormalizedIOC:
    ioc_type: IOCType
    value: str
    raw_value: str


def refang(raw: str) -> str:
    """Convert common defanged IOC notations back to canonical form."""
    text = raw.strip()
    text = re.sub(r"^hxxps://", "https://", text, flags=re.IGNORECASE)
    text = re.sub(r"^hxxp://", "http://", text, flags=re.IGNORECASE)
    text = text.replace("[.]", ".").replace("(.)", ".").replace("{.}", ".")
    text = text.replace("[:]", ":").replace("[://]", "://")
    text = text.replace("[@]", "@")
    return text


def sanitize_raw_indicator(raw: str, max_len: int = 2048) -> str:
    """Strip embedded URL credentials (userinfo) before persisting raw indicators."""
    text = raw.strip()
    if "://" in refang(text):
        try:
            parsed = urlparse(refang(text))
            if parsed.username is not None or parsed.password is not None:
                host = parsed.hostname or ""
                if ":" in host:
                    host = f"[{host}]"
                netloc = f"{host}:{parsed.port}" if parsed.port else host
                text = urlunparse(
                    (parsed.scheme, netloc, parsed.path, parsed.params, parsed.query, parsed.fragment)
                )
        except ValueError:
            pass
    return text[:max_len]


def _is_disallowed_ip(ip_obj: ipaddress.IPv4Address | ipaddress.IPv6Address, allow_private: bool) -> bool:
    if ip_obj.is_unspecified or ip_obj.is_multicast or ip_obj.is_loopback or ip_obj.is_link_local:
        return True
    if not allow_private and (ip_obj.is_private or ip_obj.is_reserved):
        return True
    return False


def normalize_ip(raw: str, allow_private: bool | None = None) -> NormalizedIOC | None:
    if allow_private is None:
        allow_private = get_settings().allow_private_ips
    cleaned = refang(raw).strip().strip("[]")
    # Strip optional port if IPv4:port
    if ":" in cleaned and cleaned.count(":") == 1 and "." in cleaned:
        host_part, port_part = cleaned.split(":", 1)
        if port_part.isdigit():
            cleaned = host_part
    try:
        ip_obj = ipaddress.ip_address(cleaned)
    except ValueError:
        return None
    if _is_disallowed_ip(ip_obj, allow_private):
        return None
    return NormalizedIOC(ioc_type=IOCType.IP, value=str(ip_obj), raw_value=raw)


def normalize_domain(raw: str) -> NormalizedIOC | None:
    cleaned = refang(raw).strip().rstrip(".").lower()
    if not cleaned or len(cleaned) > 253:
        return None
    if "/" in cleaned or " " in cleaned or ":" in cleaned:
        return None
    # Reject pure IP addresses masquerading as domains
    try:
        ipaddress.ip_address(cleaned)
        return None
    except ValueError:
        pass
    try:
        ascii_domain = cleaned.encode("idna").decode("ascii").lower()
    except UnicodeError:
        return None
    if not _STRICT_DOMAIN_RE.match(ascii_domain):
        return None
    return NormalizedIOC(ioc_type=IOCType.DOMAIN, value=ascii_domain, raw_value=raw)


def normalize_url(raw: str, allow_private: bool | None = None) -> NormalizedIOC | None:
    if allow_private is None:
        allow_private = get_settings().allow_private_ips
    cleaned = refang(raw).strip()
    if not cleaned or len(cleaned) > 2048 or any(ch.isspace() for ch in cleaned):
        return None
    try:
        parsed = urlparse(cleaned)
    except ValueError:
        return None
    scheme = parsed.scheme.lower()
    if scheme not in {"http", "https", "ftp"}:
        return None
    if not parsed.netloc or not parsed.hostname:
        return None
    host = parsed.hostname.lower().rstrip(".")
    # Validate host is either a valid public IP or a valid domain
    ip_norm = normalize_ip(host, allow_private=allow_private)
    if ip_norm is None and normalize_domain(host) is None:
        return None

    # Reconstruct netloc preserving port if valid, stripping userinfo for safety
    port = parsed.port
    if port is not None and ((scheme == "http" and port == 80) or (scheme == "https" and port == 443)):
        netloc = host if ":" not in host else f"[{host}]"
    elif port is not None:
        netloc = f"[{host}]:{port}" if ":" in host else f"{host}:{port}"
    else:
        netloc = f"[{host}]" if ":" in host else host

    path = parsed.path or "/"
    normalized = urlunparse((scheme, netloc, path, parsed.params, parsed.query, ""))
    return NormalizedIOC(ioc_type=IOCType.URL, value=normalized, raw_value=raw)


def normalize_hash(raw: str, expected_type: IOCType | None = None) -> NormalizedIOC | None:
    cleaned = raw.strip().lower()
    if not re.fullmatch(r"[a-f0-9]+", cleaned):
        return None
    length_map = {32: IOCType.MD5, 40: IOCType.SHA1, 64: IOCType.SHA256}
    detected = length_map.get(len(cleaned))
    if detected is None:
        return None
    if expected_type is not None and detected != expected_type:
        return None
    return NormalizedIOC(ioc_type=detected, value=cleaned, raw_value=raw)


def normalize_cve(raw: str) -> NormalizedIOC | None:
    cleaned = raw.strip().upper()
    if not _STRICT_CVE_RE.match(cleaned):
        return None
    return NormalizedIOC(ioc_type=IOCType.CVE, value=cleaned, raw_value=raw)


def normalize_ioc(
    raw: str,
    ioc_type: IOCType | None = None,
    allow_private: bool | None = None,
) -> NormalizedIOC | None:
    """Validate and normalize a single IOC value.

    If `ioc_type` is omitted, infers the type deterministically.
    Returns None if malformed or disallowed (e.g. private/loopback IP).
    """
    if not raw or not isinstance(raw, str):
        return None
    stripped = raw.strip()
    if not stripped:
        return None

    if ioc_type is not None:
        dispatch = {
            IOCType.IP: lambda v: normalize_ip(v, allow_private=allow_private),
            IOCType.DOMAIN: normalize_domain,
            IOCType.URL: lambda v: normalize_url(v, allow_private=allow_private),
            IOCType.MD5: lambda v: normalize_hash(v, IOCType.MD5),
            IOCType.SHA1: lambda v: normalize_hash(v, IOCType.SHA1),
            IOCType.SHA256: lambda v: normalize_hash(v, IOCType.SHA256),
            IOCType.CVE: normalize_cve,
        }
        return dispatch[ioc_type](stripped)

    # Auto-detect order: CVE -> URL -> IP -> Hash -> Domain
    if stripped.upper().startswith("CVE-"):
        return normalize_cve(stripped)
    if "://" in refang(stripped):
        return normalize_url(stripped, allow_private=allow_private)
    ip_res = normalize_ip(stripped, allow_private=allow_private)
    if ip_res is not None:
        return ip_res
    hash_res = normalize_hash(stripped)
    if hash_res is not None:
        return hash_res
    return normalize_domain(stripped)


def extract_iocs_from_text(text: str, allow_private: bool | None = None) -> list[NormalizedIOC]:
    """Safely extract and normalize unique IOCs from unstructured text."""
    results: dict[tuple[IOCType, str], NormalizedIOC] = {}

    def _add(item: NormalizedIOC | None) -> None:
        if item is not None:
            key = (item.ioc_type, item.value)
            if key not in results:
                results[key] = item

    # 1. URLs first; mask matched spans so hosts inside URLs aren't duplicated as standalone domains/IPs
    masked = text
    for match in _URL_RE.finditer(text):
        raw_url = match.group(0).rstrip(".,;:")
        norm = normalize_url(raw_url, allow_private=allow_private)
        if norm is not None:
            _add(norm)
            masked = masked.replace(match.group(0), " ")

    for match in _CVE_RE.finditer(masked):
        _add(normalize_cve(match.group(0)))

    for match in _SHA256_RE.finditer(masked):
        _add(normalize_hash(match.group(0), IOCType.SHA256))

    for match in _SHA1_RE.finditer(masked):
        _add(normalize_hash(match.group(0), IOCType.SHA1))

    for match in _MD5_RE.finditer(masked):
        _add(normalize_hash(match.group(0), IOCType.MD5))

    for match in _IPV4_RE.finditer(masked):
        _add(normalize_ip(match.group(0), allow_private=allow_private))

    for match in _IPV6_RE.finditer(masked):
        _add(normalize_ip(match.group(0), allow_private=allow_private))

    for match in _DOMAIN_RE.finditer(masked):
        _add(normalize_domain(match.group(0)))

    return list(results.values())
