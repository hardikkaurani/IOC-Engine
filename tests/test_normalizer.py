from __future__ import annotations

from app.schemas import IOCType
from app.services.normalizer import (
    extract_iocs_from_text,
    normalize_ioc,
    refang,
    sanitize_raw_indicator,
)


def test_refang_variants() -> None:
    assert refang("hxxps://evil[.]example[.]com/a") == "https://evil.example.com/a"
    assert refang("185[.]220(.)101{.}1") == "185.220.101.1"


def test_normalize_ip_filters_private_and_loopback() -> None:
    assert normalize_ioc("127.0.0.1") is None
    assert normalize_ioc("10.0.0.1") is None
    assert normalize_ioc("192.168.1.50") is None
    pub = normalize_ioc("185.220.101.1:8443")
    assert pub is not None
    assert pub.ioc_type == IOCType.IP
    assert pub.value == "185.220.101.1"


def test_normalize_domain_and_url() -> None:
    dom = normalize_ioc("  MALWARE.Example.COM. ")
    assert dom is not None
    assert dom.ioc_type == IOCType.DOMAIN
    assert dom.value == "malware.example.com"

    url = normalize_ioc("hxxps://Evil[.]Example[.]com:443/dropper.exe#frag")
    assert url is not None
    assert url.ioc_type == IOCType.URL
    assert url.value == "https://evil.example.com/dropper.exe"


def test_normalize_hashes_and_cve() -> None:
    md5 = normalize_ioc("D41D8CD98F00B204E9800998ECF8427E")
    assert md5 is not None and md5.ioc_type == IOCType.MD5 and md5.value.islower()

    sha256 = normalize_ioc("a" * 64)
    assert sha256 is not None and sha256.ioc_type == IOCType.SHA256

    cve = normalize_ioc("cve-2024-3094")
    assert cve is not None and cve.ioc_type == IOCType.CVE and cve.value == "CVE-2024-3094"

    assert normalize_ioc("not-a-valid-indicator!!!") is None


def test_extract_iocs_from_text_deduplicates_and_masks_urls() -> None:
    text = """
    Observed C2 at hxxps://bad-actor[.]top:8443/gate.php and fallback IP 45.155.205.91.
    Ignore internal 192.168.1.10. Hash: 44d88612fea8a8f36de82e1278abb02f.
    Exploiting CVE-2024-3094. Duplicate IP 45.155.205.91.
    """
    extracted = extract_iocs_from_text(text)
    pairs = {(i.ioc_type, i.value) for i in extracted}
    assert (IOCType.URL, "https://bad-actor.top:8443/gate.php") in pairs
    assert (IOCType.IP, "45.155.205.91") in pairs
    assert (IOCType.MD5, "44d88612fea8a8f36de82e1278abb02f") in pairs
    assert (IOCType.CVE, "CVE-2024-3094") in pairs
    # Domain inside URL should not be emitted separately
    assert (IOCType.DOMAIN, "bad-actor.top") not in pairs
    # Private IP should be excluded
    assert (IOCType.IP, "192.168.1.10") not in pairs


def test_idna_punycode_tld_and_ipv6_extraction_and_sanitize() -> None:
    dom = normalize_ioc("тест.рф")
    assert dom is not None
    assert dom.ioc_type == IOCType.DOMAIN
    assert dom.value.endswith(".xn--p1ai")

    extracted = extract_iocs_from_text(
        "Public IPv6 2606:4700:4700::1111 and loopback ::1 and link-local fe80::1"
    )
    ips = {i.value for i in extracted if i.ioc_type == IOCType.IP}
    assert "2606:4700:4700::1111" in ips
    assert "::1" not in ips
    assert "fe80::1" not in ips

    sanitized = sanitize_raw_indicator("hxxps://admin:supersecret@evil[.]com:8443/login?a=1")
    assert "supersecret" not in sanitized
    assert "admin" not in sanitized
    assert sanitized == "https://evil.com:8443/login?a=1"
