"""Unit tests for the strict regex IOC patterns (ioc_extractor.patterns)."""

import pytest

from ioc_extractor.patterns import extract_iocs


def types_values(text):
    """Helper: return {(type, value), ...} for the matches in text."""
    return {(m.type, m.value) for m in extract_iocs(text)}


def values_of(text, ioc_type):
    return sorted(m.value for m in extract_iocs(text) if m.type == ioc_type)


# --------------------------------------------------------------------------- #
# Hashes — strict boundaries, correct length classification, no overlap
# --------------------------------------------------------------------------- #
class TestHashes:
    MD5 = "ce83a07f9851a09c993f33620dae383b"          # 32
    SHA1 = "da39a3ee5e6b4b0d3255bfef95601890afd80709"  # 40
    SHA256 = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"  # 64

    def test_md5_detected(self):
        assert values_of(f"hash: {self.MD5}", "md5") == [self.MD5]

    def test_sha1_detected(self):
        assert values_of(f"hash: {self.SHA1}", "sha1") == [self.SHA1]

    def test_sha256_detected(self):
        assert values_of(f"hash: {self.SHA256}", "sha256") == [self.SHA256]

    def test_sha256_not_also_reported_as_md5(self):
        # A 64-char hash must NOT be split/reported as a 32-char MD5.
        result = types_values(self.SHA256)
        assert ("sha256", self.SHA256) in result
        assert not any(t == "md5" for t, _ in result)

    def test_uppercase_normalized_to_lower(self):
        assert values_of(self.MD5.upper(), "md5") == [self.MD5]

    def test_too_short_rejected(self):
        # 31 hex chars is not a hash.
        assert extract_iocs("a" * 31) == []

    def test_too_long_rejected(self):
        # 65 hex chars: not 64, and the boundary stops it being a 64-run.
        assert not any(t in ("md5", "sha1", "sha256") for t, _ in types_values("a" * 65))

    def test_embedded_in_longer_hex_rejected(self):
        # 32 hex chars immediately followed by more hex must not match as MD5.
        assert values_of(self.MD5 + "ff", "md5") == []

    def test_multiple_hashes_on_one_line(self):
        text = f"{self.MD5} {self.MD5.replace('c', 'd')}"
        assert len(values_of(text, "md5")) == 2


# --------------------------------------------------------------------------- #
# CVE — including line-wrapped, and never misclassified
# --------------------------------------------------------------------------- #
class TestCVE:
    def test_basic(self):
        assert values_of("Exploited CVE-2021-40444 today", "cve") == ["CVE-2021-40444"]

    def test_lowercase_normalized(self):
        assert values_of("cve-2021-40444", "cve") == ["CVE-2021-40444"]

    def test_six_digit_suffix(self):
        assert values_of("CVE-2025-534690", "cve") == ["CVE-2025-534690"]

    def test_line_wrapped_first_hyphen(self):
        # "CVE-\n2024-9474" — newline after the first hyphen.
        assert values_of("flaw (CVE-\n2024-9474) and", "cve") == ["CVE-2024-9474"]

    def test_line_wrapped_second_hyphen(self):
        assert values_of("GlobalProtect (CVE-2024-\n3400) was", "cve") == ["CVE-2024-3400"]

    def test_two_cves_one_sentence(self):
        vals = values_of("(CVE-2024-0012, CVE-2025-0108)", "cve")
        assert vals == ["CVE-2024-0012", "CVE-2025-0108"]

    def test_cve_not_classified_as_other_type(self):
        # The CVE must only ever be a cve, never a domain/id/etc.
        result = types_values("CVE-2021-40444")
        assert result == {("cve", "CVE-2021-40444")}


# --------------------------------------------------------------------------- #
# IPv4 — octet validation, private exclusion, version-number rejection
# --------------------------------------------------------------------------- #
class TestIPv4:
    def test_public_ip(self):
        assert values_of("beaconing to 91.92.241.103 on", "ipv4") == ["91.92.241.103"]

    def test_octet_over_255_rejected(self):
        assert values_of("999.1.1.1 and 256.1.1.1", "ipv4") == []

    def test_private_excluded(self):
        assert values_of("host 192.168.1.50 and 10.0.0.5", "ipv4") == []

    def test_loopback_excluded(self):
        assert values_of("127.0.0.1", "ipv4") == []

    def test_version_number_not_ip(self):
        # Software version preceded by a hyphen must not be read as an IP.
        assert values_of("opencv-python-4.13.0.92 installed", "ipv4") == []

    def test_version_keyword_not_ip(self):
        assert values_of("version 8.8.8.8", "ipv4") == []

    def test_not_part_of_longer_dotted_run(self):
        assert values_of("1.2.3.4.5", "ipv4") == []


# --------------------------------------------------------------------------- #
# IPv6
# --------------------------------------------------------------------------- #
class TestIPv6:
    def test_full_ipv6(self):
        ip = "2001:0db8:85a3:0000:0000:8a2e:0370:7334"
        assert ip.lower() in values_of(f"addr {ip} seen", "ipv6")

    def test_compressed_ipv6(self):
        assert "2001:db8::1" in values_of("C2 at 2001:db8::1 here", "ipv6")

    def test_loopback_excluded(self):
        assert "::1" not in values_of("::1", "ipv6")


# --------------------------------------------------------------------------- #
# URL / email / domain precedence (most-specific type wins)
# --------------------------------------------------------------------------- #
class TestUrlEmailDomain:
    def test_url_detected_and_defanged(self):
        vals = values_of("payload at hxxps://cdn.badsite[.]com/a.exe here", "url")
        assert vals == ["https://cdn.badsite.com/a.exe"]

    def test_url_host_not_also_a_domain(self):
        result = types_values("see https://cdn.badsite.com/a.exe now")
        assert ("url", "https://cdn.badsite.com/a.exe") in result
        assert not any(t == "domain" for t, _ in result)

    def test_email_detected(self):
        assert values_of("from billing@invoice-secure.net today", "email") == [
            "billing@invoice-secure.net"
        ]

    def test_email_domain_not_also_a_domain(self):
        result = types_values("from billing@invoice-secure.net today")
        assert not any(t == "domain" for t, _ in result)

    def test_bare_domain(self):
        assert values_of("C2 domain analytics-cdn.info observed", "domain") == [
            "analytics-cdn.info"
        ]

    def test_trailing_punctuation_trimmed_from_url(self):
        assert values_of("visit https://evil.com/path.", "url") == ["https://evil.com/path"]


# --------------------------------------------------------------------------- #
# Validation — dates, versions, page numbers, file names are NOT IOCs
# --------------------------------------------------------------------------- #
class TestNoFalsePositives:
    def test_date_not_ioc(self):
        assert extract_iocs("Report dated 2025-12-01 UTC") == []

    def test_page_number_not_ioc(self):
        assert extract_iocs("See page 3 and section 4.2 for details") == []

    def test_plain_words_not_ioc(self):
        assert extract_iocs("The quick brown fox jumps over the lazy dog.") == []

    def test_file_name_not_domain(self):
        # report.pdf / invoice_2024.exe must not be classified as domains.
        result = types_values("opened report.pdf and ran invoice_2024.exe")
        assert not any(t == "domain" for t, _ in result)

    def test_version_dotted_not_domain(self):
        assert not any(t == "domain" for t, _ in types_values("library 2.1.0 released"))


# --------------------------------------------------------------------------- #
# Registry keys and file paths
# --------------------------------------------------------------------------- #
class TestRegistryAndPaths:
    def test_registry_hkcu(self):
        text = r"persistence via HKCU\Software\Microsoft\Windows\CurrentVersion\Run\Updater here"
        vals = values_of(text, "registry")
        assert vals and vals[0].startswith("HKCU\\Software")

    def test_registry_hkey_long_form(self):
        text = r"HKEY_LOCAL_MACHINE\SYSTEM\CurrentControlSet\Services\evil set"
        assert any(t == "registry" for t, _ in types_values(text))

    def test_windows_file_path(self):
        text = r"dropped C:\Users\Public\svchost32.exe on disk"
        vals = values_of(text, "file_path")
        assert vals and vals[0].startswith("C:\\Users\\Public")

    def test_env_var_path(self):
        text = r"writes %APPDATA%\Roaming\evil.dll quietly"
        assert any(t == "file_path" for t, _ in types_values(text))


# --------------------------------------------------------------------------- #
# A combined, realistic snippet
# --------------------------------------------------------------------------- #
def test_combined_snippet():
    text = (
        "The dropper (MD5 ce83a07f9851a09c993f33620dae383b) exploited "
        "CVE-2023-23397 and beaconed to 91.92.241.103, fetching "
        "https://files.badsite.com/p.exe. Contact: ops@badsite.net."
    )
    result = types_values(text)
    assert ("md5", "ce83a07f9851a09c993f33620dae383b") in result
    assert ("cve", "CVE-2023-23397") in result
    assert ("ipv4", "91.92.241.103") in result
    assert ("url", "https://files.badsite.com/p.exe") in result
    assert ("email", "ops@badsite.net") in result
