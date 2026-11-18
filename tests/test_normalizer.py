"""Unit tests for the normalizer module."""

import pytest

from ioc_extractor.normalizer import (
    is_private_ip,
    normalize_defang,
    normalize_hash,
    normalize_ioc_value,
)


# --------------------------------------------------------------------------- #
# normalize_defang
# --------------------------------------------------------------------------- #
class TestNormalizeDefang:
    def test_bracket_dot(self):
        assert normalize_defang("evil[.]com") == "evil.com"

    def test_paren_dot(self):
        assert normalize_defang("evil(.)com") == "evil.com"

    def test_brace_dot(self):
        assert normalize_defang("evil{.}com") == "evil.com"

    def test_dot_word_variant(self):
        assert normalize_defang("evil[dot]com") == "evil.com"

    def test_hxxp_to_http(self):
        assert normalize_defang("hxxp://evil.com") == "http://evil.com"

    def test_hxxps_to_https(self):
        assert normalize_defang("hxxps://evil.com") == "https://evil.com"

    def test_mixed_case_hxxp(self):
        assert normalize_defang("hXXp://evil.com") == "http://evil.com"

    def test_full_defanged_url(self):
        assert (
            normalize_defang("hxxps://cdn[.]evil[.]com/a.exe")
            == "https://cdn.evil.com/a.exe"
        )

    def test_strips_whitespace_and_quotes(self):
        assert normalize_defang('  "evil[.]com"  ') == "evil.com"

    def test_unicode_lookalike_cyrillic(self):
        # 'е' and 'о' here are Cyrillic homoglyphs.
        assert normalize_defang("gооgle.com") == "google.com"

    def test_none_returns_empty(self):
        assert normalize_defang(None) == ""

    def test_defanged_ip(self):
        assert normalize_defang("185[.]220[.]101[.]45") == "185.220.101.45"


# --------------------------------------------------------------------------- #
# is_private_ip
# --------------------------------------------------------------------------- #
class TestIsPrivateIP:
    @pytest.mark.parametrize(
        "ip",
        ["10.0.0.5", "10.255.255.255", "172.16.0.1", "172.31.255.1",
         "192.168.1.50", "127.0.0.1", "169.254.0.1", "224.0.0.1"],
    )
    def test_private_and_special(self, ip):
        assert is_private_ip(ip) is True

    @pytest.mark.parametrize("ip", ["8.8.8.8", "1.1.1.1", "91.92.241.103", "185.220.101.45"])
    def test_public(self, ip):
        assert is_private_ip(ip) is False

    def test_172_public_boundary(self):
        # 172.32.x is outside the 172.16-31 private block.
        assert is_private_ip("172.32.0.1") is False

    def test_unparseable_returns_false(self):
        assert is_private_ip("not-an-ip") is False
        assert is_private_ip("999.999.999.999") is False


# --------------------------------------------------------------------------- #
# normalize_hash
# --------------------------------------------------------------------------- #
class TestNormalizeHash:
    def test_valid_md5_lowercased(self):
        md5 = "D41D8CD98F00B204E9800998ECF8427E"
        assert normalize_hash(md5) == md5.lower()

    def test_valid_sha1(self):
        sha1 = "a" * 40
        assert normalize_hash(sha1) == sha1

    def test_valid_sha256_lowercased(self):
        sha256 = "E3B0C44298FC1C149AFBF4C8996FB92427AE41E4649B934CA495991B7852B855"
        assert normalize_hash(sha256) == sha256.lower()

    def test_strips_whitespace(self):
        assert normalize_hash("  " + "a" * 32 + "  ") == "a" * 32

    def test_invalid_length_returns_empty(self):
        assert normalize_hash("abc123") == ""

    def test_non_hex_returns_empty(self):
        assert normalize_hash("z" * 32) == ""

    def test_empty_returns_empty(self):
        assert normalize_hash("") == ""


# --------------------------------------------------------------------------- #
# normalize_ioc_value (routing)
# --------------------------------------------------------------------------- #
class TestNormalizeIocValue:
    def test_cve_lowercase_to_upper(self):
        assert normalize_ioc_value("cve", "cve-2021-40444") == "CVE-2021-40444"

    def test_cve_with_spaces(self):
        assert normalize_ioc_value("cve", "CVE 2021 40444") == "CVE-2021-40444"

    def test_cve_invalid_returns_empty(self):
        assert normalize_ioc_value("cve", "CVE-21-1") == ""

    def test_ipv4_defanged(self):
        assert normalize_ioc_value("ipv4", "185[.]220[.]101[.]45") == "185.220.101.45"

    def test_ipv4_invalid_returns_empty(self):
        assert normalize_ioc_value("ipv4", "999.1.1.1") == ""

    def test_domain_lowercase_strip_trailing_dot(self):
        assert normalize_ioc_value("domain", "Evil[.]COM.") == "evil.com"

    def test_url_defang(self):
        assert (
            normalize_ioc_value("url", "hxxps://evil[.]com/x")
            == "https://evil.com/x"
        )

    def test_email_lowercase(self):
        assert (
            normalize_ioc_value("email", "Admin@Evil[.]com")
            == "admin@evil.com"
        )

    def test_hash_routing(self):
        assert normalize_ioc_value("hash", "A" * 64) == "a" * 64

    def test_registry_slash_to_backslash(self):
        assert (
            normalize_ioc_value("registry", "HKCU/Software/Run")
            == "HKCU\\Software\\Run"
        )
