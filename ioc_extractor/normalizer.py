"""Defanging and canonical normalization of IOC values.

Threat reports routinely "defang" indicators so they can't be accidentally
clicked or auto-resolved: ``example[.]com``, ``hxxp://...``, ``1.2.3[.]4``.
They also sometimes contain Unicode homoglyphs (Cyrillic look-alikes) that
must be folded back to ASCII before a value is comparable. This module turns
those mangled forms back into a canonical representation.
"""

from __future__ import annotations

import ipaddress
import re

# Cyrillic (and a couple of Greek) homoglyphs that visually mimic Latin
# letters and are used to spoof domains/emails. Map them back to ASCII.
_UNICODE_LOOKALIKES = {
    "а": "a",  # CYRILLIC SMALL LETTER A
    "е": "e",  # CYRILLIC SMALL LETTER IE
    "о": "o",  # CYRILLIC SMALL LETTER O
    "р": "p",  # CYRILLIC SMALL LETTER ER
    "с": "c",  # CYRILLIC SMALL LETTER ES
    "х": "x",  # CYRILLIC SMALL LETTER HA
    "у": "y",  # CYRILLIC SMALL LETTER U
    "і": "i",  # CYRILLIC SMALL LETTER BYELORUSSIAN-UKRAINIAN I
    "ј": "j",  # CYRILLIC SMALL LETTER JE
    "һ": "h",  # CYRILLIC SMALL LETTER SHHA
    "А": "A",  # CYRILLIC CAPITAL LETTER A
    "Е": "E",  # CYRILLIC CAPITAL LETTER IE
    "О": "O",  # CYRILLIC CAPITAL LETTER O
    "Р": "P",  # CYRILLIC CAPITAL LETTER ER
    "С": "C",  # CYRILLIC CAPITAL LETTER ES
    "Х": "X",  # CYRILLIC CAPITAL LETTER HA
    "ο": "o",  # GREEK SMALL LETTER OMICRON
    "Α": "A",  # GREEK CAPITAL LETTER ALPHA
}

_HASH_LENGTHS = {32, 40, 64}  # MD5, SHA-1, SHA-256
_HEX_RE = re.compile(r"^[0-9a-f]+$")
_CVE_RE = re.compile(r"^CVE-\d{4}-\d{4,}$")


def _resolve_lookalikes(value: str) -> str:
    """Replace known Unicode homoglyphs with their ASCII equivalents."""
    return "".join(_UNICODE_LOOKALIKES.get(ch, ch) for ch in value)


def normalize_defang(value: str) -> str:
    """Reverse common defanging transforms and tidy up surrounding noise.

    - ``[.]`` / ``(.)`` / ``{.}`` -> ``.``
    - ``[:]`` -> ``:``  (sometimes seen in defanged URLs)
    - ``hxxp`` / ``hXXp`` / ``hxxps`` -> ``http`` / ``https``
    - Unicode look-alikes -> ASCII
    - Strip surrounding whitespace and quote characters
    """
    if value is None:
        return ""

    result = value.strip()

    # Strip wrapping quotes/brackets that often surround pasted indicators.
    result = result.strip("\"'`<>")

    # Re-fang the scheme first (case-insensitive) so URLs become valid.
    result = re.sub(r"h[xX]{2}p", "http", result, flags=re.IGNORECASE)

    # Bracketed/parenthesized dots and colons used to break auto-linking.
    result = result.replace("[.]", ".").replace("(.)", ".").replace("{.}", ".")
    result = result.replace("[dot]", ".").replace("(dot)", ".")
    result = result.replace("[:]", ":").replace("[://]", "://")
    # Bare bracketed @ in defanged emails.
    result = result.replace("[@]", "@").replace("(@)", "@").replace("[at]", "@")

    result = _resolve_lookalikes(result)

    return result.strip()


def is_private_ip(ip: str) -> bool:
    """Return True for non-routable / non-actionable IPv4 addresses.

    Covers RFC 1918 private ranges, loopback, link-local, and multicast.
    Returns False if the value cannot be parsed as an IP address.
    """
    try:
        addr = ipaddress.ip_address(ip.strip())
    except ValueError:
        return False

    return bool(
        addr.is_private
        or addr.is_loopback
        or addr.is_link_local
        or addr.is_multicast
        or addr.is_reserved
        or addr.is_unspecified
    )


def normalize_hash(value: str) -> str:
    """Lowercase and validate a cryptographic hash.

    Returns the canonical (lowercased, stripped) hash if it is a valid
    MD5/SHA-1/SHA-256 hex string, otherwise an empty string.
    """
    if not value:
        return ""

    candidate = value.strip().lower()
    if len(candidate) in _HASH_LENGTHS and _HEX_RE.match(candidate):
        return candidate
    return ""


def normalize_ioc_value(ioc_type: str, value: str) -> str:
    """Route a raw IOC value to the appropriate normalizer for its type.

    Returns the canonical value, or an empty string if the value fails
    type-specific validation (the caller should drop empty results).
    """
    if value is None:
        return ""

    ioc_type = (ioc_type or "").lower()

    if ioc_type == "ipv4":
        defanged = normalize_defang(value)
        try:
            return str(ipaddress.IPv4Address(defanged.strip()))
        except ValueError:
            return ""

    if ioc_type == "domain":
        defanged = normalize_defang(value).lower()
        return defanged.rstrip(".")

    if ioc_type == "url":
        return normalize_defang(value)

    if ioc_type == "hash":
        return normalize_hash(value)

    if ioc_type == "cve":
        candidate = normalize_defang(value).upper()
        # Tolerate "cve 2021 40444" style separators before validating.
        candidate = re.sub(r"[\s_]+", "-", candidate)
        return candidate if _CVE_RE.match(candidate) else ""

    if ioc_type == "email":
        return normalize_defang(value).lower()

    if ioc_type == "registry":
        # Canonicalize path separators to backslashes.
        return normalize_defang(value).replace("/", "\\")

    # Unknown type: return defanged best-effort.
    return normalize_defang(value)
