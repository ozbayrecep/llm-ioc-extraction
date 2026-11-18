"""Strict, unit-testable regex IOC extraction over plain text.

This module is deliberately deterministic and dependency-free (stdlib only) so
it can be exercised by unit tests and reused for both the PDF text layer and
OCR text. ``extract_iocs(text)`` returns matches with their original character
offsets so callers can build context snippets and page attribution.

Design notes
------------
* Hashes use strict hex-boundary look-arounds so a 64-char SHA-256 is never
  also reported as a 32-char MD5, and a hash embedded in a longer hex run is
  rejected rather than truncated.
* Extraction runs in a fixed precedence and *masks* consumed spans, so a URL's
  host is not separately reported as a domain, nor an email's domain, etc.
  (requirement: "assign the most specific correct type").
* Validation filters the usual false positives: dates, version numbers, page
  numbers, file extensions misread as domains, and CVE IDs are only ever
  classified as ``cve``.
"""

from __future__ import annotations

import ipaddress
import re
from typing import Dict, List, NamedTuple


class RawMatch(NamedTuple):
    """A single regex hit, with offsets into the original text."""

    type: str
    value: str          # canonical value (defanged / normalized where safe)
    raw: str            # original matched substring (preserved)
    start: int
    end: int


# --------------------------------------------------------------------------- #
# Patterns
# --------------------------------------------------------------------------- #
# CVE — exactly the CVE shape, so CVE IDs are never demoted to a generic ID.
# ``\s*`` after each hyphen tolerates PDF line-wrapping inside the ID
# (e.g. "CVE-2024-\n3400"); the whitespace is stripped from the output value.
CVE_RE = re.compile(r"(?<![A-Za-z0-9])CVE-\s*\d{4}-\s*\d{4,7}(?![0-9])", re.IGNORECASE)


def _normalize_cve(raw: str) -> str:
    """Collapse internal whitespace (line wraps) and upper-case a CVE ID."""
    return re.sub(r"\s+", "", raw).upper()

# Hashes — strict hex boundaries. Longest first; masking prevents overlap.
SHA256_RE = re.compile(r"(?<![0-9A-Fa-f])[0-9A-Fa-f]{64}(?![0-9A-Fa-f])")
SHA1_RE = re.compile(r"(?<![0-9A-Fa-f])[0-9A-Fa-f]{40}(?![0-9A-Fa-f])")
MD5_RE = re.compile(r"(?<![0-9A-Fa-f])[0-9A-Fa-f]{32}(?![0-9A-Fa-f])")

# URL — http/https/ftp and the defanged hxxp variants.
URL_RE = re.compile(
    r"\b(?:h(?:tt|xx)ps?|ftp)://[^\s<>\"'\)\]\}]+",
    re.IGNORECASE,
)

# Email — local@domain.tld with a sane TLD length.
EMAIL_RE = re.compile(
    r"(?<![\w.+\-])[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,24}\b"
)

# IPv4 — each octet constrained to 0-255; boundaries reject longer dotted runs.
IPV4_RE = re.compile(
    r"(?<![\w.])"
    r"(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)"
    r"(?![\w.])"
)

# IPv6 — a permissive candidate; every hit is validated with ipaddress below.
IPV6_RE = re.compile(
    r"(?<![:.\w])"
    r"(?=[A-Fa-f0-9:]*::|(?:[A-Fa-f0-9]{1,4}:){7}[A-Fa-f0-9]{1,4})"
    r"(?:[A-Fa-f0-9]{1,4}:){1,7}:?(?:[A-Fa-f0-9]{1,4})?"
    r"(?:(?:[A-Fa-f0-9]{1,4}:)*[A-Fa-f0-9]{1,4})?"
    r"(?![:.\w])"
)

# Domain — label(s) + TLD. URLs/emails/IPs are masked out before this runs.
DOMAIN_RE = re.compile(
    r"(?<![\w@.\-/])"
    r"(?:[A-Za-z0-9](?:[A-Za-z0-9\-]{0,61}[A-Za-z0-9])?\.)+[A-Za-z]{2,24}"
    r"(?![\w@\-/])"
)

# Windows registry keys.
REGISTRY_RE = re.compile(
    r"\b(?:HKLM|HKCU|HKCR|HKU|HKCC|"
    r"HKEY_LOCAL_MACHINE|HKEY_CURRENT_USER|HKEY_CLASSES_ROOT|"
    r"HKEY_USERS|HKEY_CURRENT_CONFIG)"
    r"\\[^\s\"'<>]+",
    re.IGNORECASE,
)

# File paths — Windows drive paths, UNC paths, and env-var-rooted paths.
# Kept conservative: must contain a separator and look technical.
FILEPATH_RE = re.compile(
    r"(?<![\w])"
    r"(?:[A-Za-z]:\\|\\\\[A-Za-z0-9._\-]+\\|%[A-Za-z0-9_]+%\\)"
    r"[^\s\"'<>|\r\n]*",
)

# TLD-position tokens that are really file extensions, not domains.
_FILE_EXTENSIONS = {
    "exe", "dll", "sys", "bat", "cmd", "ps1", "vbs", "js", "jse", "scr",
    "lnk", "doc", "docx", "xls", "xlsx", "ppt", "pptx", "pdf", "rtf", "zip",
    "rar", "7z", "gz", "tar", "iso", "img", "bin", "dat", "log", "tmp",
    "png", "jpg", "jpeg", "gif", "bmp", "svg", "ico", "txt", "csv", "json",
    "xml", "html", "htm", "php", "asp", "aspx", "jsp", "py", "dmp", "msi",
    "jar", "apk", "deb", "rpm", "md", "ini", "cfg", "conf", "yml", "yaml",
}

# Version / build context that precedes an IPv4-looking token.
_VERSION_PREFIX_RE = re.compile(r"(?:version|ver|rev|build|v)\.?\s*$", re.IGNORECASE)


def _mask(chars: List[str], start: int, end: int) -> None:
    """Blank out a consumed span so later patterns can't re-match it."""
    for i in range(start, end):
        chars[i] = " "


def _looks_like_version(text: str, start: int) -> bool:
    """Heuristic: is this dotted-quad really a software version?

    Rejects e.g. ``opencv-python-4.13.0.92`` (preceded by ``-``) and
    ``version 4.13.0.92`` (preceded by a version keyword).
    """
    prefix = text[max(0, start - 16):start]
    if _VERSION_PREFIX_RE.search(prefix):
        return True
    # A hyphen immediately before a dotted quad is far more typical of a
    # version string ("python-4.13.0.92") than of a real IP address.
    return prefix.endswith("-")


def _valid_domain(value: str) -> bool:
    """Reject file names (``report.pdf``) and numeric-only TLDs."""
    tld = value.rsplit(".", 1)[-1].lower()
    if tld in _FILE_EXTENSIONS:
        return False
    if not tld.isalpha():
        return False
    # Require the SLD to contain at least one letter (drops "1.0.0" style).
    labels = value.split(".")
    return any(any(c.isalpha() for c in lbl) for lbl in labels[:-1])


def _strip_url_trailing(value: str) -> str:
    """Trim trailing sentence punctuation accidentally captured by the URL regex."""
    return value.rstrip(".,;:!?)]}”’'\"")


# Length-1 defang tokens: bracketed separators that break auto-linking.
_REFANG_TOKENS = [
    ("[.]", "."), ("(.)", "."), ("{.}", "."), ("[dot]", "."), ("(dot)", "."),
    ("[:]", ":"), ("[@]", "@"), ("(@)", "@"), ("[at]", "@"),
]
_HXXP_RE = re.compile(r"h[xX]{2}(ps?)", re.IGNORECASE)  # hxxp(s) -> http(s), same length


def _refang_with_map(text: str):
    """Return (refanged_text, index_map) where index_map[i] is the original
    offset of refanged_text[i].

    Multi-char defang tokens (``[.]`` -> ``.``) collapse to one char; the map
    lets callers translate match offsets back to the original text so page
    attribution and context snippets stay accurate. ``hxxp`` -> ``http`` is
    length-preserving and applied afterwards without disturbing the map.
    """
    out_chars: List[str] = []
    out_map: List[int] = []
    i, n = 0, len(text)
    while i < n:
        for token, repl in _REFANG_TOKENS:
            if text.startswith(token, i):
                out_chars.append(repl)
                out_map.append(i)
                i += len(token)
                break
        else:
            out_chars.append(text[i])
            out_map.append(i)
            i += 1
    # "xx" -> "tt"; group(1) already carries the trailing "p"/"ps" (length-preserving).
    refanged = _HXXP_RE.sub(lambda m: "htt" + m.group(1), "".join(out_chars))
    return refanged, out_map


def _collect(pattern, orig, idxmap, masked, ioc_type, out, *, transform=None, validate=None):
    """Run one pattern over the (refanged, masked) text, recording original offsets."""
    for m in pattern.finditer("".join(masked)):
        rs, re_ = m.start(), m.end()
        o_start = idxmap[rs]
        o_end = idxmap[re_ - 1] + 1 if re_ > rs else o_start
        value = transform(m.group(0)) if transform else m.group(0)
        if value and (validate is None or validate(value, rs)):
            out.append(RawMatch(ioc_type, value, orig[o_start:o_end], o_start, o_end))
            _mask(masked, rs, re_)


def extract_iocs(text: str) -> List[RawMatch]:
    """Extract all IOCs from ``text`` in strict-precedence order.

    Defanged indicators (``[.]``, ``hxxp://``, ``[@]``) are re-fanged first so
    every type benefits, with offsets mapped back to the original text.

    Precedence (each masks its spans before the next runs):
    hashes -> CVE -> URL -> email -> IPv6 -> IPv4 -> registry -> file path
    -> domain. Returns matches sorted by their start offset.
    """
    if not text:
        return []

    refanged, idxmap = _refang_with_map(text)
    masked = list(refanged)
    out: List[RawMatch] = []

    # 1. Hashes (longest first so SHA-256 isn't split into MD5s).
    _collect(SHA256_RE, text, idxmap, masked, "sha256", out, transform=str.lower)
    _collect(SHA1_RE, text, idxmap, masked, "sha1", out, transform=str.lower)
    _collect(MD5_RE, text, idxmap, masked, "md5", out, transform=str.lower)

    # 2. CVE — before anything generic, so a CVE is only ever a cve.
    _collect(CVE_RE, text, idxmap, masked, "cve", out, transform=_normalize_cve)

    # 3. URLs, then emails (so their hosts aren't re-typed as domains).
    _collect(
        URL_RE, text, idxmap, masked, "url", out,
        transform=_strip_url_trailing,
    )
    _collect(
        EMAIL_RE, text, idxmap, masked, "email", out,
        transform=str.lower,
    )

    # 4. IPv6 then IPv4, each validated with the ipaddress module.
    _collect(
        IPV6_RE, text, idxmap, masked, "ipv6", out,
        validate=lambda v, s: _valid_ipv6(v),
        transform=str.lower,
    )
    _collect(
        IPV4_RE, text, idxmap, masked, "ipv4", out,
        validate=lambda v, s: _valid_ipv4(v, refanged, s),
    )

    # 5. Registry keys and file paths.
    _collect(REGISTRY_RE, text, idxmap, masked, "registry", out)
    _collect(
        FILEPATH_RE, text, idxmap, masked, "file_path", out,
        validate=lambda v, s: len(v) > 3 and ("\\" in v),
    )

    # 6. Bare domains last, on whatever text remains.
    _collect(
        DOMAIN_RE, text, idxmap, masked, "domain", out,
        transform=lambda r: r.lower().rstrip("."),
        validate=lambda v, s: _valid_domain(v),
    )

    return sorted(out, key=lambda r: r.start)


def _valid_ipv4(value: str, text: str, start: int) -> bool:
    """Validate octets, drop non-actionable ranges and version-like contexts."""
    try:
        addr = ipaddress.IPv4Address(value)
    except ValueError:
        return False
    if _looks_like_version(text, start):
        return False
    # Non-routable / non-actionable addresses are not useful IOCs.
    return not (
        addr.is_private or addr.is_loopback or addr.is_link_local
        or addr.is_multicast or addr.is_reserved or addr.is_unspecified
    )


def _valid_ipv6(value: str) -> bool:
    try:
        addr = ipaddress.IPv6Address(value.split("%")[0])
    except ValueError:
        return False
    # Require it to be a "real" address, not a lone "::" or loopback.
    return not (addr.is_loopback or addr.is_unspecified or addr.is_link_local)


# The canonical type order used for the iocs_by_type summary.
IOC_TYPE_ORDER = [
    "cve", "md5", "sha1", "sha256", "ipv4", "ipv6",
    "domain", "url", "email", "file_path", "registry",
]


def empty_type_counts() -> Dict[str, int]:
    """Return the standard iocs_by_type skeleton (core types initialized to 0)."""
    # The 9 core types are always present; file_path/registry appear if found.
    core = ["cve", "md5", "sha1", "sha256", "ipv4", "ipv6", "domain", "url", "email"]
    return {t: 0 for t in core}
