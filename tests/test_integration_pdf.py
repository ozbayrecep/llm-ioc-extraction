"""Integration / regression test against the real threat-report PDF.

Two checks:
1. CVE regression — the deterministic scanner (text layer, no OCR) still finds
   every CVE the previous pipeline reported in iocs/predictions1.json.
2. Image hashes — with OCR enabled on page 3, the MD5 hashes embedded in the
   dashboard screenshot are recovered and attributed to page 3 / ocr_image.

The whole module skips cleanly if the PDF is absent, and the OCR test skips if
no OCR backend is installed — so the suite stays green on machines without
either. OCR is restricted to page 3 to keep the test fast (~40s).
"""

import json
from pathlib import Path

import pytest

from ioc_extractor.ocr import ocr_available
from ioc_extractor.page_extractor import PDFScanner

_ROOT = Path(__file__).resolve().parent.parent
_PDF = _ROOT / "reports" / "2025_Threat_Analysis_2026_Predictions_en.pdf"
_PREDICTIONS = _ROOT / "iocs" / "predictions1.json"

# MD5 hashes visible in the page-3 dashboard screenshot (from the report).
PAGE3_HASHES = [
    "ce83a07f9851a09c993f33620dae383b",
    "4f82e8dcb38a5acf93f664fc6740af67",
    "294a54922f2e2359155bf0a4c088ae0c",
    "fb44eaeaa1ab4414768edb9229f77241",
    "701b9b8958e90418d9928fc104fa8be2",
]

pytestmark = pytest.mark.skipif(
    not _PDF.exists(), reason=f"test PDF not found at {_PDF}"
)


def _previous_cves():
    """CVE values from the previous (LLM) run, if available."""
    if not _PREDICTIONS.exists():
        return set()
    data = json.loads(_PREDICTIONS.read_text(encoding="utf-8"))
    return {
        ioc["value"]
        for doc in data
        for ioc in doc.get("iocs", [])
        if ioc.get("type") == "cve"
    }


@pytest.fixture(scope="module")
def text_only_result():
    """Scan the PDF text layer once (no OCR) and reuse across tests."""
    return PDFScanner().scan(str(_PDF), use_ocr=False)


class TestCVERegression:
    def test_finds_cves(self, text_only_result):
        cves = {f.value for f in text_only_result.iocs if f.type == "cve"}
        assert len(cves) >= 30, f"expected many CVEs, got {len(cves)}"

    def test_superset_of_previous_run(self, text_only_result):
        previous = _previous_cves()
        if not previous:
            pytest.skip("predictions1.json not available for comparison")
        found = {f.value for f in text_only_result.iocs if f.type == "cve"}
        missing = previous - found
        assert not missing, f"regression: CVEs no longer found: {sorted(missing)}"

    def test_cve_has_page_and_source(self, text_only_result):
        cve = next(f for f in text_only_result.iocs if f.type == "cve")
        assert cve.page_number >= 1
        assert cve.source == "pdf_text"
        assert cve.context


@pytest.mark.skipif(not ocr_available(), reason="no OCR backend installed")
class TestImageHashes:
    @pytest.fixture(scope="class")
    def ocr_result(self):
        # OCR only page 3 to keep the test fast.
        return PDFScanner().scan(str(_PDF), use_ocr=True, ocr_pages=[3], ocr_dpi=300)

    def test_page3_hashes_recovered(self, ocr_result):
        md5s = {f.value for f in ocr_result.iocs if f.type == "md5"}
        missing = set(PAGE3_HASHES) - md5s
        assert not missing, f"OCR missed page-3 hashes: {sorted(missing)}"

    def test_hashes_attributed_to_ocr_and_page3(self, ocr_result):
        for h in PAGE3_HASHES:
            finding = next((f for f in ocr_result.iocs if f.value == h), None)
            assert finding is not None, f"{h} not found"
            assert finding.source == "ocr_image"
            assert finding.page_number == 3
            assert finding.type == "md5"

    def test_cves_still_present_with_ocr(self, ocr_result):
        # OCR run must not lose the text-layer CVEs.
        cves = {f.value for f in ocr_result.iocs if f.type == "cve"}
        assert len(cves) >= 30


def test_output_format_shape(text_only_result):
    """The scan result serializes to the documented structure."""
    d = text_only_result.model_dump()
    assert set(d) == {
        "file_name", "total_iocs", "iocs_by_type", "iocs", "processing_time_seconds"
    }
    assert d["file_name"].endswith(".pdf")
    assert d["total_iocs"] == len(d["iocs"])
    # Core type keys are always present in the summary.
    for core in ["cve", "md5", "sha1", "sha256", "ipv4", "ipv6", "domain", "url", "email"]:
        assert core in d["iocs_by_type"]
    if d["iocs"]:
        f = d["iocs"][0]
        assert set(f) == {"type", "value", "page_number", "source", "context", "confidence"}
