"""Page-aware, image-aware IOC scanner (the deterministic `scan` pipeline).

For each page it extracts IOCs from the PDF text layer and, optionally, from
OCR of the rendered page image, attributing every finding to a page number and
a source ("pdf_text" / "ocr_image"). Results are deduplicated across sources
and summarized into the :class:`DocumentScanResult` output format.

This pipeline is deterministic and offline — it does not call the Claude API.
It complements the LLM-based ``extractor.IOCExtractor`` rather than replacing it.
"""

from __future__ import annotations

import logging
import re
import time
from pathlib import Path
from typing import Dict, Iterable, List, Optional, Set

from . import chunker
from .models import DocumentScanResult, IOCFinding
from .patterns import RawMatch, empty_type_counts, extract_iocs
from .ocr import OCRUnavailableError, get_ocr_backend

logger = logging.getLogger(__name__)

# Per-type base confidence. Hashes and CVEs are unambiguous once the strict
# regex matches; bare domains and IPs carry more benign-mention risk.
_CONFIDENCE = {
    "cve": "high",
    "md5": "high",
    "sha1": "high",
    "sha256": "high",
    "url": "high",
    "registry": "high",
    "email": "medium",
    "ipv4": "medium",
    "ipv6": "medium",
    "domain": "medium",
    "file_path": "medium",
}

# Hashes dedupe case-sensitively (per requirement); everything textual folds case.
_CASE_SENSITIVE_TYPES = {"md5", "sha1", "sha256"}

_CONTEXT_RADIUS = 70  # chars of surrounding text to keep as context


def _context_for(text: str, match: RawMatch) -> str:
    """Build a short, single-line context snippet around a match."""
    start = max(0, match.start - _CONTEXT_RADIUS)
    end = min(len(text), match.end + _CONTEXT_RADIUS)
    snippet = text[start:end]
    snippet = re.sub(r"\s+", " ", snippet).strip()
    prefix = "..." if start > 0 else ""
    suffix = "..." if end < len(text) else ""
    return f"{prefix}{snippet}{suffix}"


def _dedupe_key(finding: IOCFinding):
    if finding.type in _CASE_SENSITIVE_TYPES:
        return (finding.type, finding.value)
    return (finding.type, finding.value.lower())


class PDFScanner:
    """Scans a PDF for IOCs across its text layer and (optionally) page images."""

    def __init__(self, ocr_backend: str = "auto"):
        self.ocr_backend_name = ocr_backend
        self._ocr = None  # lazily constructed on first use

    # ------------------------------------------------------------------ #
    def scan(
        self,
        pdf_path: str,
        use_ocr: bool = False,
        ocr_dpi: int = 300,
        ocr_scope: str = "image_pages",
        ocr_pages: Optional[Iterable[int]] = None,
    ) -> DocumentScanResult:
        """Scan a PDF and return a :class:`DocumentScanResult`.

        Parameters
        ----------
        use_ocr:
            Enable OCR of page images. Off by default (it is slower).
        ocr_dpi:
            Render resolution for OCR. 300 is a good accuracy/speed balance.
        ocr_scope:
            ``"image_pages"`` (default) OCRs only pages with embedded images;
            ``"all"`` OCRs every page.
        ocr_pages:
            Explicit 1-based page numbers to OCR (overrides ``ocr_scope``).
            Useful for fast, targeted runs and tests.
        """
        start = time.monotonic()
        path = Path(pdf_path)
        findings: List[IOCFinding] = []

        # --- 1. PDF text layer, page by page. ---
        pages = chunker.extract_pages_from_pdf(str(path))
        for page_number, page_text in enumerate(pages, start=1):
            findings.extend(self._findings_from_text(page_text, page_number, "pdf_text"))

        # --- 2. OCR of page images (optional). ---
        if use_ocr:
            findings.extend(
                self._scan_with_ocr(str(path), len(pages), ocr_dpi, ocr_scope, ocr_pages)
            )

        # --- 3. Deduplicate, keeping the first (text-preferred) occurrence. ---
        deduped = self._dedupe(findings)

        # --- 4. Summarize. ---
        counts = empty_type_counts()
        for f in deduped:
            counts[f.type] = counts.get(f.type, 0) + 1

        return DocumentScanResult(
            file_name=path.name,
            total_iocs=len(deduped),
            iocs_by_type=counts,
            iocs=deduped,
            processing_time_seconds=round(time.monotonic() - start, 3),
        )

    # ------------------------------------------------------------------ #
    def _findings_from_text(self, text: str, page_number: int, source: str) -> List[IOCFinding]:
        out: List[IOCFinding] = []
        for match in extract_iocs(text):
            out.append(
                IOCFinding(
                    type=match.type,
                    value=match.value,
                    page_number=page_number,
                    source=source,  # type: ignore[arg-type]
                    context=_context_for(text, match),
                    confidence=_CONFIDENCE.get(match.type, "low"),  # type: ignore[arg-type]
                )
            )
        return out

    def _scan_with_ocr(
        self,
        pdf_path: str,
        page_count: int,
        ocr_dpi: int,
        ocr_scope: str,
        ocr_pages: Optional[Iterable[int]],
    ) -> List[IOCFinding]:
        try:
            if self._ocr is None:
                self._ocr = get_ocr_backend(self.ocr_backend_name)
        except OCRUnavailableError as exc:
            logger.warning("OCR requested but unavailable — continuing text-only.\n%s", exc)
            return []

        target_pages = self._resolve_ocr_pages(pdf_path, page_count, ocr_scope, ocr_pages)
        logger.info("OCR enabled at %d DPI over %d page(s): %s",
                    ocr_dpi, len(target_pages), sorted(target_pages))

        out: List[IOCFinding] = []
        for page_number in sorted(target_pages):
            try:
                image = chunker.render_page_to_array(pdf_path, page_number, ocr_dpi)
                ocr_text = self._ocr(image)
            except Exception as exc:  # rendering or OCR failure on one page
                logger.warning("OCR failed on page %d: %s", page_number, exc)
                continue

            page_findings = self._findings_from_text(ocr_text, page_number, "ocr_image")
            if page_findings:
                by_type = {}
                for f in page_findings:
                    by_type[f.type] = by_type.get(f.type, 0) + 1
                logger.info("OCR found IOCs on page %d: %s", page_number, by_type)
            out.extend(page_findings)
        return out

    @staticmethod
    def _resolve_ocr_pages(
        pdf_path: str, page_count: int, ocr_scope: str, ocr_pages: Optional[Iterable[int]]
    ) -> Set[int]:
        if ocr_pages is not None:
            return {p for p in ocr_pages if 1 <= p <= page_count}
        if ocr_scope == "all":
            return set(range(1, page_count + 1))
        # default: only pages with embedded images
        return chunker.pages_with_images(pdf_path)

    @staticmethod
    def _dedupe(findings: List[IOCFinding]) -> List[IOCFinding]:
        seen = set()
        unique: List[IOCFinding] = []
        for f in findings:
            key = _dedupe_key(f)
            if key not in seen:
                seen.add(key)
                unique.append(f)
        return unique
