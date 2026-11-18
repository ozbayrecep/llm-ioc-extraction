"""Pydantic schemas for IOC extraction."""

from __future__ import annotations

from typing import Dict, List, Literal, Optional

from pydantic import BaseModel, Field

# The seven IOC types this pipeline recognizes.
IocType = Literal["ipv4", "domain", "url", "hash", "cve", "email", "registry"]


class IOCRecord(BaseModel):
    """A single extracted Indicator of Compromise."""

    type: IocType
    value: str = Field(..., description="Canonical, normalized IOC value")
    context: str = Field(..., description="Verbatim 1-2 sentence excerpt from source")
    confidence: Literal["high", "medium", "low"]


class IOCExtractionResult(BaseModel):
    """Result of extracting IOCs from a single text chunk."""

    iocs: List[IOCRecord] = Field(default_factory=list)
    source_chunk: Optional[str] = None
    chunk_index: Optional[int] = None


class DocumentResult(BaseModel):
    """Aggregated IOC extraction result for a whole document (LLM pipeline)."""

    filename: str
    total_chunks: int
    iocs: List[IOCRecord] = Field(default_factory=list)
    processing_time_seconds: float


# --------------------------------------------------------------------------- #
# Image-aware regex + OCR pipeline (the `scan` command)
# --------------------------------------------------------------------------- #
# Broader type set than IocType: hashes are split into md5/sha1/sha256, plus
# ipv6 and file_path. Used by the deterministic page-level scanner.
ScanIocType = Literal[
    "cve", "md5", "sha1", "sha256", "ipv4", "ipv6",
    "domain", "url", "email", "file_path", "registry",
]

# Where an indicator was found.
IocSource = Literal["pdf_text", "ocr_image"]


class IOCFinding(BaseModel):
    """A single IOC located on a specific page, from a specific source."""

    type: ScanIocType
    value: str
    page_number: int
    source: IocSource
    context: str
    confidence: Literal["high", "medium", "low"]


class DocumentScanResult(BaseModel):
    """Page-aware scan result with per-type counts (the `scan` output format)."""

    file_name: str
    total_iocs: int
    iocs_by_type: Dict[str, int] = Field(default_factory=dict)
    iocs: List[IOCFinding] = Field(default_factory=list)
    processing_time_seconds: float
