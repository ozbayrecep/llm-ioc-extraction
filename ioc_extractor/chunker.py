"""PDF / text extraction and token-aware chunking."""

from __future__ import annotations

import logging
from pathlib import Path
from typing import List, Set

logger = logging.getLogger(__name__)

# Text-like extensions we will read directly without any parsing library.
_TEXT_EXTENSIONS = {".txt", ".md", ".markdown", ".log", ".csv", ".json", ".text"}


def extract_text_from_pdf(pdf_path: str) -> str:
    """Extract text from every page of a PDF using PyMuPDF (fitz).

    Pages with no extractable text (e.g. scanned images) are replaced with a
    ``[PAGE N: SCANNED - NO TEXT]`` placeholder so downstream code can see the
    gap rather than silently losing pages.
    """
    import fitz  # PyMuPDF — imported lazily so non-PDF use doesn't require it.

    path = Path(pdf_path)
    pages: List[str] = []

    with fitz.open(path) as doc:
        for page_number, page in enumerate(doc, start=1):
            text = page.get_text().strip()
            if text:
                pages.append(text)
            else:
                pages.append(f"[PAGE {page_number}: SCANNED - NO TEXT]")

    return "\n\n".join(pages)


def extract_pages_from_pdf(pdf_path: str) -> List[str]:
    """Return the text layer of each page as a list (index 0 == page 1).

    Unlike :func:`extract_text_from_pdf`, this preserves per-page boundaries so
    the scanner can attribute each IOC to a page number.
    """
    import fitz

    with fitz.open(Path(pdf_path)) as doc:
        return [page.get_text() for page in doc]


def pages_with_images(pdf_path: str) -> Set[int]:
    """Return the set of 1-based page numbers that contain embedded raster images.

    Used to limit OCR to pages that could actually hold image-embedded IOCs
    (e.g. dashboard screenshots), keeping runtime reasonable.
    """
    import fitz

    found: Set[int] = set()
    with fitz.open(Path(pdf_path)) as doc:
        for page_number, page in enumerate(doc, start=1):
            if page.get_images(full=True):
                found.add(page_number)
    return found


def render_page_to_array(pdf_path: str, page_number: int, dpi: int = 300):
    """Render a single PDF page (1-based) to a BGR numpy array for OCR.

    BGR channel order matches what OpenCV-based OCR engines expect. Requires
    numpy (pulled in by any OCR backend).
    """
    import fitz
    import numpy as np

    zoom = dpi / 72.0
    with fitz.open(Path(pdf_path)) as doc:
        page = doc[page_number - 1]
        pix = page.get_pixmap(matrix=fitz.Matrix(zoom, zoom), alpha=False)
        img = np.frombuffer(pix.samples, dtype=np.uint8).reshape(pix.height, pix.width, pix.n)
        if pix.n >= 3:
            img = img[:, :, :3][:, :, ::-1]  # RGB -> BGR
        return np.ascontiguousarray(img)


def extract_text_from_file(file_path: str) -> str:
    """Read text from a supported file, routing by extension.

    ``.pdf`` is parsed with PyMuPDF; text/markdown formats are read directly.
    Raises ``ValueError`` for unsupported formats.
    """
    path = Path(file_path)
    suffix = path.suffix.lower()

    if suffix == ".pdf":
        return extract_text_from_pdf(str(path))

    if suffix in _TEXT_EXTENSIONS or suffix == "":
        return path.read_text(encoding="utf-8", errors="replace")

    raise ValueError(
        f"Unsupported file format: '{suffix or path.name}'. "
        f"Supported: .pdf and text formats ({', '.join(sorted(_TEXT_EXTENSIONS))})."
    )


def _get_encoder():
    """Return a tiktoken cl100k_base encoder, or None if unavailable."""
    try:
        import tiktoken

        return tiktoken.get_encoding("cl100k_base")
    except Exception as exc:  # tiktoken missing or model download failed.
        logger.warning(
            "tiktoken unavailable (%s); falling back to word-count approximation.",
            exc,
        )
        return None


def chunk_text(
    text: str, chunk_tokens: int = 1500, overlap_tokens: int = 200
) -> List[str]:
    """Split text into overlapping, token-bounded chunks.

    Uses tiktoken's ``cl100k_base`` encoding for accurate token counting. If
    tiktoken is unavailable, falls back to a word-count approximation
    (words x 1.35 ~= tokens). Always returns at least one chunk, even for empty
    or very short input.
    """
    if chunk_tokens <= 0:
        raise ValueError("chunk_tokens must be positive")
    if overlap_tokens < 0 or overlap_tokens >= chunk_tokens:
        raise ValueError("overlap_tokens must be >= 0 and < chunk_tokens")

    text = text or ""
    step = chunk_tokens - overlap_tokens

    encoder = _get_encoder()

    if encoder is not None:
        tokens = encoder.encode(text)
        if not tokens:
            return [text]
        chunks: List[str] = []
        for start in range(0, len(tokens), step):
            window = tokens[start : start + chunk_tokens]
            chunks.append(encoder.decode(window))
            if start + chunk_tokens >= len(tokens):
                break
        return chunks or [text]

    # --- Fallback: approximate tokens via word count (words x 1.35). ---
    words = text.split()
    if not words:
        return [text]

    # Convert token budgets to word budgets using the inverse ratio.
    words_per_chunk = max(1, int(chunk_tokens / 1.35))
    words_overlap = int(overlap_tokens / 1.35)
    word_step = max(1, words_per_chunk - words_overlap)

    chunks = []
    for start in range(0, len(words), word_step):
        window = words[start : start + words_per_chunk]
        chunks.append(" ".join(window))
        if start + words_per_chunk >= len(words):
            break
    return chunks or [text]
