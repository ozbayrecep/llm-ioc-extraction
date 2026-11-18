"""Pluggable OCR backends with graceful degradation.

OCR is optional: the page scanner runs fine on the PDF text layer alone. When
OCR *is* requested we try, in order, the backends that are actually installed:

1. ``pytesseract``  — the de-facto standard, but needs the Tesseract binary
   installed on the system (``apt install tesseract-ocr`` / UB-Mannheim build).
2. ``rapidocr-onnxruntime`` — pure-pip, no system binary required.

If none is usable we raise :class:`OCRUnavailableError` with install hints, and
the caller logs it and continues text-only.
"""

from __future__ import annotations

import logging
from typing import Callable, Optional

logger = logging.getLogger(__name__)


class OCRUnavailableError(RuntimeError):
    """Raised when OCR was requested but no usable backend is installed."""


_INSTALL_HINT = (
    "No OCR backend available. Install one of:\n"
    "  • pip install rapidocr-onnxruntime      (no system binary needed)\n"
    "  • pip install pytesseract pillow         AND the Tesseract binary\n"
    "    (Windows: https://github.com/UB-Mannheim/tesseract/wiki ;\n"
    "     Debian/Ubuntu: apt-get install tesseract-ocr)"
)

# A backend is a callable: numpy BGR image -> recognized text (str).
OCRBackend = Callable[["object"], str]


def _try_pytesseract() -> Optional[OCRBackend]:
    """Return a pytesseract backend if both the module and binary are present."""
    try:
        import pytesseract
        from PIL import Image
    except ImportError:
        return None

    try:
        pytesseract.get_tesseract_version()
    except Exception as exc:  # binary missing / not on PATH
        logger.debug("pytesseract present but Tesseract binary unusable: %s", exc)
        return None

    def run(image_bgr) -> str:
        # pytesseract wants a PIL image in RGB.
        rgb = image_bgr[:, :, ::-1]
        return pytesseract.image_to_string(Image.fromarray(rgb))

    logger.info("OCR backend: pytesseract (Tesseract %s)",
                pytesseract.get_tesseract_version())
    return run


def _try_rapidocr() -> Optional[OCRBackend]:
    """Return a RapidOCR backend if the package is installed."""
    try:
        from rapidocr_onnxruntime import RapidOCR
    except ImportError:
        return None

    engine = RapidOCR()

    def run(image_bgr) -> str:
        result, _ = engine(image_bgr)
        if not result:
            return ""
        # result is a list of [box, text, score]; join recognized lines.
        return "\n".join(line[1] for line in result)

    logger.info("OCR backend: rapidocr-onnxruntime")
    return run


# Backend factories in preference order.
_BACKEND_FACTORIES = {
    "pytesseract": _try_pytesseract,
    "rapidocr": _try_rapidocr,
}
_AUTO_ORDER = ["pytesseract", "rapidocr"]


def get_ocr_backend(name: str = "auto") -> OCRBackend:
    """Resolve an OCR backend by name, or auto-detect the first available one.

    Raises :class:`OCRUnavailableError` if the requested backend (or, for
    ``auto``, every backend) is unavailable. The returned callable is cached by
    the caller, since constructing RapidOCR loads ONNX models.
    """
    if name != "auto":
        factory = _BACKEND_FACTORIES.get(name)
        if factory is None:
            raise OCRUnavailableError(
                f"Unknown OCR backend '{name}'. Choose from: "
                f"{', '.join(_BACKEND_FACTORIES)}, or 'auto'."
            )
        backend = factory()
        if backend is None:
            raise OCRUnavailableError(
                f"OCR backend '{name}' is not usable.\n{_INSTALL_HINT}"
            )
        return backend

    for candidate in _AUTO_ORDER:
        backend = _BACKEND_FACTORIES[candidate]()
        if backend is not None:
            return backend

    raise OCRUnavailableError(_INSTALL_HINT)


def ocr_available(name: str = "auto") -> bool:
    """Return True if an OCR backend can be constructed (no exception)."""
    try:
        get_ocr_backend(name)
        return True
    except OCRUnavailableError:
        return False
