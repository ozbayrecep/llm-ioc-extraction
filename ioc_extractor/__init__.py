"""ioc-extractor: automated IOC extraction from CTI reports using the Claude API."""

from .models import (
    DocumentResult,
    DocumentScanResult,
    IOCExtractionResult,
    IOCFinding,
    IOCRecord,
    IocType,
    ScanIocType,
)

__version__ = "0.2.0"

__all__ = [
    "IocType",
    "ScanIocType",
    "IOCRecord",
    "IOCExtractionResult",
    "DocumentResult",
    "IOCFinding",
    "DocumentScanResult",
    "__version__",
]
