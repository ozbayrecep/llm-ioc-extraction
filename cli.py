"""Command-line interface for ioc-extractor."""

from __future__ import annotations

import csv
import io
import json
import logging
from pathlib import Path
from typing import List, Optional

import typer
from rich.console import Console
from rich.logging import RichHandler
from rich.progress import (
    BarColumn,
    Progress,
    SpinnerColumn,
    TextColumn,
    TimeElapsedColumn,
)
from rich.table import Table

from ioc_extractor import chunker
from ioc_extractor.evaluator import (
    evaluate_corpus,
    print_evaluation_report,
)
from ioc_extractor.extractor import DEFAULT_MODEL, IOCExtractor
from ioc_extractor.models import DocumentResult, DocumentScanResult, IOCRecord
from ioc_extractor.page_extractor import PDFScanner

app = typer.Typer(
    add_completion=False,
    help="Automated IOC extraction from CTI reports using the Claude API.",
)
console = Console()

_CONFIDENCE_RANK = {"low": 0, "medium": 1, "high": 2}

# Colored badges per IOC type for the results table.
_TYPE_STYLE = {
    "ipv4": "bright_red",
    "ipv6": "red",
    "domain": "bright_yellow",
    "url": "bright_magenta",
    "hash": "bright_cyan",
    "md5": "bright_cyan",
    "sha1": "cyan",
    "sha256": "cyan",
    "cve": "bright_green",
    "email": "bright_blue",
    "registry": "white",
    "file_path": "bright_white",
}


def _configure_logging(verbose: bool) -> None:
    logging.basicConfig(
        level=logging.DEBUG if verbose else logging.INFO,
        format="%(message)s",
        datefmt="[%X]",
        handlers=[RichHandler(console=console, show_path=False, rich_tracebacks=True)],
    )


def _filter_by_confidence(records: List[IOCRecord], minimum: str) -> List[IOCRecord]:
    threshold = _CONFIDENCE_RANK.get(minimum.lower(), 1)
    return [r for r in records if _CONFIDENCE_RANK.get(r.confidence, 0) >= threshold]


def _records_to_csv(results: List[DocumentResult]) -> str:
    buffer = io.StringIO()
    writer = csv.writer(buffer)
    writer.writerow(["filename", "type", "value", "confidence", "context"])
    for doc in results:
        for r in doc.iocs:
            writer.writerow([doc.filename, r.type, r.value, r.confidence, r.context])
    return buffer.getvalue()


def _results_to_json(results: List[DocumentResult]) -> str:
    return json.dumps([doc.model_dump() for doc in results], indent=2, ensure_ascii=False)


def _print_results_table(results: List[DocumentResult]) -> None:
    table = Table(title="Extracted IOCs", show_lines=False)
    table.add_column("File", style="dim", no_wrap=True)
    table.add_column("Type", no_wrap=True)
    table.add_column("Value", overflow="fold")
    table.add_column("Conf", justify="center", no_wrap=True)

    total = 0
    for doc in results:
        for r in doc.iocs:
            total += 1
            badge = f"[{_TYPE_STYLE.get(r.type, 'white')}]{r.type}[/]"
            table.add_row(doc.filename, badge, r.value, r.confidence)

    console.print(table)
    console.print(
        f"\n[bold]{total}[/bold] IOC(s) across "
        f"[bold]{len(results)}[/bold] document(s)."
    )


@app.command()
def extract(
    path: str = typer.Argument(..., help="File or directory to extract IOCs from."),
    model: str = typer.Option(DEFAULT_MODEL, help="Claude model ID."),
    output: Optional[str] = typer.Option(None, help="Output file path (default: stdout)."),
    output_format: str = typer.Option(
        "json", "--format", help="Output format: 'json' or 'csv'."
    ),
    min_confidence: str = typer.Option(
        "medium", help="Minimum confidence to keep: low | medium | high."
    ),
    verbose: bool = typer.Option(False, "--verbose", "-v", help="Enable debug logging."),
) -> None:
    """Extract IOCs from a PDF/text file or a directory of files."""
    _configure_logging(verbose)

    target = Path(path)
    if not target.exists():
        console.print(f"[red]Path not found:[/red] {path}")
        raise typer.Exit(code=1)

    extractor = IOCExtractor(model=model)
    results: List[DocumentResult] = []

    with Progress(
        SpinnerColumn(),
        TextColumn("[progress.description]{task.description}"),
        BarColumn(),
        TextColumn("{task.completed}/{task.total} chunks"),
        TimeElapsedColumn(),
        console=console,
        transient=True,
    ) as progress:
        if target.is_dir():
            files = sorted(
                p for p in target.iterdir()
                if p.is_file() and p.suffix.lower() in {".pdf", ".txt", ".md"}
            )
        else:
            files = [target]

        for file_path in files:
            try:
                text = chunker.extract_text_from_file(str(file_path))
            except ValueError as exc:
                console.print(f"[yellow]Skipping {file_path.name}: {exc}[/yellow]")
                continue

            chunks = chunker.chunk_text(text)
            task = progress.add_task(f"Extracting {file_path.name}", total=len(chunks))

            records: List[IOCRecord] = []
            import time as _time
            start = _time.monotonic()
            for index, chunk in enumerate(chunks):
                records.extend(extractor.extract_from_chunk(chunk, index))
                progress.advance(task)

            deduped = extractor._dedupe(records)
            results.append(
                DocumentResult(
                    filename=file_path.name,
                    total_chunks=len(chunks),
                    iocs=deduped,
                    processing_time_seconds=round(_time.monotonic() - start, 3),
                )
            )

    # Apply confidence filtering post-extraction.
    for doc in results:
        doc.iocs = _filter_by_confidence(doc.iocs, min_confidence)

    if output_format.lower() == "csv":
        rendered = _records_to_csv(results)
    else:
        rendered = _results_to_json(results)

    if output:
        Path(output).write_text(rendered, encoding="utf-8")
        console.print(f"[green]Wrote {output_format} output to[/green] {output}")
        _print_results_table(results)
    else:
        if output_format.lower() == "csv":
            console.print(rendered)
        else:
            console.print_json(rendered)
        _print_results_table(results)


@app.command()
def evaluate(
    predictions_json: str = typer.Argument(..., help="Predictions JSON (from `extract`)."),
    ground_truth_dir: str = typer.Argument(..., help="Directory of ground-truth JSON files."),
    verbose: bool = typer.Option(False, "--verbose", "-v", help="Enable debug logging."),
) -> None:
    """Score predictions against ground truth and print a P/R/F1 report."""
    _configure_logging(verbose)

    pred_path = Path(predictions_json)
    if not pred_path.exists():
        console.print(f"[red]Predictions file not found:[/red] {predictions_json}")
        raise typer.Exit(code=1)

    raw = json.loads(pred_path.read_text(encoding="utf-8"))
    predictions = [DocumentResult.model_validate(doc) for doc in raw]

    results = evaluate_corpus(predictions, ground_truth_dir)
    print_evaluation_report(results)


@app.command()
def demo(
    model: str = typer.Option(DEFAULT_MODEL, help="Claude model ID."),
    verbose: bool = typer.Option(False, "--verbose", "-v", help="Enable debug logging."),
) -> None:
    """Run extraction on a built-in sample to verify the API key and pipeline."""
    _configure_logging(verbose)

    sample = (
        "In March 2024, threat actors tracked as APT-Demo deployed a loader "
        "that beaconed to 185[.]220[.]101[.]45 and resolved the C2 domain "
        "cdn-update[.]badsite[.]com. The phishing emails originated from "
        "billing@invoice-secure[.]net and delivered a payload from "
        "hxxps://files.badsite[.]com/q1/report_2024.exe. The dropper "
        "(SHA-256 e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855) "
        "exploited CVE-2023-23397 and established persistence at "
        "HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Run\\Updater. "
        "Internal host 10.0.0.5 was the first victim."
    )

    console.print("[bold]Running demo extraction on built-in sample...[/bold]\n")

    try:
        extractor = IOCExtractor(model=model)
    except Exception as exc:
        console.print(f"[red]Failed to initialize extractor:[/red] {exc}")
        console.print("Is ANTHROPIC_API_KEY set (in your environment or .env)?")
        raise typer.Exit(code=1)

    with console.status("Calling Claude..."):
        records = extractor.extract_from_chunk(sample, 0)

    if not records:
        console.print("[yellow]No IOCs returned. Check your API key and connectivity.[/yellow]")
        raise typer.Exit(code=1)

    deduped = extractor._dedupe(records)
    result = DocumentResult(
        filename="demo_sample.txt",
        total_chunks=1,
        iocs=deduped,
        processing_time_seconds=0.0,
    )
    _print_results_table([result])
    console.print(
        "\n[green]Pipeline OK.[/green] Note: 10.0.0.5 should be excluded as a private IP."
    )


def _print_scan_table(result: DocumentScanResult) -> None:
    table = Table(title=f"IOCs — {result.file_name}", show_lines=False)
    table.add_column("Type", no_wrap=True)
    table.add_column("Value", overflow="fold")
    table.add_column("Pg", justify="right", no_wrap=True)
    table.add_column("Source", no_wrap=True)
    table.add_column("Conf", justify="center", no_wrap=True)

    for f in result.iocs:
        badge = f"[{_TYPE_STYLE.get(f.type, 'white')}]{f.type}[/]"
        src = "[cyan]ocr[/]" if f.source == "ocr_image" else "[dim]text[/]"
        table.add_row(badge, f.value, str(f.page_number), src, f.confidence)

    console.print(table)
    summary = "  ".join(f"{t}={n}" for t, n in result.iocs_by_type.items() if n)
    console.print(f"\n[bold]{result.total_iocs}[/bold] IOC(s).  {summary}")
    console.print(f"[dim]Processed in {result.processing_time_seconds}s[/dim]")


@app.command()
def scan(
    pdf: str = typer.Argument(..., help="PDF file to scan (text layer + optional OCR)."),
    output: Optional[str] = typer.Option(None, help="Output JSON file path (default: stdout)."),
    use_ocr: bool = typer.Option(
        False, "--use-ocr/--no-ocr",
        help="Render pages and OCR them for image-embedded IOCs (slower).",
    ),
    ocr_dpi: int = typer.Option(300, help="OCR render resolution (DPI)."),
    ocr_scope: str = typer.Option(
        "image_pages", help="Which pages to OCR: 'image_pages' or 'all'."
    ),
    ocr_pages: Optional[str] = typer.Option(
        None, help="Comma-separated 1-based pages to OCR (overrides --ocr-scope)."
    ),
    ocr_backend: str = typer.Option(
        "auto", help="OCR backend: 'auto', 'pytesseract', or 'rapidocr'."
    ),
    verbose: bool = typer.Option(False, "--verbose", "-v", help="Enable debug logging."),
) -> None:
    """Scan a PDF with the deterministic regex + OCR pipeline (no API key needed).

    Extracts CVEs, hashes (MD5/SHA1/SHA256), IPv4/IPv6, domains, URLs, emails,
    file paths and registry keys from both the PDF text layer and, with
    ``--use-ocr``, text recovered from page images. Every IOC is tagged with its
    page number and source.
    """
    _configure_logging(verbose)

    target = Path(pdf)
    if not target.exists():
        console.print(f"[red]File not found:[/red] {pdf}")
        raise typer.Exit(code=1)
    if target.suffix.lower() != ".pdf":
        console.print(f"[red]scan expects a .pdf file; got:[/red] {target.suffix}")
        raise typer.Exit(code=1)

    pages_arg = None
    if ocr_pages:
        try:
            pages_arg = [int(p) for p in ocr_pages.split(",") if p.strip()]
        except ValueError:
            console.print("[red]--ocr-pages must be comma-separated integers[/red]")
            raise typer.Exit(code=1)

    scanner = PDFScanner(ocr_backend=ocr_backend)
    with console.status("Scanning..." + (" (OCR enabled)" if use_ocr else "")):
        result = scanner.scan(
            str(target),
            use_ocr=use_ocr,
            ocr_dpi=ocr_dpi,
            ocr_scope=ocr_scope,
            ocr_pages=pages_arg,
        )

    rendered = json.dumps(result.model_dump(), indent=2, ensure_ascii=False)
    if output:
        Path(output).write_text(rendered, encoding="utf-8")
        console.print(f"[green]Wrote scan results to[/green] {output}")
    else:
        console.print_json(rendered)

    _print_scan_table(result)


if __name__ == "__main__":
    app()
