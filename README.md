# ioc-extractor

Automated **Indicator of Compromise (IOC)** extraction from cyber threat
intelligence (CTI) PDF reports using the Anthropic Claude API. Built for
reproducible CTI research: it parses unstructured threat reports, chunks them
to fit the model's context window, prompts Claude with a constrained taxonomy
and few-shot examples, defangs/normalizes the extracted indicators, filters
non-actionable values (e.g. private IPs), and evaluates output against
ground-truth annotations with precision / recall / F1. The large system prompt
is sent with **prompt caching**, so per-chunk cost stays low across a corpus.

## Installation

```bash
pip install -r requirements.txt
```

Requires Python 3.9+.

## Configuration

Copy the example environment file and add your API key:

```bash
cp .env.example .env
# then edit .env:
# ANTHROPIC_API_KEY=sk-ant-...
```

The key is loaded automatically (via `python-dotenv`) — you can also export
`ANTHROPIC_API_KEY` in your shell instead of using a `.env` file.

## Two extraction pipelines

This tool offers two complementary pipelines:

| Pipeline | Command | How it works | Needs API key? | Best for |
| -------- | ------- | ------------ | -------------- | -------- |
| **LLM** | `extract` | Chunks text and prompts Claude (with prompt caching) | Yes | Nuanced, context-aware extraction from prose |
| **Deterministic** | `scan` | Per-page strict-regex over the text layer **and OCR of page images** | No | Reproducible extraction, hashes in screenshots, page-level attribution |

The `scan` pipeline was added to capture IOCs that live **inside images**
(e.g. hashes shown in dashboard screenshots), which the text-only LLM pipeline
cannot see. It also gives every IOC a `page_number` and a `source`
(`pdf_text` / `ocr_image`).

## Usage

The CLI is `cli.py` with four commands: `extract`, `scan`, `evaluate`, and `demo`.

### 1. `demo` — verify your setup

Runs extraction on a built-in sample so you can confirm your API key and the
pipeline work before processing real reports.

```bash
python cli.py demo
```

Sample output:

```
Running demo extraction on built-in sample...

                       Extracted IOCs
┏━━━━━━━━━━━━━━━━━┳━━━━━━━━━━┳━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━┳━━━━━━┓
┃ File            ┃ Type     ┃ Value                           ┃ Conf ┃
┡━━━━━━━━━━━━━━━━━╇━━━━━━━━━━╇━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━╇━━━━━━┩
│ demo_sample.txt │ ipv4     │ 185.220.101.45                  │ high │
│ demo_sample.txt │ domain   │ cdn-update.badsite.com          │ high │
│ demo_sample.txt │ email    │ billing@invoice-secure.net      │ high │
│ demo_sample.txt │ url      │ https://files.badsite.com/...   │ high │
│ demo_sample.txt │ hash     │ e3b0c44298fc1c149afbf4c8996...  │ high │
│ demo_sample.txt │ cve      │ CVE-2023-23397                  │ high │
│ demo_sample.txt │ registry │ HKCU\Software\...\Run\Updater   │ high │
└─────────────────┴──────────┴─────────────────────────────────┴──────┘

7 IOC(s) across 1 document(s).
Pipeline OK. Note: 10.0.0.5 should be excluded as a private IP.
```

### 2. `extract` — extract IOCs from a file or directory

```bash
# Single PDF, JSON to stdout
python cli.py extract report.pdf

# A directory of reports, write JSON to a file
python cli.py extract ./reports/ --output predictions.json

# CSV output, only high-confidence indicators
python cli.py extract report.pdf --format csv --min-confidence high

# Use a different model
python cli.py extract report.pdf --model claude-opus-4-8
```

Options:

| Option              | Default             | Description                                  |
| ------------------- | ------------------- | -------------------------------------------- |
| `--model`           | `claude-sonnet-4-6` | Claude model ID.                             |
| `--output`          | stdout              | Output file path.                            |
| `--format`          | `json`              | `json` or `csv`.                             |
| `--min-confidence`  | `medium`            | Keep IOCs at or above this confidence.       |
| `--verbose` / `-v`  | off                 | Debug logging (incl. prompt-cache usage).    |

### 3. `scan` — deterministic regex + OCR extraction (image-aware)

Extracts IOCs from the PDF **text layer** and, with `--use-ocr`, from **OCR of
the page images**. No API key required. Every IOC is tagged with its page
number and source.

```bash
# Text layer only (fast, no OCR) — CVEs, hashes, IPs, domains, etc.
python cli.py scan report.pdf

# Enable OCR; by default only pages that contain images are OCR'd
python cli.py scan report.pdf --use-ocr --output predictions.json

# OCR every page (slower)
python cli.py scan report.pdf --use-ocr --ocr-scope all

# OCR only specific pages (fast, targeted — e.g. a known screenshot page)
python cli.py scan report.pdf --use-ocr --ocr-pages 3,16,17
```

Options:

| Option          | Default        | Description                                              |
| --------------- | -------------- | -------------------------------------------------------- |
| `--use-ocr`     | off            | Render pages and OCR them for image-embedded IOCs.       |
| `--ocr-dpi`     | `300`          | Render resolution. 300 reads small dashboard text well.  |
| `--ocr-scope`   | `image_pages`  | `image_pages` (only pages with images) or `all`.         |
| `--ocr-pages`   | —              | Comma-separated 1-based pages; overrides `--ocr-scope`.  |
| `--ocr-backend` | `auto`         | `auto`, `pytesseract`, or `rapidocr`.                    |
| `--output`      | stdout         | Output JSON file path.                                   |
| `--verbose`/`-v`| off            | Logs which pages produced OCR IOCs.                      |

**IOC types:** `cve`, `md5`, `sha1`, `sha256`, `ipv4`, `ipv6`, `domain`, `url`,
`email`, `file_path`, `registry`. Hashes use strict hex-boundary regexes (a
64-char SHA-256 is never mis-reported as an MD5). CVEs are only ever typed
`cve`. Dates, version numbers, page numbers, and file names are filtered out.

**OCR backends (optional).** OCR needs one extra dependency — pick either:

```bash
pip install rapidocr-onnxruntime      # pure pip, no system binary (default)
# or
pip install pytesseract pillow         # also needs the Tesseract binary:
#   Windows:  https://github.com/UB-Mannheim/tesseract/wiki
#   Debian:   apt-get install tesseract-ocr
```

If neither is installed, `--use-ocr` logs a clear warning and the scan
continues on the text layer only (it does not crash).

**Runtime.** OCR adds ~30–40s per page at 300 DPI. To stay fast, the default
`image_pages` scope skips text-only pages, and `--ocr-pages` lets you target
known screenshot pages.

#### Output format (`scan`)

```json
{
  "file_name": "report.pdf",
  "total_iocs": 47,
  "iocs_by_type": {
    "cve": 33, "md5": 10, "sha1": 0, "sha256": 0,
    "ipv4": 0, "ipv6": 0, "domain": 1, "url": 2, "email": 1
  },
  "iocs": [
    {
      "type": "md5",
      "value": "ce83a07f9851a09c993f33620dae383b",
      "page_number": 3,
      "source": "ocr_image",
      "context": "...IoCs Last 7 days 1 ce83a07f9851a09c993f33620dae383b 2 ...",
      "confidence": "high"
    }
  ],
  "processing_time_seconds": 27.0
}
```

`iocs_by_type` always contains the nine core types (initialized to 0);
`file_path` and `registry` counts appear when found. Deduplication is
case-insensitive for domains/URLs/emails and case-sensitive for hashes.

### 4. `evaluate` — score predictions against ground truth

```bash
python cli.py evaluate predictions.json ./ground_truth/
```

Or with the standalone runner:

```bash
python evaluate.py predictions.json ./ground_truth/
```

Sample output:

```
              IOC Extraction Evaluation
┏━━━━━━━━━━━┳━━━━━━━━━━━┳━━━━━━━━┳━━━━━━━┳━━━━┳━━━━┳━━━━┓
┃ IOC Type  ┃ Precision ┃ Recall ┃    F1 ┃ TP ┃ FP ┃ FN ┃
┡━━━━━━━━━━━╇━━━━━━━━━━━╇━━━━━━━━╇━━━━━━━╇━━━━╇━━━━╇━━━━┩
│ cve       │     1.000 │  1.000 │ 1.000 │  3 │  0 │  0 │
│ domain    │     0.900 │  0.818 │ 0.857 │  9 │  1 │  2 │
│ hash      │     1.000 │  1.000 │ 1.000 │  5 │  0 │  0 │
│ ipv4      │     0.929 │  1.000 │ 0.963 │ 13 │  1 │  0 │
├───────────┼───────────┼────────┼───────┼────┼────┼────┤
│ MICRO AVG │     0.938 │  0.938 │ 0.938 │ 30 │  2 │  2 │
│ MACRO AVG │     0.957 │  0.955 │ 0.955 │  - │  - │  - │
└───────────┴───────────┴────────┴───────┴────┴────┴────┘
```

## Project Structure

```
ioc-extractor/
├── README.md
├── requirements.txt
├── .env.example
├── system_prompt.txt          # cached system prompt (role + taxonomy + few-shot)
├── conftest.py                # makes the package importable under pytest
├── ioc_extractor/
│   ├── __init__.py
│   ├── extractor.py            # LLM pipeline (Claude API + caching + retry/backoff)
│   ├── page_extractor.py       # deterministic page/image scanner (the `scan` cmd)
│   ├── patterns.py             # strict regex IOC engine (unit-testable, stdlib only)
│   ├── ocr.py                  # pluggable OCR backends (pytesseract / rapidocr)
│   ├── models.py               # Pydantic schemas (LLM + scan results)
│   ├── normalizer.py           # defang + normalization
│   ├── chunker.py              # PDF text/page extraction + rendering + chunking
│   └── evaluator.py            # precision/recall/F1 evaluation
├── cli.py                      # CLI (extract / scan / evaluate / demo)
├── evaluate.py                 # standalone evaluation runner
└── tests/
    ├── test_normalizer.py      # normalizer unit tests
    ├── test_patterns.py        # regex pattern unit tests
    ├── test_integration_pdf.py # PDF regression + OCR integration test
    └── sample_annotation.json  # example ground-truth format
```

## Output Format

`extract --format json` produces an array of document results:

```json
[
  {
    "filename": "report.pdf",
    "total_chunks": 4,
    "processing_time_seconds": 12.84,
    "iocs": [
      {
        "type": "ipv4",
        "value": "185.220.101.45",
        "context": "The actor was observed beaconing to 185[.]220[.]101[.]45",
        "confidence": "high"
      }
    ]
  }
]
```

Each IOC record:

| Field        | Type                                                              | Description                                  |
| ------------ | ----------------------------------------------------------------- | -------------------------------------------- |
| `type`       | `ipv4` \| `domain` \| `url` \| `hash` \| `cve` \| `email` \| `registry` | IOC category.                          |
| `value`      | string                                                            | Canonical, normalized (defanged) indicator.  |
| `context`    | string                                                            | Verbatim 1–2 sentence excerpt from the source. |
| `confidence` | `high` \| `medium` \| `low`                                       | Model-assigned confidence.                   |

Ground-truth annotation files (for evaluation) only need `type` and `value`:

```json
{
  "filename": "report.pdf",
  "iocs": [
    {"type": "ipv4", "value": "185.220.101.45"},
    {"type": "cve", "value": "CVE-2021-40444"}
  ]
}
```

The evaluator matches each prediction file to a ground-truth file by `filename`.

## Evaluation Metrics

Matching is **exact**, on the `(type, value.lower())` pair — a prediction is a
true positive only if both its type and its normalized value match a
ground-truth entry. From the aggregated counts:

- **Precision** `P = TP / (TP + FP)` — of the IOCs we extracted, how many were correct.
- **Recall** `R = TP / (TP + FN)` — of the IOCs that should have been found, how many we caught.
- **F1** `= 2·P·R / (P + R)` — harmonic mean of precision and recall.

Two aggregations are reported:

- **Micro average** — pools TP/FP/FN across all types, then computes P/R/F1.
  Dominated by the most frequent IOC types.
- **Macro average** — computes P/R/F1 per type, then takes the unweighted mean.
  Treats rare types (e.g. `registry`) as equal in weight to common ones.

Because matching is exact, **normalization quality directly affects the score**:
`evil[.]com` and `evil.com` only match if both sides are defanged consistently.
The normalizer is what makes the exact-match metric fair.

## Notes

- The system prompt is sent with `cache_control: ephemeral`; with debug logging
  (`-v`) you can confirm `cache_read` token counts climbing after the first chunk.
- Private/loopback/link-local IPs (RFC 1918, 127.x, 169.254.x, multicast) are
  filtered out automatically, even if the model returns them.
- `extended thinking` is disabled per request so the 2048-token output budget is
  reserved for the JSON array.
