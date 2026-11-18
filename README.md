# llm-ioc-extraction

Code, prompt, ground-truth annotations and saved model outputs for the paper:

> **LLM-Powered Indicator of Compromise Extraction from Cyber Threat Intelligence Reports: A Hybrid Review and Prototype Evaluation**
> Recep Özbay, Nazlı Hilal Irmak, Uraz Yavanoğlu — Gazi University

The repository contains a prompt-engineered LLM pipeline that extracts
Indicators of Compromise (IOCs) from unstructured CTI reports using the
Anthropic Claude API, a deterministic regex baseline, and the evaluation
scripts and data needed to reproduce every table in the paper.

## Key results (evaluation set: 5 documents, 231 verified IOCs)

| Method | Micro P | Micro R | Micro F1 | Macro F1* |
|---|---|---|---|---|
| LLM (few-shot, claude-sonnet-4-6) | 0.934 | 0.913 | 0.923 | 0.887 |
| Regex baseline | 0.727 | 0.944 | 0.821 | 0.763 |

\* Macro averages are computed over the five IOC types supported by both
methods (IPv4, domain, file hash, URL, CVE). Email is excluded from all
averages (no true email IOCs in the evaluation set). See
[Reproducing the paper](#reproducing-the-paper) for how these numbers are
derived from the raw evaluator output.

## Repository contents

```
llm-ioc-extraction/
├── README.md
├── reports.md                # list of the 17 source reports with download links
├── requirements.txt
├── .env.example
├── system_prompt.txt         # system prompt: role, taxonomy, 7 hard constraints, few-shot examples
├── cli.py                    # CLI: extract / scan / evaluate / demo
├── evaluate.py               # standalone evaluation runner
├── regex_baseline.py         # runs the regex baseline over all reports
├── count_types.py            # per-type IOC counts over a predictions folder (Table II)
├── batch_extract.py          # batch LLM extraction over the corpus
├── corpus_summary.py         # corpus-level summary of LLM output
├── compare_eval.py           # side-by-side comparison of evaluation results
├── _build_gt.py, _merge_candidates.py   # helpers used to prepare ground-truth candidates
├── fig2_output.json          # extraction output shown in Fig. 2 of the paper
├── ioc_extractor/            # pipeline package (see below)
├── ground_truth/             # expert annotations for the 5 evaluation documents
├── predictions/              # saved LLM outputs for all 17 reports (final run, Rule 7)
├── predictions_regex/        # saved regex-baseline outputs
├── results/                  # evaluation results (JSON)
└── tests/                    # unit and integration tests
```

Package `ioc_extractor/`:

| Module | Purpose |
|---|---|
| `extractor.py` | LLM pipeline (Claude API, prompt caching, retry/backoff) |
| `page_extractor.py` | deterministic page/image scanner (`scan` command) |
| `patterns.py` | strict regex IOC engine |
| `ocr.py` | optional OCR backends (pytesseract / rapidocr) |
| `models.py` | Pydantic schemas |
| `normalizer.py` | defanging and normalization |
| `chunker.py` | PDF text extraction and token-based chunking |
| `evaluator.py` | precision / recall / F1 evaluation |

The source PDF reports are **not** redistributed (they remain the property of
their publishers). See [`reports.md`](reports.md) for where to download them;
place them in a `reports/` folder.

## Installation

```bash
pip install -r requirements.txt
```

Developed and tested with Python 3.14; Python 3.9+ should work.

Copy the example environment file and add your Anthropic API key (needed only
for the LLM pipeline):

```bash
cp .env.example .env
# then edit .env:  ANTHROPIC_API_KEY=...
```

## Reproducing the paper

All reported numbers can be reproduced **from the saved outputs, without any
API calls**. LLM inference is non-deterministic, so re-running extraction will
produce slightly different outputs; the saved files in `predictions/` are the
exact outputs evaluated in the paper.

**Table III — per-type performance**

```bash
python evaluate.py predictions ground_truth --output results/final_eval.json
python evaluate.py predictions_regex ground_truth --output results/regex_eval_131126.json
```

The evaluator prints per-type TP/FP/FN and P/R/F1. Note that its built-in
`MACRO AVG` row averages over every type present (including email and
registry); the paper instead reports:

- **micro** averages with email excluded, and
- **macro** averages over the five shared types (IPv4, domain, file hash, URL, CVE).

Both follow directly from the per-type rows printed by the evaluator.

**Table II — IOC distribution over the full corpus (17 reports)**

```bash
python count_types.py predictions
```

**Results files used in the paper**

| File | Content |
|---|---|
| `results/final_eval.json` | LLM pipeline, final prompt (Rules 1–7) |
| `results/regex_eval_131126.json` | regex baseline against the final ground truth (231 IOCs) |

Other files in `results/` are intermediate runs (e.g. before Rule 7 was added)
kept for transparency.

## Usage

### Extract IOCs with the LLM pipeline

```bash
python cli.py demo                                   # verify API key and setup
python cli.py extract report.pdf                     # single file, JSON to stdout
python cli.py extract ./reports/ --output out.json   # whole folder
python cli.py extract report.pdf --format csv --min-confidence high
```

| Option | Default | Description |
|---|---|---|
| `--model` | `claude-sonnet-4-6` | Claude model ID |
| `--output` | stdout | Output file path |
| `--format` | `json` | `json` or `csv` |
| `--min-confidence` | `medium` | Keep IOCs at or above this confidence |
| `--verbose` / `-v` | off | Debug logging (including prompt-cache usage) |

### Regex baseline (no API key)

```bash
python cli.py scan report.pdf                 # text layer only (used in the paper)
python regex_baseline.py                      # whole corpus -> predictions_regex/
```

`scan` also supports OCR of page images (`--use-ocr`, `--ocr-scope`,
`--ocr-pages`, `--ocr-backend`); OCR was **not** used in the paper's
evaluation. OCR needs one optional dependency:
`pip install rapidocr-onnxruntime` or `pip install pytesseract pillow`
(plus the Tesseract binary).

### Evaluate

```bash
python evaluate.py <predictions_folder> ground_truth --output results/eval.json
```

## Data formats

LLM output (`extract`): one record per document, each IOC with four fields.

```json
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
```

| Field | Values |
|---|---|
| `type` | `ipv4`, `domain`, `url`, `hash`, `cve`, `email`, `registry` |
| `value` | canonical, normalized (defanged) indicator |
| `context` | verbatim 1–2 sentence excerpt from the source |
| `confidence` | `high`, `medium`, `low` (model-assigned) |

Ground-truth files only need `type` and `value`, and are matched to
predictions by `filename`:

```json
{
  "filename": "report.pdf",
  "iocs": [
    {"type": "ipv4", "value": "185.220.101.45"},
    {"type": "cve",  "value": "CVE-2021-40444"}
  ]
}
```

## Evaluation method

Matching is exact on the `(type, normalized value)` pair; partial matches are
not credited. Precision, recall and F1 are computed per type and aggregated as
micro and macro averages (see above). Because matching is exact, both sides are
defanged and normalized consistently before comparison.

Ground truth was produced by expert review of five documents (CISA ALPHV
Blackcat advisory AA23-353A, BRICKSTORM backdoor analysis, an Iran APT
screening report, a VulnCheck exploit intelligence report and a vendor
security bulletin), excluding private IP ranges, administrative contact
emails, reference URLs and benign code identifiers. One registry key found by
the LLM and missed in the initial annotation was added after review; both
methods are scored against the revised set (231 IOCs).

## Notes and limitations

- Single model (claude-sonnet-4-6), single run; no confidence intervals.
- Rule 7 (contact-email exclusion) was developed on the CISA Blackcat advisory,
  which is also part of the evaluation set.
- One BRICKSTORM chunk failed JSON validation after three retries and was
  skipped, causing 14 missed hashes.
- Private, loopback and link-local IPs are filtered out even if the model
  returns them.

## Citation

If you use this code or data, please cite:

```
R. Özbay, N. H. Irmak, and U. Yavanoğlu, "LLM-Powered Indicator of Compromise
Extraction from Cyber Threat Intelligence Reports: A Hybrid Review and
Prototype Evaluation," in [VENUE], 2026.
```

## License

Code: MIT License. Ground-truth annotations and saved outputs: CC BY 4.0.
