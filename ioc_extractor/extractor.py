"""Core IOC extraction pipeline built on the Anthropic Claude API.

The system prompt (role + taxonomy + few-shot examples) is identical for every
chunk and every document, so it is sent with ``cache_control: ephemeral``.
After the first request Claude serves it from the prompt cache at ~0.1x cost —
a large saving when processing many chunks across a corpus.
"""

from __future__ import annotations

import json
import logging
import os
import random
import re
import time
from pathlib import Path
from typing import List

import anthropic
from dotenv import load_dotenv

from . import chunker
from .models import DocumentResult, IOCRecord
from .normalizer import is_private_ip, normalize_ioc_value

logger = logging.getLogger(__name__)

# Resolve system_prompt.txt relative to THIS file's project root, not the CWD,
# so the CLI works regardless of where it is invoked from.
_PROJECT_ROOT = Path(__file__).resolve().parent.parent
_SYSTEM_PROMPT_PATH = _PROJECT_ROOT / "system_prompt.txt"

# Default to the current Sonnet model — a strong, cost-effective choice for
# high-volume structured extraction. Override via --model on the CLI.
DEFAULT_MODEL = "claude-sonnet-4-6"

# Strip a leading ```json / ``` fence and trailing ``` if the model wraps output.
_FENCE_RE = re.compile(r"^\s*```(?:json)?\s*|\s*```\s*$", re.IGNORECASE)


class IOCExtractor:
    """Extracts IOCs from text chunks, documents, and directories."""

    def __init__(self, model: str = DEFAULT_MODEL, max_retries: int = 3):
        load_dotenv()  # Pull ANTHROPIC_API_KEY from a .env file if present.

        # The SDK validates auth lazily (at request time), so check up front and
        # fail with an actionable message rather than a deep traceback later.
        if not (os.environ.get("ANTHROPIC_API_KEY") or os.environ.get("ANTHROPIC_AUTH_TOKEN")):
            raise RuntimeError(
                "ANTHROPIC_API_KEY is not set. Add it to your environment or to a "
                ".env file (see .env.example)."
            )

        # The SDK reads ANTHROPIC_API_KEY from the environment. We disable the
        # SDK's own retry layer and run our own loop so JSON-parse failures are
        # retried alongside transient API errors.
        self.client = anthropic.Anthropic(max_retries=0)
        self.model = model
        self.max_retries = max_retries
        self.system_prompt = _SYSTEM_PROMPT_PATH.read_text(encoding="utf-8")

    # ------------------------------------------------------------------ #
    # Chunk-level extraction
    # ------------------------------------------------------------------ #
    def extract_from_chunk(self, chunk: str, chunk_index: int = 0) -> List[IOCRecord]:
        """Extract, validate, and normalize IOCs from a single text chunk.

        Returns an empty list (with a logged warning) if the model never
        produces parseable JSON within ``max_retries`` attempts.
        """
        if not chunk or not chunk.strip():
            return []

        for attempt in range(1, self.max_retries + 1):
            try:
                response = self.client.messages.create(
                    model=self.model,
                    max_tokens=2048,
                    # Disable thinking so the 2048-token budget goes to JSON.
                    thinking={"type": "disabled"},
                    system=[
                        {
                            "type": "text",
                            "text": self.system_prompt,
                            "cache_control": {"type": "ephemeral"},
                        }
                    ],
                    messages=[{"role": "user", "content": chunk}],
                )
            except anthropic.RateLimitError as exc:
                retry_after = self._retry_after_seconds(exc, attempt)
                logger.warning(
                    "Chunk %d: rate limited (attempt %d/%d), sleeping %.1fs",
                    chunk_index, attempt, self.max_retries, retry_after,
                )
                time.sleep(retry_after)
                continue
            except anthropic.APIStatusError as exc:
                if exc.status_code >= 500:
                    delay = self._backoff_seconds(attempt)
                    logger.warning(
                        "Chunk %d: server error %s (attempt %d/%d), sleeping %.1fs",
                        chunk_index, exc.status_code, attempt, self.max_retries, delay,
                    )
                    time.sleep(delay)
                    continue
                logger.error("Chunk %d: non-retryable API error: %s", chunk_index, exc)
                return []
            except anthropic.APIConnectionError as exc:
                delay = self._backoff_seconds(attempt)
                logger.warning(
                    "Chunk %d: connection error (attempt %d/%d), sleeping %.1fs: %s",
                    chunk_index, attempt, self.max_retries, delay, exc,
                )
                time.sleep(delay)
                continue

            raw = self._response_text(response)
            records = self._parse_records(raw, chunk_index)
            if records is not None:
                if logger.isEnabledFor(logging.DEBUG):
                    usage = response.usage
                    logger.debug(
                        "Chunk %d usage: input=%s cache_read=%s cache_write=%s output=%s",
                        chunk_index, usage.input_tokens,
                        getattr(usage, "cache_read_input_tokens", 0),
                        getattr(usage, "cache_creation_input_tokens", 0),
                        usage.output_tokens,
                    )
                return self._postprocess(records, chunk_index)

            logger.warning(
                "Chunk %d: failed to parse JSON (attempt %d/%d)",
                chunk_index, attempt, self.max_retries,
            )

        logger.warning("Chunk %d: giving up after %d attempts", chunk_index, self.max_retries)
        return []

    # ------------------------------------------------------------------ #
    # Document-level extraction
    # ------------------------------------------------------------------ #
    def extract_from_document(self, file_path: str) -> DocumentResult:
        """Extract IOCs from an entire document, deduplicating across chunks."""
        start = time.monotonic()
        path = Path(file_path)

        text = chunker.extract_text_from_file(str(path))
        chunks = chunker.chunk_text(text)
        logger.info("%s: %d chunk(s)", path.name, len(chunks))

        all_records: List[IOCRecord] = []
        for index, chunk in enumerate(chunks):
            all_records.extend(self.extract_from_chunk(chunk, index))

        deduped = self._dedupe(all_records)
        elapsed = time.monotonic() - start

        return DocumentResult(
            filename=path.name,
            total_chunks=len(chunks),
            iocs=deduped,
            processing_time_seconds=round(elapsed, 3),
        )

    def extract_from_directory(
        self, dir_path: str, extensions: list = [".pdf", ".txt"]
    ) -> List[DocumentResult]:
        """Process every matching file in a directory (non-recursive)."""
        directory = Path(dir_path)
        wanted = {e.lower() for e in extensions}
        results: List[DocumentResult] = []

        for path in sorted(directory.iterdir()):
            if path.is_file() and path.suffix.lower() in wanted:
                logger.info("Processing %s", path.name)
                try:
                    results.append(self.extract_from_document(str(path)))
                except Exception as exc:  # keep going on a single bad file.
                    logger.error("Failed to process %s: %s", path.name, exc)

        return results

    # ------------------------------------------------------------------ #
    # Helpers
    # ------------------------------------------------------------------ #
    @staticmethod
    def _response_text(response) -> str:
        """Concatenate text blocks from a Claude response."""
        return "".join(b.text for b in response.content if b.type == "text").strip()

    @staticmethod
    def _strip_fence(raw: str) -> str:
        """Remove a surrounding ```json ... ``` markdown fence if present."""
        if raw.startswith("```"):
            return _FENCE_RE.sub("", raw).strip()
        return raw

    def _parse_records(self, raw: str, chunk_index: int):
        """Parse the model's JSON array into IOCRecord objects.

        Returns a list of validated records, or ``None`` if the output is not
        parseable JSON (signalling the caller to retry).
        """
        candidate = self._strip_fence(raw)
        if not candidate:
            return []

        try:
            data = json.loads(candidate)
        except json.JSONDecodeError:
            # Last-ditch: grab the outermost JSON array from noisy output.
            match = re.search(r"\[.*\]", candidate, re.DOTALL)
            if not match:
                return None
            try:
                data = json.loads(match.group(0))
            except json.JSONDecodeError:
                return None

        if not isinstance(data, list):
            return None

        records: List[IOCRecord] = []
        for item in data:
            if not isinstance(item, dict):
                continue
            try:
                records.append(IOCRecord.model_validate(item))
            except Exception as exc:
                logger.debug("Chunk %d: dropping invalid record %r (%s)", chunk_index, item, exc)
        return records

    @staticmethod
    def _postprocess(records: List[IOCRecord], chunk_index: int) -> List[IOCRecord]:
        """Normalize values and drop private IPs / values that fail validation."""
        cleaned: List[IOCRecord] = []
        for record in records:
            normalized = normalize_ioc_value(record.type, record.value)
            if not normalized:
                logger.debug("Chunk %d: dropping unnormalizable %s %r",
                             chunk_index, record.type, record.value)
                continue
            if record.type == "ipv4" and is_private_ip(normalized):
                logger.debug("Chunk %d: dropping private IP %s", chunk_index, normalized)
                continue
            record.value = normalized
            cleaned.append(record)
        return cleaned

    @staticmethod
    def _dedupe(records: List[IOCRecord]) -> List[IOCRecord]:
        """Keep the first occurrence per (type, value.lower())."""
        seen = set()
        unique: List[IOCRecord] = []
        for record in records:
            key = (record.type, record.value.lower())
            if key not in seen:
                seen.add(key)
                unique.append(record)
        return unique

    @staticmethod
    def _backoff_seconds(attempt: int) -> float:
        """Exponential backoff with jitter: ~1s, 2s, 4s, ... capped at 30s."""
        return min(2 ** (attempt - 1) + random.uniform(0, 1), 30.0)

    def _retry_after_seconds(self, exc: anthropic.RateLimitError, attempt: int) -> float:
        """Honor the Retry-After header on a 429, falling back to backoff."""
        try:
            header = exc.response.headers.get("retry-after")
            if header:
                return float(header)
        except Exception:
            pass
        return self._backoff_seconds(attempt)
