"""The examples on the documentation pages quote the samples they name: each digest and size is one a sample holds."""

from __future__ import annotations

import base64
import re
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
VECTORS = "src/iltero_schemas/vectors/"
PAGES = sorted(path for path in (ROOT / "docs").rglob("*.md") if VECTORS in path.read_text(encoding="utf-8"))
# A sample file a page names, a digest with or without its algorithm, a size in bytes, and the payload of an envelope.
SAMPLE = re.compile(r"src/iltero_schemas/vectors/[\w./-]+\.(?:json|csv)")
DIGEST = re.compile(r"\b[0-9a-f]{64}\b")
SHORTENED_DIGEST = re.compile(r"sha256:([0-9a-f]{8})…")
SIZE = re.compile(r'"size(?:_bytes)?": \d+')
PAYLOAD = re.compile(r'"payload": "([A-Za-z0-9+/=]+)"')


def _samples_text(page: str) -> str:
    """The text of every sample ``page`` names, with the payload of each envelope decoded, spaced like the pages."""
    texts = [(ROOT / name).read_text(encoding="utf-8") for name in sorted(set(SAMPLE.findall(page)))]
    payloads = [base64.b64decode(each).decode("utf-8") for text in texts for each in PAYLOAD.findall(text)]
    return re.sub(r'("size(?:_bytes)?"):\s*', r"\1: ", "\n".join([*texts, *payloads]))


@pytest.mark.parametrize("path", PAGES, ids=lambda path: str(path.relative_to(ROOT)))
def test_a_page_quotes_only_digests_and_sizes_its_samples_hold(path: Path) -> None:
    page = path.read_text(encoding="utf-8")
    samples = _samples_text(page)
    quoted = [*DIGEST.findall(page), *(f"sha256:{each}" for each in SHORTENED_DIGEST.findall(page))]
    assert [each for each in quoted if each not in samples] == []
    assert [each for each in SIZE.findall(page) if not re.search(rf"{re.escape(each)}\b", samples)] == []
