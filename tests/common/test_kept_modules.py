"""A module a sample record keeps is the module its kept assertion document compiles to now."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from iltero_schemas.ast import parse
from iltero_schemas.compiler import compile as compile_assertion
from tests.conftest import VECTORS

KEPT = VECTORS / "kept_files"
SAMPLES = sorted(KEPT.glob("*/*.json"))


@pytest.mark.parametrize("sample", SAMPLES, ids=lambda path: f"{path.parent.name}/{path.name}")
def test_every_module_a_sample_keeps_is_the_module_its_kept_assertion_document_compiles_to(sample: Path) -> None:
    files = json.loads(sample.read_text(encoding="utf-8"))["files"]
    for path, text in _modules(files).items():
        document = files[f"{path.removesuffix('.rego')}.yaml"]["text"]
        assert text == compile_assertion(parse(document)).source.decode(), path


def _modules(files: dict[str, dict[str, str]]) -> dict[str, str]:
    return {path: file["text"] for path, file in files.items() if path.endswith(".rego")}


def test_the_samples_keep_modules() -> None:
    kept = [_modules(json.loads(path.read_text(encoding="utf-8"))["files"]) for path in SAMPLES]
    assert len(SAMPLES) > 20 and sum(len(modules) for modules in kept) > 0
