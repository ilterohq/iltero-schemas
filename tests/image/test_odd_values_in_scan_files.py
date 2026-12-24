"""Odd values in the files of an image's scans: put at each place of a small sample of each kind of file, a reader
either accepts the file, and what it accepts can be used, or refuses it with a ``SentDocumentError`` whose sentence
repeats nothing of the file and holds none of pydantic's own words."""

from __future__ import annotations

import base64
import json
from collections.abc import Callable, Iterator
from typing import Any

import pytest

from iltero_schemas.canonical.common.encoding import canonical_bytes, digest
from iltero_schemas.models.common.sent_documents import SentDocumentError
from iltero_schemas.models.image.package_counts import read_package_counts
from iltero_schemas.models.image.platform_manifest import read_platform_manifest
from iltero_schemas.models.image.raw_index import read_image_index
from iltero_schemas.models.image.scanner_reports.grype import GrypeReport
from iltero_schemas.models.image.scanner_reports.readers import read_kept_image_report
from iltero_schemas.models.image.scanner_reports.trivy import TrivyReport
from iltero_schemas.models.image.vulnerability_findings import finding_in_contract_words
from iltero_schemas.redaction.common.policy import BUILT_IN_REDACTION_POLICY
from tests.conftest import VECTORS

SAMPLES = VECTORS / "scanner_reports" / "image"
# A text that must never come back in a refusal, and a value of each other kind a file may hold.
MARKER = "marker-text-zq"
ODD_VALUES: list[Any] = [
    None,
    True,
    0,
    -1,
    1.5,
    "",
    MARKER,
    "x\ud800",
    "é",
    "a\nb",
    [],
    [MARKER],
    [[MARKER]],
    [{MARKER: 1}],
    {},
    {MARKER: 1},
    {MARKER: {MARKER: [MARKER]}},
    "9" * 5000,
]
# The longest refusal sentence: none repeats a value, so none is long.
LONGEST_SENTENCE = 400
# How much of a list a place is tried at: its first entries.
LIST_ENTRIES_TRIED = 2


def _places(document: Any, path: tuple[Any, ...] = ()) -> Iterator[tuple[Any, ...]]:
    yield path
    if isinstance(document, dict):
        for key, value in document.items():
            yield from _places(value, (*path, key))
    elif isinstance(document, list):
        for number, value in enumerate(document[:LIST_ENTRIES_TRIED]):
            yield from _places(value, (*path, number))


def _with(document: Any, path: tuple[Any, ...], value: Any) -> Any:
    if not path:
        return value
    changed = json.loads(json.dumps(document))
    parent = changed
    for step in path[:-1]:
        parent = parent[step]
    parent[path[-1]] = value
    return changed


def _as_given(document: Any) -> bytes:
    return json.dumps(document, separators=(",", ":")).encode()


def _canonical_or_given(document: Any) -> bytes:
    try:
        return canonical_bytes(document)
    except ValueError:
        return _as_given(document)


def _sample(name: str) -> Any:
    return json.loads((SAMPLES / name).read_bytes())


def _small_report(name: str) -> Any:
    """The kept report ``name`` with one finding, one suppressed finding, one database provider and only the Grype
    settings that matter here, so each place is tried within a few seconds."""
    report = _sample(name)
    report["findings"] = report["findings"][:1]
    report["suppressed_findings"] = report["suppressed_findings"][:1]
    if report["tool"] == "grype":
        report["database"]["providers"] = report["database"]["providers"][:1]
        report["configuration"] = {"from": report["configuration"]["from"], "only-fixed": False}
    return report


def _accepted(report: object) -> None:
    """Use what a reader accepted: each finding of a kept report goes into the contract's words."""
    if isinstance(report, TrivyReport | GrypeReport):
        for finding in [*report.findings, *(entry.finding for entry in report.suppressed_findings)]:
            finding_in_contract_words(finding, report.tool)


def _refuse_or_accept(reader: Callable[..., object], data: bytes) -> None:
    try:
        accepted = reader(data, size_bytes=len(data), named_digest=digest(data), policy=BUILT_IN_REDACTION_POLICY)
    except SentDocumentError as refused:
        sentence = str(refused)
        assert MARKER not in sentence and "\ud800" not in sentence
        assert len(sentence) <= LONGEST_SENTENCE
        assert "Input should" not in sentence and "validation error" not in sentence
        assert "argument should" not in sentence
    else:
        _accepted(accepted)


def _try_every_place(document: Any, reader: Callable[..., object], write: Callable[[Any], bytes]) -> int:
    tried = 0
    for path in _places(document):
        for value in ODD_VALUES:
            _refuse_or_accept(reader, write(_with(document, path, value)))
            tried += 1
    return tried


def _grype_embedding(manifest: bytes) -> bytes:
    document = _sample("kept/osrelease_only_grype.json")
    document.update(manifest=base64.b64encode(manifest).decode(), manifest_digest=digest(manifest))
    return canonical_bytes(document)


# Each kind of file: a small sample, the reader of its kind, and how a stage writes it.
FILES = [
    (_sample("given/two_platforms_index.json"), read_image_index, _as_given),
    (_sample("given/alpine310_manifest.json"), read_platform_manifest, _as_given),
    (_sample("kept/osrelease_only_package_counts.json"), read_package_counts, _canonical_or_given),
    (_small_report("kept/home_config_ignore_rules_grype.json"), read_kept_image_report, _canonical_or_given),
    (_small_report("kept/ignore_file_trivy.json"), read_kept_image_report, _canonical_or_given),
]
KINDS = ["index", "manifest", "package counts", "kept Grype report", "kept Trivy report"]


@pytest.mark.parametrize(("document", "reader", "write"), FILES, ids=KINDS)
def test_each_sample_is_accepted_as_it_is(
    document: Any, reader: Callable[..., object], write: Callable[[Any], bytes]
) -> None:
    data = write(document)
    _accepted(reader(data, size_bytes=len(data), named_digest=digest(data), policy=BUILT_IN_REDACTION_POLICY))


@pytest.mark.parametrize(("document", "reader", "write"), FILES, ids=KINDS)
def test_no_odd_value_at_any_place_of_a_file_makes_its_reader_fail_otherwise_than_by_a_refusal(
    document: Any, reader: Callable[..., object], write: Callable[[Any], bytes]
) -> None:
    assert _try_every_place(document, reader, write) > 0


def test_no_odd_value_at_any_place_of_the_manifest_a_kept_grype_report_holds_makes_its_reader_fail_otherwise() -> None:
    def embedding(manifest: Any) -> bytes:
        return _grype_embedding(_as_given(manifest))

    assert _try_every_place(_sample("given/osrelease_only_manifest.json"), read_kept_image_report, embedding) > 0
