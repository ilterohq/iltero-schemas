"""The applied identities entries a run statement signs, and the record's copy of them."""

from __future__ import annotations

import dataclasses
import json
from collections.abc import Iterator, Mapping
from pathlib import Path
from typing import Any

import pytest
from pydantic import ValidationError

from iltero_schemas.models.iac import applied_identities
from iltero_schemas.models.iac.applied_identities import (
    MAX_APPLIED_IDENTITIES_CHARACTERS,
    MAX_APPLIED_IDENTITIES_RESOURCES,
    AppliedIdentities,
    applied_identities_character_count_problem,
    applied_identities_resource_count_problem,
    check_applied_identities,
)
from iltero_schemas.models.iac.identity_resolution import AppliedDocument, AppliedIndexBuilder
from iltero_schemas.models.iac.resource_identities import ResourceIdentities
from iltero_schemas.models.iac.runtime_resolutions import characters_named_by, kept_applied, read_kept_documents
from tests.common.script_loader import load_script

documents = load_script("large_runtime_documents.py")
records = load_script("large_runtime_records.py")
reading = load_script("large_runtime_reading.py")

RUN = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa"


def _entry(unit: str, *withheld: str) -> AppliedIdentities:
    return AppliedIdentities(
        unit=unit,
        digest="sha256:" + "a" * 64,
        bound_by_run=RUN,
        bound_at="2026-11-25T10:00:00.000Z",
        withheld_addresses=list(withheld),
        later_apply_without_a_document=None,
    )


def test_applied_identities_name_each_unit_once_sorted_and_each_withheld_address_once_sorted() -> None:
    check_applied_identities([_entry("app"), _entry("network")])
    for entries in ([_entry("network"), _entry("app")], [_entry("app"), _entry("app")]):
        with pytest.raises(ValueError, match="sorted by unit, one for each unit"):
            check_applied_identities(entries)
    for withheld in (("b", "a"), ("a", "a")):
        with pytest.raises(ValidationError, match="sorted and named once"):
            _entry("app", *withheld)


def test_a_later_apply_without_a_document_is_never_the_run_that_bound_the_document() -> None:
    kept = _entry("app").model_copy(update={"later_apply_without_a_document": "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb"})
    assert AppliedIdentities.model_validate(kept.model_dump()).later_apply_without_a_document is not None
    with pytest.raises(ValidationError, match="a later apply is never the run that bound the document"):
        AppliedIdentities.model_validate({**kept.model_dump(), "later_apply_without_a_document": RUN})


class CountingFiles(Mapping[str, bytes]):
    """Kept documents that remember which were asked for."""

    def __init__(self, held: Mapping[str, bytes]) -> None:
        self.held = held
        self.asked: list[str] = []

    def __getitem__(self, key: str) -> bytes:
        self.asked.append(key)
        return self.held[key]

    def __iter__(self) -> Iterator[str]:
        return iter(self.held)

    def __len__(self) -> int:
        return len(self.held)


RESOURCES_IN_AN_OTHER_DOCUMENT = 50


@pytest.fixture
def four_documents(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> tuple[Any, list[int]]:
    """A runtime check record served four applied identities documents, and how many resources each names: its own
    unit's and three of other units, of 50 resources each."""
    monkeypatch.setattr(records, "MAX_RESOURCES", RESOURCES_IN_AN_OTHER_DOCUMENT)
    shape = documents.Shape(evaluations=1000, checks=2, resources=500, applied_documents=4, dense_documents=True)
    records.generate(shape, tmp_path)
    read = reading.read_generated(tmp_path, applied_documents_held=True)
    counts = []
    for entry in read.change.applied_identities:
        body = json.loads(read.files.identities[entry.digest])
        counts.append(len(body["resolved"]) + len(body.get("removed") or []) + len(body["unresolved"]))
    assert len(counts) == 4
    return read, counts


def test_documents_naming_exactly_the_most_resources_together_are_not_refused() -> None:
    assert applied_identities_resource_count_problem(0, 0) is None
    assert applied_identities_resource_count_problem(MAX_APPLIED_IDENTITIES_RESOURCES - 3, 3) is None


def test_documents_naming_one_resource_more_than_the_most_together_are_refused() -> None:
    assert applied_identities_resource_count_problem(MAX_APPLIED_IDENTITIES_RESOURCES - 3, 4) == (
        "brings the resources the applied identities documents name together past "
        f"{MAX_APPLIED_IDENTITIES_RESOURCES}, the most a runtime check is resolved against"
    )


def test_a_record_whose_documents_name_exactly_the_most_resources_is_read(
    four_documents: tuple[Any, list[int]], monkeypatch: pytest.MonkeyPatch
) -> None:
    read, counts = four_documents
    monkeypatch.setattr(applied_identities, "MAX_APPLIED_IDENTITIES_RESOURCES", sum(counts))
    kept = read_kept_documents(read.car, read.change, read.files)
    assert kept.document_problems == []
    assert kept.applied is not None


def test_a_record_whose_documents_name_one_resource_more_than_the_most_is_a_problem_of_its_kept_files(
    four_documents: tuple[Any, list[int]], monkeypatch: pytest.MonkeyPatch
) -> None:
    read, counts = four_documents
    monkeypatch.setattr(applied_identities, "MAX_APPLIED_IDENTITIES_RESOURCES", sum(counts) - 1)
    kept = read_kept_documents(read.car, read.change, read.files)
    assert [where for where, _ in kept.document_problems] == ["change.applied_identities.3"]
    assert kept.document_problems[0][1] == (
        f"brings the resources the applied identities documents name together past {sum(counts) - 1}, "
        "the most a runtime check is resolved against"
    )
    assert kept.applied is None


def test_indexing_stops_at_the_document_that_passes_the_limit_and_reads_no_later_one(
    four_documents: tuple[Any, list[int]], monkeypatch: pytest.MonkeyPatch
) -> None:
    read, counts = four_documents
    monkeypatch.setattr(applied_identities, "MAX_APPLIED_IDENTITIES_RESOURCES", counts[0] + counts[1])
    counting = CountingFiles(read.files.identities)
    kept = kept_applied(read.car, read.change, dataclasses.replace(read.files, identities=counting))
    assert kept is None
    assert counting.asked == [entry.digest for entry in read.change.applied_identities[:3]]


def _characters_of(read: Any) -> list[int]:
    builder = AppliedIndexBuilder()
    counted = []
    for entry in read.change.applied_identities:
        identities = ResourceIdentities.model_validate(json.loads(read.files.identities[entry.digest]))
        counted.append(characters_named_by(identities, builder.new_unresolved_types(identities)))
        builder.add(AppliedDocument(entry, identities))
    return counted


def test_the_characters_an_index_keeps_are_those_of_resolved_and_deleted_resources_and_of_each_unresolved_type_once(
    four_documents: tuple[Any, list[int]],
) -> None:
    read, _ = four_documents
    seen_types: set[str] = set()
    for entry, counted in zip(read.change.applied_identities, _characters_of(read), strict=True):
        body = json.loads(read.files.identities[entry.digest])
        by_hand = sum(
            len(each["iac"]["address"]) + len(each["cloud"]["identifier"]["value"]) for each in body["resolved"]
        )
        by_hand += sum(
            len(each["cloud"]["identifier"]["value"])
            for each in body.get("removed") or []
            if each["removal"] == "deleted"
        )
        types = {each["address"].partition(".")[0] for each in body["unresolved"]}
        by_hand += sum(len(each) for each in types - seen_types)
        seen_types |= types
        assert counted == by_hand > 0


def test_a_resource_type_of_an_unresolved_entry_is_counted_once_however_many_entries_or_documents_name_it(
    four_documents: tuple[Any, list[int]],
) -> None:
    read, _ = four_documents
    body = json.loads(read.files.identities[read.change.applied_identities[0].digest])
    kind_a, kind_b = "aws_" + "a" * 40, "aws_" + "b" * 40
    body["unresolved"] = [
        {"address": f"{kind_a}.one", "reason": "no_resolver"},
        {"address": f"{kind_a}.two", "reason": "no_resolver"},
        {"address": f"{kind_b}.one", "reason": "no_resolver"},
    ]
    identities = ResourceIdentities.model_validate(body)
    builder = AppliedIndexBuilder()
    first = characters_named_by(identities, builder.new_unresolved_types(identities))
    assert builder.new_unresolved_types(identities) == builder.new_unresolved_types(identities)
    builder.add(AppliedDocument(read.change.applied_identities[0], identities))
    assert builder.new_unresolved_types(identities) == set()
    again = characters_named_by(identities, builder.new_unresolved_types(identities))
    assert first - again == len(kind_a) + len(kind_b)


def test_documents_naming_exactly_the_most_characters_together_are_not_refused() -> None:
    assert applied_identities_character_count_problem(0, 0) is None
    assert applied_identities_character_count_problem(MAX_APPLIED_IDENTITIES_CHARACTERS - 3, 3) is None


def test_documents_naming_one_character_more_than_the_most_together_are_refused() -> None:
    assert applied_identities_character_count_problem(MAX_APPLIED_IDENTITIES_CHARACTERS - 3, 4) == (
        "brings the characters of the addresses, identifiers and resource types the applied identities documents name "
        "together past "
        f"{MAX_APPLIED_IDENTITIES_CHARACTERS}, the most a runtime check is resolved against"
    )


def test_a_record_whose_documents_have_exactly_the_most_characters_is_read(
    four_documents: tuple[Any, list[int]], monkeypatch: pytest.MonkeyPatch
) -> None:
    read, _ = four_documents
    monkeypatch.setattr(applied_identities, "MAX_APPLIED_IDENTITIES_CHARACTERS", sum(_characters_of(read)))
    kept = read_kept_documents(read.car, read.change, read.files)
    assert kept.document_problems == []
    assert kept.applied is not None


def test_a_record_whose_documents_have_one_character_more_than_the_most_is_a_problem_of_its_kept_files(
    four_documents: tuple[Any, list[int]], monkeypatch: pytest.MonkeyPatch
) -> None:
    read, _ = four_documents
    most = sum(_characters_of(read)) - 1
    monkeypatch.setattr(applied_identities, "MAX_APPLIED_IDENTITIES_CHARACTERS", most)
    kept = read_kept_documents(read.car, read.change, read.files)
    assert [where for where, _ in kept.document_problems] == ["change.applied_identities.3"]
    assert kept.document_problems[0][1].endswith(f"past {most}, the most a runtime check is resolved against")
    assert kept.applied is None


def test_reading_stops_at_the_document_that_passes_the_character_limit_and_reads_no_later_one(
    four_documents: tuple[Any, list[int]], monkeypatch: pytest.MonkeyPatch
) -> None:
    read, _ = four_documents
    characters = _characters_of(read)
    monkeypatch.setattr(applied_identities, "MAX_APPLIED_IDENTITIES_CHARACTERS", characters[0] + characters[1])
    counting = CountingFiles(read.files.identities)
    assert kept_applied(read.car, read.change, dataclasses.replace(read.files, identities=counting)) is None
    assert counting.asked == [entry.digest for entry in read.change.applied_identities[:3]]
