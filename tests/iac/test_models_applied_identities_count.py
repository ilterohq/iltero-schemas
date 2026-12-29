"""What an applied identities document adds to the limits a runtime check is resolved against, and the decision made
from the counts of a selection of documents."""

from __future__ import annotations

import json
from typing import Any

import pytest

from iltero_schemas.categories.common.shipped import SHIPPED_CATEGORY_TABLE
from iltero_schemas.models.iac import applied_identities
from iltero_schemas.models.iac.applied_identities import (
    applied_identities_character_count_problem,
    applied_identities_resource_count_problem,
)
from iltero_schemas.models.iac.applied_identities_count import (
    AppliedIdentitiesCount,
    AppliedIdentitiesTally,
    applied_identities_count,
    applied_identities_count_problem,
)
from iltero_schemas.models.iac.identity_resolution import AppliedDocument, AppliedIndexBuilder
from iltero_schemas.models.iac.resource_identities import ResourceIdentities
from iltero_schemas.models.iac.runtime_resolutions import read_kept_documents
from tests.conftest import VECTORS


def _characters_of(read: Any) -> list[int]:
    tally = AppliedIdentitiesTally()
    counted = []
    for entry in read.change.applied_identities:
        identities = ResourceIdentities.model_validate(json.loads(read.files.identities[entry.digest]))
        before = tally.characters
        assert tally.add(applied_identities_count(identities)) is None
        counted.append(tally.characters - before)
    return counted


def _count(resources: int, characters: int, *kinds: str | None) -> AppliedIdentitiesCount:
    return AppliedIdentitiesCount(resources, characters, frozenset(("terraform", kind) for kind in kinds))


def test_a_document_counts_its_resources_and_the_characters_of_resolved_and_deleted_resources_and_its_unresolved_types(
    four_documents: tuple[Any, list[int]],
) -> None:
    read, _ = four_documents
    resolved, other = json.loads(read.files.identities[read.change.applied_identities[0].digest])["resolved"][:2]
    body = json.loads((VECTORS / "identities" / "resource_identities.json").read_text(encoding="utf-8"))
    deleted = {**resolved, "removal": "deleted"}
    forgotten = {**other, "removal": "forgotten"}
    body.update(unit=resolved["iac"]["unit"], resolved=[resolved], removed=[deleted, forgotten])
    count = applied_identities_count(ResourceIdentities.model_validate(body))
    identifier = len(resolved["cloud"]["identifier"]["value"])
    assert count.resources == 1 + 2 + len(body["unresolved"])
    assert count.characters == len(resolved["iac"]["address"]) + identifier + identifier
    assert count.unresolved_types == {("terraform", "aws_db_instance"), ("terraform", "aws_lambda_function")}


def test_a_document_with_no_entries_counts_nothing(four_documents: tuple[Any, list[int]]) -> None:
    read, _ = four_documents
    body = json.loads(read.files.identities[read.change.applied_identities[0].digest])
    body.update(resolved=[], removed=None, unresolved=[], removed_unresolved=None)
    body["sources"]["plan"] = None
    body["tool_data"]["deposed_deleted"] = None
    assert applied_identities_count(ResourceIdentities.model_validate(body)) == _count(0, 0)


def test_the_selection_counts_a_type_once_and_a_type_that_is_none_has_no_characters() -> None:
    counts = [_count(1, 10, "t" * 5, None), _count(1, 10, "t" * 5, None)]
    tally = AppliedIdentitiesTally()
    assert [tally.add(count) for count in counts] == [None, None]
    assert (tally.resources, tally.characters) == (2, 25)


def test_the_selection_stops_at_the_first_document_that_passes_the_resource_limit(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(applied_identities, "MAX_APPLIED_IDENTITIES_RESOURCES", 10)
    counts = [_count(4, 1), _count(6, 1), _count(1, 1), _count(1, 1)]
    assert applied_identities_count_problem(counts[:2]) is None
    assert applied_identities_count_problem(counts) == (2, applied_identities_resource_count_problem(10, 1))


def test_the_selection_stops_at_the_first_document_that_passes_the_character_limit_counting_a_type_once(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(applied_identities, "MAX_APPLIED_IDENTITIES_CHARACTERS", 20)
    again = [_count(1, 5, "t" * 5), _count(1, 5, "t" * 5), _count(1, 5, "t" * 5)]
    assert applied_identities_count_problem(again) is None
    other = [*again, _count(1, 1, "u" * 3)]
    assert applied_identities_count_problem(other) == (3, applied_identities_character_count_problem(20, 4))


def test_the_selection_and_the_reader_refuse_the_same_document_with_the_same_message(
    four_documents: tuple[Any, list[int]], monkeypatch: pytest.MonkeyPatch
) -> None:
    read, counts = four_documents
    characters = _characters_of(read)
    selected = [
        applied_identities_count(ResourceIdentities.model_validate(json.loads(read.files.identities[each.digest])))
        for each in read.change.applied_identities
    ]
    limits = [
        ("MAX_APPLIED_IDENTITIES_RESOURCES", sum(counts)),
        ("MAX_APPLIED_IDENTITIES_RESOURCES", sum(counts) - 1),
        ("MAX_APPLIED_IDENTITIES_RESOURCES", counts[0] + counts[1]),
        ("MAX_APPLIED_IDENTITIES_CHARACTERS", sum(characters)),
        ("MAX_APPLIED_IDENTITIES_CHARACTERS", sum(characters) - 1),
        ("MAX_APPLIED_IDENTITIES_CHARACTERS", characters[0] + characters[1]),
    ]
    for name, most in limits:
        monkeypatch.setattr(applied_identities, name, most)
        kept = read_kept_documents(read.car, read.change, read.files)
        problem = applied_identities_count_problem(selected)
        expected = [] if problem is None else [(f"change.applied_identities.{problem[0]}", problem[1])]
        assert kept.document_problems == expected
        monkeypatch.undo()


def test_an_index_given_the_types_of_a_count_keeps_those_strings_and_not_copies(
    four_documents: tuple[Any, list[int]],
) -> None:
    read, _ = four_documents
    entry = read.change.applied_identities[0]
    body = json.loads(read.files.identities[entry.digest])
    body["unresolved"] = [{"address": "aws_" + "a" * 40 + ".one", "reason": "no_resolver"}]
    identities = ResourceIdentities.model_validate(body)
    count = applied_identities_count(identities)
    builder = AppliedIndexBuilder(SHIPPED_CATEGORY_TABLE)
    builder.add(AppliedDocument(entry, identities), unresolved_types=count.unresolved_types)
    (counted,) = count.unresolved_types
    (kept,) = builder.index().unresolved_types
    assert kept is counted
