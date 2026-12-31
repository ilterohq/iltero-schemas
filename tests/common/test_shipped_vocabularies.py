"""The closed lists a stored document carries only grow: every value a release shipped is still declared, and no list
is added or extended without being written into ``tests/common/shipped_vocabularies.json``."""

from __future__ import annotations

import importlib

import pytest

from iltero_schemas.assertions.paths import SHIPPED_IDS
from iltero_schemas.categories.common.shipped import RESOURCE_CATEGORIES_DIGEST
from tests import shipped_vocabularies
from tests.shipped_vocabularies import (
    CAPS_KEY,
    CATEGORY_TABLES_KEY,
    CHANGE_TYPE_SEGMENTS_KEY,
    FREE_TEXT,
    NAMED,
    NOT_PINNED,
    OPEN_REASON_FIELDS,
    SERVER_CODE,
    TOOL_VALUE,
    collect,
    literal_values,
    open_reason_fields,
    pinned,
)

CURRENT = collect()
PINNED = pinned()
# Lists a stored document carries that the pin must hold, each as the type that names it: a module and a name.
MUST_BE_PINNED = (
    ("iltero_schemas.models.common.run_end", "RunEnding"),
    ("iltero_schemas.models.common.run_list", "RunListing"),
    ("iltero_schemas.models.common.run_statement", "RecordListing"),
    ("iltero_schemas.models.common.accepted_record", "PolicyResultsDecidedAgain"),
    ("iltero_schemas.models.common.commit_review", "CommitReviewOutcome"),
    ("iltero_schemas.models.common.commit_writers", "NotNamedOutcome"),
    ("iltero_schemas.models.common.server_held_parts", "AttestationRefusal"),
    ("iltero_schemas.models.iac.drift_check", "Difference"),
    ("iltero_schemas.models.iac.replan_check", "ReplanDifferenceKind"),
    ("iltero_schemas.models.common.verification_states", "VerificationState"),
    ("iltero_schemas.models.common.coverage_gaps", "ProviderSourceGapKind"),
    ("iltero_schemas.models.iac.deployment", "ChangeOutcome"),
    ("iltero_schemas.models.common.server_held_parts", "Independence"),
    ("iltero_schemas.models.common.accounts", "AccountKind"),
    ("iltero_schemas.models.common.fields", "Status"),
    *NAMED,
)


def test_every_shipped_value_is_still_declared() -> None:
    gone = {
        key: sorted(set(map(str, values)) - set(map(str, CURRENT.get(key, []))))
        for key, values in PINNED.items()
        if set(map(str, values)) - set(map(str, CURRENT.get(key, [])))
    }
    assert gone == {}, (
        f"a released value is no longer declared: {gone}. For the digest of a table of resource categories, add the "
        "whole table that was replaced to EARLIER_CATEGORIES.json"
    )


def test_every_value_is_in_the_shipped_list() -> None:
    new = {
        key: sorted(set(map(str, values)) - set(map(str, PINNED.get(key, []))))
        for key, values in CURRENT.items()
        if set(map(str, values)) - set(map(str, PINNED.get(key, [])))
    }
    assert new == {}, (
        "a value is not in the shipped vocabularies list: add it to tests/common/shipped_vocabularies.json "
        f"(python -m tests.shipped_vocabularies): {new}"
    )


def test_no_vocabulary_left_the_pin() -> None:
    assert sorted(set(PINNED) - set(CURRENT)) == []


def test_the_pin_keeps_no_empty_list() -> None:
    assert [key for key, values in PINNED.items() if not values] == []


@pytest.mark.parametrize(("module", "name"), MUST_BE_PINNED, ids=lambda item: str(item))
def test_the_named_vocabularies_are_pinned(module: str, name: str) -> None:
    value = getattr(importlib.import_module(module), name)
    values = literal_values(value)
    key = f"{module}.{name}"
    if values is not None:
        wanted = sorted(map(str, set(values)))
        assert any(sorted(map(str, held)) == wanted for held in PINNED.values()), f"{key} is not pinned"
    else:
        assert any(pin == key or pin.startswith(f"{key}.") for pin in PINNED), f"{key} is not pinned"


def test_the_names_of_the_audit_package_caps_are_pinned() -> None:
    assert "MAX_AUDIT_PACKAGE_FILES" in PINNED[CAPS_KEY]


def test_the_parts_of_an_assertion_id_are_pinned() -> None:
    """A shipped assertion id is kept in stored records, so the closed lists its parts come from only grow."""
    ids = "iltero_schemas.models.common"
    assert {"IAC", "IMAGE", "COMMON"} <= set(PINNED[CHANGE_TYPE_SEGMENTS_KEY])
    assert {"iac_change", "image_release"} <= set(PINNED[f"{ids}.change_type.ChangeTypeName"])
    assert {"APPROVAL", "DRIFT", "TIMING"} <= set(PINNED[f"{ids}.assertion_id.ASSERTION_AREAS"])
    assert {"resource", "change", "deployment", "artifact", "assurance"} <= set(PINNED[f"{ids}.assertion.TargetKind"])


def test_a_shipped_assertion_id_is_never_renamed_or_removed(monkeypatch: pytest.MonkeyPatch) -> None:
    """Stored records name a shipped assertion by its id, so an id that leaves the package fails the comparison with the
    pinned list."""
    key = "iltero_schemas.assertions.paths.SHIPPED_IDS"
    assert set(PINNED[key]) == SHIPPED_IDS
    renamed = "ILT.IAC.RESOURCE.AWS.RDS.NOT_PUBLIC"
    monkeypatch.setattr("iltero_schemas.assertions.paths.SHIPPED_IDS", SHIPPED_IDS - {renamed})
    assert set(PINNED[key]) - set(collect()[key]) == {renamed}


def test_the_table_of_resource_categories_and_each_earlier_one_are_pinned(monkeypatch: pytest.MonkeyPatch) -> None:
    """A release that replaces the table and does not keep the replaced one loses its digest here, which the release
    check refuses."""
    assert RESOURCE_CATEGORIES_DIGEST in PINNED[CATEGORY_TABLES_KEY]
    replacing = "sha256:" + "1" * 64
    monkeypatch.setattr(shipped_vocabularies, "RESOURCE_CATEGORIES_DIGEST", replacing)
    monkeypatch.setattr(shipped_vocabularies, "EARLIER_CATEGORY_TABLES", {})
    assert collect()[CATEGORY_TABLES_KEY] == [replacing]
    monkeypatch.setattr(shipped_vocabularies, "EARLIER_CATEGORY_TABLES", {RESOURCE_CATEGORIES_DIGEST: None})
    assert collect()[CATEGORY_TABLES_KEY] == sorted([replacing, RESOURCE_CATEGORIES_DIGEST])


def test_the_values_a_server_stores_are_pinned() -> None:
    held = {str(value) for values in PINNED.values() for value in values}
    for value in ("environment_policy", "resources", "vulnerability_findings", "github", "rebuilt", "advisory"):
        assert value in held


def test_every_open_reason_field_is_backed_by_a_pinned_table() -> None:
    reached = open_reason_fields()
    assert sorted(reached - set(OPEN_REASON_FIELDS)) == [], (
        "a field named like a reason holds an open string: place it in OPEN_REASON_FIELDS"
    )
    assert sorted(set(OPEN_REASON_FIELDS) - reached) == [], "OPEN_REASON_FIELDS names a field that is not reached"
    for field, source in OPEN_REASON_FIELDS.items():
        if source in (FREE_TEXT, SERVER_CODE, TOOL_VALUE):
            continue
        assert any(key == source or key.startswith(f"{source}.") for key in PINNED), f"{field}: {source} is not pinned"


def test_a_field_left_out_of_the_pin_has_a_reason() -> None:
    assert NOT_PINNED
    assert all(reason for reason in NOT_PINNED.values())
