"""The applied identities entries a run statement signs, and the record's copy of them."""

from __future__ import annotations

import pytest
from pydantic import ValidationError

from iltero_schemas.models.iac.applied_identities import AppliedIdentities, check_applied_identities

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
