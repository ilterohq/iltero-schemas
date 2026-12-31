"""How the two readings of a plan's resource changes treat a deposed object, an old copy a replacement set aside, and
an entry that is not well formed: a stage's scanner scope and the check of its postponed checks differ on both."""

from __future__ import annotations

from typing import Any

import pytest

from iltero_schemas.models.common.car import CAR
from iltero_schemas.models.iac.postponed_checks import postponed_check_problems
from iltero_schemas.models.iac.scanner_scope import plan_scope
from tests.iac.test_models_postponed_checks import POSTPONED, _files, _kept, _starters

ADDRESS = "aws_db_instance.payments"
KNOWN = [
    (f"stages.plan.postponed_checks.{n}", "postpones a check on a value the plan it kept does not leave unknown")
    for n in (0, 1)
]


def _entry(**extra: Any) -> dict[str, Any]:
    return {
        "address": "aws_s3_bucket.logs",
        "mode": "managed",
        "type": "aws_s3_bucket",
        "change": {"actions": ["create"], "after_unknown": {"policy": True}},
        **extra,
    }


def test_a_deposed_object_gives_the_scope_no_unknown_paths() -> None:
    scope = plan_scope({"resource_changes": [_entry(deposed="0a1b2c3d")]}, frozenset())
    assert scope.unknown_paths == {}
    assert scope.in_scope == {"aws_s3_bucket": ["aws_s3_bucket.logs"]}


@pytest.mark.parametrize(
    ("change", "error"),
    [
        ({"mode": "managed"}, KeyError),
        (_entry(change="create"), AttributeError),
        ({"mode": "managed", "change": {}}, KeyError),
        ({"address": "aws_s3_bucket.logs", "mode": "managed", "change": {}}, KeyError),
    ],
    ids=["no_change", "change_not_a_mapping", "no_address", "no_type"],
)
def test_a_malformed_managed_entry_stops_the_scope(change: dict[str, Any], error: type[Exception]) -> None:
    with pytest.raises(error):
        plan_scope({"resource_changes": [change]}, frozenset())


def test_a_deleted_or_deposed_entry_is_read_no_further_than_the_scope_needs() -> None:
    deleted = {"address": "aws_s3_bucket.old", "mode": "managed", "change": {"actions": ["delete"]}}
    deposed = {"mode": "managed", "deposed": "0a1b2c3d", "change": {"actions": ["delete"]}}
    scope = plan_scope({"resource_changes": [deleted, deposed, "not an entry"]}, frozenset())
    assert scope.unknown_paths == {"aws_s3_bucket.old": []}
    assert scope.in_scope == {}


def _problems(*, before: list[Any], after: list[Any], unknown: bool) -> list[tuple[str, str]]:
    car = CAR.model_validate(POSTPONED)
    plan = _kept(unknown)
    plan["resource_changes"] = [*before, *plan["resource_changes"], *after]
    return postponed_check_problems(car, _files(car, plan, _starters()))


def _database(unknown: bool) -> dict[str, Any]:
    change = {"actions": ["delete"], "after_unknown": {"storage_encrypted": unknown}}
    return {"address": ADDRESS, "mode": "managed", "deposed": "0a1b2c3d", "change": change}


def test_a_deposed_object_is_read_for_postponed_checks_and_the_last_entry_of_an_address_wins() -> None:
    assert _problems(before=[], after=[_database(False)], unknown=True) == KNOWN
    assert _problems(before=[_database(False)], after=[], unknown=True) == []
    assert _problems(before=[], after=[_database(True)], unknown=False) == []


def test_a_malformed_entry_is_skipped_for_postponed_checks() -> None:
    malformed = [
        "not an entry",
        {"address": ADDRESS, "mode": "managed"},
        {"address": ADDRESS, "mode": "managed", "change": "create"},
        {"address": 7, "mode": "managed", "change": {}},
        {"address": ADDRESS, "mode": "data", "change": {}},
    ]
    assert _problems(before=[], after=malformed, unknown=True) == []
