"""The drift check: two readings far enough apart, and the latest one's differences sorted, counted and read."""

from __future__ import annotations

import copy
import json
from typing import Any

import pytest
from pydantic import ValidationError

from iltero_schemas.canonical import canonical_bytes
from iltero_schemas.models.iac.drift_check import DriftCheck, DriftReadings, RuntimeDriftCheck, read_no_earlier_than
from iltero_schemas.models.iac.tool_names import IAC_TOOLS
from tests.conftest import VECTORS

CHECK: dict[str, Any] = json.loads(
    (VECTORS / "records" / "iac" / "local_run_post_verify.json").read_text(encoding="utf-8")
)["change"]["drift_check"]


# A reading's digest as a record of a run the server opened names it.
KEYED = "hmac-sha256:" + "a" * 64


def _check(**changes: Any) -> dict[str, Any]:
    return {**copy.deepcopy(CHECK), **changes}


def test_the_drift_check_of_the_verified_record_validates() -> None:
    assert DriftCheck.model_validate(CHECK).differences_count == 0


def test_the_verified_record_whose_reading_differs_only_by_empty_tags_lists_its_resource_and_no_difference() -> None:
    record = json.loads(
        (VECTORS / "records" / "iac" / "local_run_post_verify_empty_tags_only.json").read_text(encoding="utf-8")
    )
    check = DriftCheck.model_validate(record["change"]["drift_check"])
    assert (check.empty_tags_only_differences, check.differences_count) == (["aws_iam_policy.p"], 0)


def test_a_drift_check_names_both_readings_by_their_keyed_digests_or_neither() -> None:
    assert CHECK["first_reading_digest"] is None and CHECK["second_reading_digest"] is None
    keyed = DriftCheck.model_validate(
        _check(first_reading_digest=KEYED, second_reading_digest="hmac-sha256:" + "b" * 64)
    )
    assert keyed.first_reading_digest == KEYED


def test_the_readings_are_at_least_the_minimum_interval_apart_to_the_nanosecond() -> None:
    exactly = _check(
        first_reading_at="2026-10-29T00:25:00.000000001Z", second_reading_at="2026-10-29T00:26:00.000000001Z"
    )
    assert DriftCheck.model_validate(exactly).minimum_interval_seconds == 60
    short = _check(
        first_reading_at="2026-10-29T00:25:00.000000002Z", second_reading_at="2026-10-29T00:26:00.000000001Z"
    )
    with pytest.raises(ValidationError, match="at least minimum_interval_seconds after the first"):
        DriftCheck.model_validate(short)


DIFFERENCES = [
    {"address": "aws_db_instance.payments", "difference": "changed"},
    {"address": "aws_s3_bucket.logs", "difference": "deleted"},
]


REFUSED_CHANGES: list[tuple[dict[str, Any], str]] = [
    ({"differences": DIFFERENCES[::-1], "differences_count": 2}, "sorted by address and name each resource once"),
    ({"differences": DIFFERENCES[:1] * 2, "differences_count": 2}, "sorted by address and name each resource once"),
    ({"differences": DIFFERENCES, "differences_count": 1}, "differences_count is the number of differences"),
    ({"differences": DIFFERENCES, "differences_count": 2, "resources_read": 1}, "only a resource that was read"),
    ({"minimum_interval_seconds": 0}, "greater than 0"),
    ({"first_reading_digest": KEYED, "second_reading_digest": KEYED}, "their digests differ"),
    ({"first_reading_digest": KEYED}, "names the digests of both readings, or of neither"),
    ({"second_reading_digest": KEYED}, "names the digests of both readings, or of neither"),
    (
        {"first_reading_only_differences": DIFFERENCES, "differences": DIFFERENCES[:1], "differences_count": 1},
        "not listed as differing in the first only",
    ),
    ({"first_reading_only_differences": DIFFERENCES[::-1]}, "differences in the first reading only are sorted"),
    (
        {"first_reading_only_differences": DIFFERENCES[1:], "differences": DIFFERENCES[:1], "differences_count": 1}
        | {"resources_read": 1},
        "only a resource that was read",
    ),
    ({"empty_tags_only_differences": ["b.b", "a.a"], "resources_read": 9}, "differ only by empty tags are sorted"),
    ({"empty_tags_only_differences": ["a.a", "a.a"], "resources_read": 9}, "differ only by empty tags are sorted"),
    (
        {"empty_tags_only_differences": ["aws_s3_bucket.logs"], "differences": DIFFERENCES, "differences_count": 2}
        | {"resources_read": 9},
        "not listed as changed or deleted",
    ),
    (
        {"empty_tags_only_differences": ["a.a"], "first_reading_only_differences": DIFFERENCES, "resources_read": 2},
        "only a resource that was read",
    ),
    ({"minimum_interval_seconds": 10**20}, "less than or equal to 86400"),
    (
        {"first_reading_at": "9999-12-31T23:59:59Z", "second_reading_at": "9999-12-31T23:59:59Z"},
        "at least minimum_interval_seconds after the first",
    ),
]

REFUSED_IDS = [
    "out of order",
    "twice",
    "miscounted",
    "more than were read",
    "no interval",
    "one reading named twice",
    "only the first reading named",
    "only the second reading named",
    "in the latest reading and the first only",
    "first reading's differences out of order",
    "more differences in the two lists than were read",
    "empty tags out of order",
    "empty tags twice",
    "changed and only empty tags",
    "more in the three lists than were read",
    "too long",
    "at the last instant",
]


@pytest.mark.parametrize(("changes", "message"), REFUSED_CHANGES, ids=REFUSED_IDS)
def test_a_drift_check_that_does_not_hold_together_is_refused(changes: dict[str, Any], message: str) -> None:
    with pytest.raises(ValidationError, match=message):
        DriftCheck.model_validate(_check(**changes))


def test_a_drift_check_lists_what_differed_in_the_latest_reading() -> None:
    check = DriftCheck.model_validate(_check(differences=DIFFERENCES, differences_count=2))
    assert [(d.address, d.difference) for d in check.differences] == [
        ("aws_db_instance.payments", "changed"),
        ("aws_s3_bucket.logs", "deleted"),
    ]


def test_a_resource_that_differs_only_by_empty_tags_is_listed_and_not_counted() -> None:
    check = DriftCheck.model_validate(_check(empty_tags_only_differences=["aws_iam_policy.read"], resources_read=1))
    assert (check.differences_count, check.empty_tags_only_differences) == (0, ["aws_iam_policy.read"])


def test_a_resource_changed_in_the_first_reading_may_differ_only_by_empty_tags_in_the_latest() -> None:
    both = _check(
        first_reading_only_differences=DIFFERENCES[:1],
        empty_tags_only_differences=[DIFFERENCES[0]["address"]],
        resources_read=1,
    )
    assert DriftCheck.model_validate(both).addresses_that_differed() == {"aws_db_instance.payments"}


@pytest.mark.parametrize(
    ("reading_at", "event_at", "no_earlier"),
    [
        ("2026-10-29T02:28:13Z", "2026-10-29T02:28:13.285Z", True),
        ("2026-10-29T02:28:13Z", "2026-10-29T02:28:13Z", True),
        ("2026-10-29T02:28:12.999999999Z", "2026-10-29T02:28:13.285Z", False),
        ("2026-10-29T02:28:12Z", "2026-10-29T02:28:13Z", False),
        ("2026-10-29T02:28:13.100Z", "2026-10-29T02:28:13.285Z", False),
        ("2026-10-29T02:28:13.285Z", "2026-10-29T02:28:13.285Z", True),
        ("2026-10-29T02:28:13.000Z", "2026-10-29T02:28:13.285Z", False),
    ],
    ids=[
        "in the event's second",
        "at the event",
        "a fraction before its second",
        "a second before",
        "a fraction before, to a fraction",
        "at the event, to a fraction",
        "a zero fraction before, to a fraction",
    ],
)
def test_a_reading_is_compared_with_an_events_whole_second(reading_at: str, event_at: str, no_earlier: bool) -> None:
    assert read_no_earlier_than(reading_at, event_at) is no_earlier


# What a drift check names besides its readings.
RUN_FIELDS = ("run_id", "change_digest")


def _readings(**changes: Any) -> dict[str, Any]:
    return {key: value for key, value in _check(**changes).items() if key not in RUN_FIELDS}


@pytest.mark.parametrize(("changes", "message"), REFUSED_CHANGES, ids=REFUSED_IDS)
def test_drift_readings_refuse_what_a_drift_check_refuses(changes: dict[str, Any], message: str) -> None:
    with pytest.raises(ValidationError, match=message):
        DriftReadings.model_validate(_readings(**changes))


def test_a_drift_check_has_the_canonical_bytes_it_had() -> None:
    assert canonical_bytes(DriftCheck.model_validate(CHECK).model_dump(mode="json")) == canonical_bytes(CHECK)


def _runtime(**changes: Any) -> dict[str, Any]:
    return {**_readings(), "addresses_not_in_the_applied_identities": [], "addresses_not_in_the_state": [], **changes}


def test_runtime_drift_check_lists_are_sorted_and_named_once() -> None:
    sorted_once = _runtime(addresses_not_in_the_applied_identities=["aws_a.a", "aws_b.b"], resources_read=2)
    assert RuntimeDriftCheck.model_validate(sorted_once).addresses_not_in_the_applied_identities == [
        "aws_a.a",
        "aws_b.b",
    ]
    message = "are each sorted and named once"
    for field in ("addresses_not_in_the_applied_identities", "addresses_not_in_the_state"):
        for listed in (["aws_b.b", "aws_a.a"], ["aws_a.a", "aws_a.a"]):
            with pytest.raises(ValidationError, match=message):
                RuntimeDriftCheck.model_validate(_runtime(**{field: listed}, resources_read=2))


def test_an_address_is_never_both_not_in_the_state_and_not_in_the_applied_identities() -> None:
    both = _runtime(
        addresses_not_in_the_applied_identities=["aws_a.a"], addresses_not_in_the_state=["aws_a.a"], resources_read=1
    )
    with pytest.raises(ValidationError, match="never both"):
        RuntimeDriftCheck.model_validate(both)


def test_more_addresses_not_in_the_applied_identities_than_resources_read_is_refused() -> None:
    held = _runtime(addresses_not_in_the_applied_identities=["aws_a.a"], resources_read=1)
    assert RuntimeDriftCheck.model_validate(held).resources_read == 1
    with pytest.raises(ValidationError, match="only a resource that was read can be missing"):
        RuntimeDriftCheck.model_validate({**held, "resources_read": 0})


def test_a_runtime_drift_check_refuses_what_a_drift_check_refuses() -> None:
    with pytest.raises(ValidationError, match="differences_count is the number of differences"):
        RuntimeDriftCheck.model_validate(_runtime(differences=DIFFERENCES, differences_count=1))


def test_iac_tool_has_one_value_so_no_tool_rule_is_needed() -> None:
    """A second tool makes a drift check's tool worth comparing with its applied identities document's: this fails then,
    so the rule is added with the tool."""
    assert IAC_TOOLS == ("terraform",)
