"""The run statement vector cases of the assertions a run's activity does not evaluate, for
``run_statement_vector_cases.py``: an exclusion for that reason holds no policy words, and a statement lists the same
assertions as its record's first stage."""

from __future__ import annotations

from collections.abc import Callable
from typing import Any

from run_statement_vector_builders import Case, differs, refused, sets

from iltero_schemas.canonical import digest_of
from iltero_schemas.models.common.assertion import Stage
from iltero_schemas.vectors.vector_run_statement_cases import case_record

# An external image scan, whose record lists three starters its activity does not evaluate.
EXTERNAL_IMAGE_SCAN = "image/tracked_run_external_scan.json"
LISTED_TWICE = "a run's settings name each excluded assertion once, sorted by id"
WITH_POLICY_WORDS = "an assertion excluded because it is outside the run's activity has no reason text and no end date"
POLICY_WORDS = "Not used in this environment."
LATER_TIME = "2026-11-25T06:50:00Z"
UNLISTED = "ILT.IAC.CHANGE.TIME.NOT_IN_THE_RECORD"


def outside_the_activity_cases(signed: Callable[..., dict[str, Any]]) -> list[Case]:
    """The invalid ``image`` cases of these rules; ``signed`` signs an edit of a record's statement."""
    base = {"record": EXTERNAL_IMAGE_SCAN}
    outside = [
        {"id": each.id, "reason": each.reason, "reason_text_digest": None, "ends_at": None}
        for each in case_record(base).stages[Stage.PLAN].excluded_assertions
    ]

    def not_a_statement(name: str, first: dict[str, Any]) -> Case:
        edit = sets({"/settings/excluded_assertions": [first, *outside[1:]]})
        return (
            name,
            base,
            signed(edit, base, checked=False),
            "development",
            refused("payload_not_a_run_statement", WITH_POLICY_WORDS),
        )

    def listed_twice(name: str, listed: list[dict[str, Any]]) -> Case:
        edit = sets({"/settings/excluded_assertions": listed})
        return (
            name,
            base,
            signed(edit, base, checked=False),
            "development",
            refused("payload_not_a_run_statement", LISTED_TWICE),
        )

    def differing(name: str, listed: list[dict[str, Any]]) -> Case:
        edit = sets({"/settings/excluded_assertions": listed})
        return name, base, signed(edit, base), "development", differs("assertions_outside_the_activity_differ")

    by_policy = {**outside[0], "reason": "excluded_by_policy", "reason_text_digest": digest_of(POLICY_WORDS)}
    return [
        listed_twice(
            "statement_listing_an_assertion_both_excluded_by_policy_and_outside_the_activity",
            [outside[0], by_policy, *outside[1:]],
        ),
        differing(
            "statement_excluding_by_policy_an_assertion_the_record_lists_as_outside_the_activity",
            [by_policy, *outside[1:]],
        ),
        not_a_statement(
            "statement_excluding_an_assertion_outside_the_activity_with_a_reason_text",
            {**outside[0], "reason_text_digest": digest_of(POLICY_WORDS)},
        ),
        not_a_statement(
            "statement_excluding_an_assertion_outside_the_activity_until_a_date",
            {**outside[0], "ends_at": LATER_TIME},
        ),
        differing("statement_not_listing_an_assertion_the_record_lists_as_outside_the_activity", outside[1:]),
        differing(
            "statement_listing_an_assertion_the_record_does_not_list_as_outside_the_activity",
            sorted([{**outside[0], "id": UNLISTED}, *outside[1:]], key=lambda each: each["id"]),
        ),
    ]
