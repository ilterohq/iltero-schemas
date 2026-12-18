"""An assertion a stage's record lists as outside the activity: the record's activity does not evaluate it."""

from __future__ import annotations

from typing import Annotated

from pydantic import Field

from iltero_schemas.models.common.base import sorted_unique
from iltero_schemas.models.common.bundle import MAX_BUNDLE_ASSERTIONS
from iltero_schemas.models.common.fields import AssertionRef, OutsideTheActivity

__all__ = ["EXCLUDED_FROM_STAGE_NOT_SORTED", "ExcludedFromStage", "ExcludedFromStageList", "check_excluded_from_stage"]

# Why a record is refused when a stage lists the assertions outside the activity out of order or an assertion twice.
EXCLUDED_FROM_STAGE_NOT_SORTED = "a stage lists the assertions its activity does not evaluate sorted by id, each once"


class ExcludedFromStage(AssertionRef):
    """An assertion the stage loaded and its activity does not evaluate: its id, version and document digest, and why.

    The writer of the record lists them (``change_types.assertions_outside_the_activity``). The documents of these
    assertions are not kept, so a reader cannot compute the list again. When the stage's kept server bundle reads back
    and verifies, each entry must be an assertion its signed manifest lists, by version and document digest
    (``kept_bundles.served_bundle_results``); that does not show the list is complete. When a run statement is given,
    the list of a stage that loaded the server's bundle is compared by id with the statement's list. Whether the
    activity evaluates an entry stays the record's word. A reader checks each assertion the stage evaluated against the
    record's activity, from its kept document or, for a built-in, the document this package ships; for a rule written by
    hand in Rego, from its policy entry's stage and target kind (``change_types.common.kept_assertion_applicability``).
    """

    reason: OutsideTheActivity


ExcludedFromStageList = Annotated[list[ExcludedFromStage], Field(max_length=MAX_BUNDLE_ASSERTIONS)]


def check_excluded_from_stage(excluded: list[ExcludedFromStage]) -> None:
    """Refuse a list that is not sorted by id with each id once."""
    if not sorted_unique([each.id for each in excluded]):
        raise ValueError(EXCLUDED_FROM_STAGE_NOT_SORTED)
