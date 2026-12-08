"""An assertion a stage's record lists as outside the activity: the record's activity does not evaluate it."""

from __future__ import annotations

from typing import Annotated

from pydantic import Field

from iltero_schemas.models.common.base import sorted_unique
from iltero_schemas.models.common.bundle import MAX_BUNDLE_ASSERTIONS
from iltero_schemas.models.common.fields import AssertionRef, OutsideTheActivity

# Why a record is refused when a stage lists the assertions outside the activity out of order or an assertion twice.
EXCLUDED_FROM_STAGE_NOT_SORTED = "a stage lists the assertions its activity does not evaluate sorted by id, each once"


class ExcludedFromStage(AssertionRef):
    """An assertion the stage loaded and its activity does not evaluate: its id, version and document digest, and why.

    The writer of the record lists them (``change_types.assertions_outside_the_activity``); a reader that holds the
    assertions can compute the list again, and the list of a stage that loaded the server's bundle is compared with the
    run statement's list of the assertions outside the activity.
    """

    reason: OutsideTheActivity


ExcludedFromStageList = Annotated[list[ExcludedFromStage], Field(max_length=MAX_BUNDLE_ASSERTIONS)]


def check_excluded_from_stage(excluded: list[ExcludedFromStage]) -> None:
    """Refuse a list that is not sorted by id with each id once."""
    if not sorted_unique([each.id for each in excluded]):
        raise ValueError(EXCLUDED_FROM_STAGE_NOT_SORTED)
