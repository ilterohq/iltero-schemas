"""Which assertions an activity evaluates.

An activity evaluates an assertion at a stage only when its input at that stage can decide the assertion. All of
these hold:

- the assertion is about the activity's change type, or about any change (its change type is null);
- the stage is one of the assertion's stages, and the activity evaluates the assertion's target kind at that stage
  (``profiles.evaluated_profile``): a runtime check evaluates assertions about resources alone;
- every path root the assertion reads is a part that profile carries (``Profile.carried``);
- the assertion is not a built-in of another activity: a built-in belongs to the one activity that lists it in
  ``always_evaluated`` (``Activity.built_in_ids``).

An activity evaluates an assertion when it does so at some stage of it. A stage of the assertion at which
the activity does not evaluate its target kind is ignored. The required set of a stage is the assertions the activity
evaluates at that stage (``evaluates_assertion_at``).

``assertions_outside_the_activity`` lists the ones an activity does not evaluate; the CLI, the server and a verifier
use it, so a record and a run statement list the same ids.
"""

from __future__ import annotations

from collections.abc import Iterable

from iltero_schemas.assertions.built_in import BUILT_INS
from iltero_schemas.ast.nodes import Assertion
from iltero_schemas.ast.paths import roots_read
from iltero_schemas.change_types.common.registry import ACTIVITIES
from iltero_schemas.models.common.assertion import Stage, TargetKind
from iltero_schemas.models.common.assertion_id import change_type_of_id
from iltero_schemas.models.common.change_type import CHANGE_TYPE_OF, ActivityName
from iltero_schemas.models.common.policy_source import PolicyEntry
from iltero_schemas.profiles import evaluated_profile

__all__ = [
    "assertions_outside_the_activity",
    "evaluates_assertion",
    "evaluates_assertion_at",
    "evaluates_policy_entry_at",
]


def evaluates_assertion_at(activity: ActivityName, assertion: Assertion, stage: Stage) -> bool:
    """Whether ``activity`` evaluates ``assertion`` at ``stage``, by the rules in this module's description."""
    if assertion.change_type not in (None, CHANGE_TYPE_OF[activity]):
        return False
    if assertion.id in BUILT_INS and assertion.id not in ACTIVITIES[activity].built_in_ids:
        return False
    if stage not in assertion.stages:
        return False
    profile = evaluated_profile(activity, stage, assertion.target.kind)
    return profile is not None and roots_read(assertion) <= profile.carried


def evaluates_policy_entry_at(activity: ActivityName, entry: PolicyEntry, stage: Stage) -> bool:
    """Whether ``activity`` evaluates the rule written by hand in Rego that ``entry`` declares at ``stage``: it is about
    the activity's change type or any change, it is declared for ``stage``, and the activity evaluates its target kind
    at that stage. The paths a hand-written rule reads are in its code, so they are not checked."""
    return (
        change_type_of_id(entry.assertion.id) in (None, CHANGE_TYPE_OF[activity])
        and entry.stage is stage
        and evaluated_profile(activity, stage, TargetKind(entry.target.kind)) is not None
    )


def evaluates_assertion(activity: ActivityName, assertion: Assertion) -> bool:
    """Whether ``activity`` evaluates ``assertion`` at some stage of the assertion."""
    return any(evaluates_assertion_at(activity, assertion, stage) for stage in assertion.stages)


def assertions_outside_the_activity(activity: ActivityName, assertions: Iterable[Assertion]) -> list[Assertion]:
    """The assertions among ``assertions`` that ``activity`` does not evaluate, sorted by id.

    ``assertions`` hold one assertion per id, as a bundle does.
    """
    return sorted((each for each in assertions if not evaluates_assertion(activity, each)), key=lambda each: each.id)
