"""Whether an evaluation input is the one its evaluation was decided over.

A record names, for each evaluation, the input it was decided over by digest. The input says what it is for: the
assertion, the activity and stage, and the subject. Before an evaluation is decided again over a kept input,
``input_event_problem`` checks that the input is for that evaluation, so an input kept for another evaluation never
stands in for it. The assertion's document is named by the evaluation alone, since an input does not carry its digest.
"""

from __future__ import annotations

from iltero_schemas.models.common.context import AssuranceContext
from iltero_schemas.models.common.event import AssuranceEvent

__all__ = [
    "ANOTHER_ACTIVITY",
    "ANOTHER_ASSERTION",
    "ANOTHER_ASSERTION_VERSION",
    "ANOTHER_STAGE",
    "ANOTHER_SUBJECT",
    "input_event_problem",
]

ANOTHER_ASSERTION = "names an evaluation input for another assertion than the evaluation's"
ANOTHER_ASSERTION_VERSION = "names an evaluation input for another version of the assertion than the evaluation's"
ANOTHER_ACTIVITY = "names an evaluation input for another activity than the evaluation's"
ANOTHER_STAGE = "names an evaluation input for another stage than the evaluation's"
ANOTHER_SUBJECT = "names an evaluation input about another subject than the evaluation's"


def input_event_problem(context: AssuranceContext, event: AssuranceEvent) -> str | None:
    """What makes ``context`` an input for something other than ``event``, or None. The assertion's id is compared
    first, then its version, the activity, the stage, and the subject's kind, key and identities."""
    run = context.evaluation
    if run.assertion.id != event.assertion.id:
        return ANOTHER_ASSERTION
    if run.assertion.version != event.assertion.version:
        return ANOTHER_ASSERTION_VERSION
    if run.activity != event.evaluation.activity:
        return ANOTHER_ACTIVITY
    if run.stage != event.evaluation.stage:
        return ANOTHER_STAGE
    subject = context.subject
    named = event.subject
    if subject is None or (subject.kind, subject.key) != (named.kind, named.key):
        return ANOTHER_SUBJECT
    if [identity.model_dump(mode="json") for identity in subject.identities] != [
        identity.model_dump(mode="json") for identity in named.identities
    ]:
        return ANOTHER_SUBJECT
    return None
