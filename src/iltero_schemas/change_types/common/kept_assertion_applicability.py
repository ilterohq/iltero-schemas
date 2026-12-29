"""The check that a record's events name only assertions its activity evaluates.

A record's events name the assertions its stages evaluated, and its kept files hold their documents. A reader reads
each document again and asks ``applicability.evaluates_assertion_at`` whether the record's activity evaluates it at
the stage the event is decided at (``Activity.stage_decided_at``), so a record cannot show a check its activity never
makes.

A built-in assertion's document is the one this package ships, so a stage need not keep it: the event model refuses a
built-in event that names any other document, so reading the shipped one is safe. Any other event whose document the
kept files do not give, or the contract cannot read, is listed.

A rule written by hand in Rego has a policy entry, not an assertion document: its entry must be given, and the
activity must evaluate its change type, stage and target kind (``applicability.evaluates_policy_entry_at``). The paths
such a rule reads are in its code, so they are not checked.

An assertion with a condition of its own, and a rule written by hand, is decided by that condition, whatever scanners
report. So a check of one at the plan stage always has an event for that condition or rule, beside any a scanner gives:
a record that leaves it out and keeps a scanner's is listed, and so is one that shows the check as one only a scanner
can decide. The event may say that the condition could not be evaluated; the stage then counts a gap for it.
"""

from __future__ import annotations

from typing import TYPE_CHECKING

from iltero_schemas.assertions.built_in import BUILT_INS
from iltero_schemas.ast.nodes import Assertion
from iltero_schemas.ast.parse import AssertionSyntaxError, parse_document
from iltero_schemas.change_types.common.applicability import evaluates_assertion_at, evaluates_policy_entry_at
from iltero_schemas.change_types.common.registry import ACTIVITIES
from iltero_schemas.models.common.kept_assertions import ASSERTION_NOT_GIVEN, kept_assertion, kept_policy_entry
from iltero_schemas.models.iac.runtime_record_rows import row_events
from iltero_schemas.models.iac.scanner_results_not_required import events_of_checks_without_their_own_result

if TYPE_CHECKING:
    from iltero_schemas.models.common.car import CAR
    from iltero_schemas.models.common.event import AssuranceEvent
    from iltero_schemas.models.common.kept_files import KeptFiles

__all__ = [
    "ASSERTION_DOCUMENT_NOT_READABLE",
    "ASSERTION_NOT_EVALUATED_BY_THE_ACTIVITY",
    "OWN_CONDITION_EVALUATION_MISSING",
    "kept_assertion_applicability_problems",
]

# What a reader lists for an event whose assertion its activity does not evaluate.
ASSERTION_NOT_EVALUATED_BY_THE_ACTIVITY = (
    "names an assertion that the record's activity does not evaluate at this stage"
)
# What a reader lists for an event whose kept assertion document passes the document's model but the contract cannot
# turn into an assertion.
ASSERTION_DOCUMENT_NOT_READABLE = "names an assertion document the contract cannot read"
# What a reader lists for an event of a check that holds no evaluation of its assertion's own condition.
OWN_CONDITION_EVALUATION_MISSING = (
    "belongs to a check that the assertion's own condition, or a rule written by hand, must decide, but the record "
    "holds only a scanner's result for it or says that no scanner decided it"
)


def _assertion(event: AssuranceEvent, files: KeptFiles) -> Assertion | None | str:
    """The assertion ``event`` names: the one the kept document gives, or for a built-in the one this package ships;
    None when neither is given, or the message of why the kept document cannot be read."""
    shipped = BUILT_INS.get(event.assertion.id)
    if shipped is not None and event.assertion.digest == shipped.digest:
        return shipped.assertion
    document = files.assertions.get(event.assertion.digest)
    # The ``isinstance`` is for the type checker: ``kept_assertion`` already refused a document that is not an object.
    if kept_assertion(event, files) is None or not isinstance(document, dict):
        return None
    try:
        return parse_document(document)
    except AssertionSyntaxError:
        return ASSERTION_DOCUMENT_NOT_READABLE


def _problem(car: CAR, event: AssuranceEvent, files: KeptFiles) -> tuple[str, str] | None:
    """What is wrong with ``event``'s assertion, as (where, what), or None when its activity evaluates it."""
    stage = ACTIVITIES[car.change.activity].stage_decided_at(event)
    if event.provenance.assertion_source == "custom_rego":
        # A rule written by hand is never postponed (a postponed check names an assertion document), so the stage its
        # event is decided at is its own, the stage its policy entry names.
        entry = kept_policy_entry(event, files)
        if entry is None:
            return "assertion", ASSERTION_NOT_GIVEN
        evaluated = evaluates_policy_entry_at(car.change.activity, entry, stage)
        return None if evaluated else ("assertion.id", ASSERTION_NOT_EVALUATED_BY_THE_ACTIVITY)
    found = _assertion(event, files)
    if found is None:
        return "assertion", ASSERTION_NOT_GIVEN
    if isinstance(found, str):
        return "assertion", found
    evaluated = evaluates_assertion_at(car.change.activity, found, stage)
    return None if evaluated else ("assertion.id", ASSERTION_NOT_EVALUATED_BY_THE_ACTIVITY)


def _has_a_condition(event: AssuranceEvent, files: KeptFiles) -> bool:
    """Whether the event's assertion is a rule written by hand or, by its document, has a condition of its own."""
    if event.provenance.assertion_source == "custom_rego":
        return True
    found = _assertion(event, files)
    return isinstance(found, Assertion) and not found.observed_by_scanners


def kept_assertion_applicability_problems(car: CAR, files: KeptFiles) -> list[tuple[str, str]]:
    """The events of ``car`` whose assertion is not given, cannot be read, or is one its activity does not evaluate at
    the stage the event is decided at, and those of a plan stage's check that holds no evaluation of its assertion's own
    condition, as (where, what) pairs.

    An event whose document is not given is also listed by the checks that read it for their own purpose
    (``kept_file_problems`` lists each pair once).
    """
    found = ((index, _problem(car, event, files)) for index, event in enumerate(car.events_if_listed))
    listed = [(f"events.{index}.{problem[0]}", problem[1]) for index, problem in found if problem is not None]
    listed += [
        (f"events.{index}.evaluation", OWN_CONDITION_EVALUATION_MISSING)
        for index in sorted(events_of_checks_without_their_own_result(car))
        if _has_a_condition(car.listed_events[index], files)
    ]
    # A runtime check's record lists no event: each check's row names the assertion its evaluations are of.
    rows = [(index, _problem(car, event, files)) for index, event in enumerate(row_events(car))]
    return listed + [
        (f"change.evaluations.checks.{index}.{problem[0]}", problem[1])
        for index, problem in rows
        if problem is not None
    ]
