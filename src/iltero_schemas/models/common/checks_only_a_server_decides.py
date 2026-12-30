"""Which checks of a local run's plan stage stayed unknown because they need a value only a server supplies.

Some assertions this package ships read a value only a server supplies, such as the commit it confirmed for the run.
In a local run, one no server opened, the check's own condition can never be decided. The check stays ``unknown``, the
stage counts it in a gap of its own (``coverage_gaps.VALUE_ONLY_A_SERVER_SUPPLIES``) and its evidence has gaps for it,
so it never reads as passed. It does not make the stage ``undecided`` when at least one other check passed
(``coverage.undecided_count``).

``value_only_a_server_supplies`` is the one rule for one assertion and subject, used by the program that writes a record
and by a reader. All of these hold:

* the run is a local run, and the stage is the plan stage;
* the assertion comes from this package (``contract_starter``) and reads a value only a server supplies. A project's own
  assertion, or a rule written by hand, stays ``undecided``: the project can change what it reads;
* the check's combined status is ``unknown``;
* every ``unknown`` evaluation of the check gives the reason ``not_supplied_by_the_server``;
* no evaluation of the check is ``not_evaluated`` or ended in an ``error``: any evaluation that decided nothing keeps
  the check undecided, whatever its reason;
* the policy evaluator evaluated the check, and each comparison of its condition is ``true``, or is ``unknown`` and
  itself reads a value only a server supplies (``conditions_wait_only_for_a_server``). So the check that an image was
  built from the run's commit counts even when the build names no commit: its one comparison reads the commit the
  server confirms. The check of a database's instance class counts only when the class is known to be allowed in
  production. With a class that is not allowed, the check can never pass. With one that is hidden, absent or known
  only after the deployment, the comparison is ``unknown`` and does not read a value the server supplies.

A run the server opened never applies the rule: there the server was asked for the value, so its absence is a fault.
"""

from __future__ import annotations

from collections.abc import Iterable
from typing import TYPE_CHECKING, Final

from iltero_schemas.assertions.built_in import SHIPPED_ASSERTIONS
from iltero_schemas.ast.nodes import Assertion
from iltero_schemas.ast.paths import paths_read
from iltero_schemas.models.common.assertion import Stage
from iltero_schemas.models.common.coverage_gaps import VALUE_ONLY_A_SERVER_SUPPLIES, count_of
from iltero_schemas.models.common.event import STARTER_SOURCE
from iltero_schemas.models.common.verdicts import (
    NO_DECISION_STATUSES,
    Evaluated,
    combined_verdict,
    stage_scanner_requirements,
)
from iltero_schemas.profiles.stage import SERVER_HELD_PARTS

if TYPE_CHECKING:
    from iltero_schemas.models.common.car import CAR
    from iltero_schemas.models.common.event import AssuranceEvent
    from iltero_schemas.models.common.scanners import ScannerRequirements

__all__ = [
    "check_values_only_a_server_supplies",
    "conditions_wait_only_for_a_server",
    "count_values_only_a_server_supplies",
    "miscounted_values_only_a_server_supplies",
    "value_only_a_server_supplies",
]

_NOT_SUPPLIED: Final = "not_supplied_by_the_server"
# The values a server supplies inside a part of the input that every run carries.
_SERVER_VALUES_IN_OTHER_PARTS: Final = frozenset(
    {
        ("organization_scope", "environment", "production"),
        ("organization_scope", "environment", "allowed_pipeline_definitions"),
    }
)


def _reads_a_server_value(assertion: Assertion) -> bool:
    """Whether ``assertion`` reads a part only a server holds, or a value a server supplies inside another part."""
    read = [*paths_read(assertion.when), *paths_read(assertion.assert_)]
    return any(path.root in SERVER_HELD_PARTS or path.segments[:3] in _SERVER_VALUES_IN_OTHER_PARTS for path in read)


# The assertions this package ships that read a value only a server supplies.
_NEEDS_A_SERVER: Final = frozenset(
    assertion_id for assertion_id, shipped in SHIPPED_ASSERTIONS.items() if _reads_a_server_value(shipped.assertion)
)


# The clauses an observation names.
_CLAUSES: Final = ("when", "assert")


def _names_a_server_value(path: object) -> bool:
    """Whether ``path``, as an observation writes it, is a value only a server supplies."""
    if not isinstance(path, str):
        return False
    segments = tuple(path.split("."))
    return segments[0] in SERVER_HELD_PARTS or segments[:3] in _SERVER_VALUES_IN_OTHER_PARTS


def _waits_only_for_a_server(comparison: dict[str, object]) -> bool:
    """Whether ``comparison`` is ``true``, or ``unknown`` while it reads a value only a server supplies: its ``path``,
    or the ``ref`` of what it expects."""
    if comparison.get("status") == "true":
        return True
    expected = comparison.get("expected")
    read = (comparison.get("path"), expected.get("ref") if isinstance(expected, dict) else None)
    return comparison.get("status") == "unknown" and any(_names_a_server_value(path) for path in read)


def conditions_wait_only_for_a_server(observations: object) -> bool:
    """Whether ``observations``, an ``evaluation.observations`` the policy evaluator recorded, holds in ``predicates``
    at least one comparison whose ``clause`` is ``assert``, and each of them has the ``status`` ``true``, or
    ``unknown`` while its ``path`` or its ``expected.ref`` is a value only a server supplies. Observations that are
    missing, or that hold an entry of any other shape, give False.

    It reads each comparison on its own, so it is right for a condition that is one comparison or an ``all`` of them,
    the only forms the shipped assertions of the plan stage that need a server use. A ``not`` or an ``any`` would need
    the result of the whole condition."""
    predicates = observations.get("predicates") if isinstance(observations, dict) else None
    if not isinstance(predicates, list):
        return False
    if not all(isinstance(each, dict) and each.get("clause") in _CLAUSES for each in predicates):
        return False
    conditions = [each for each in predicates if each["clause"] == "assert"]
    return bool(conditions) and all(_waits_only_for_a_server(each) for each in conditions)


def value_only_a_server_supplies(
    evaluations: Iterable[Evaluated],
    *,
    opened_by: str,
    stage: Stage,
    assertion_id: str,
    assertion_source: str,
    policy_observations: Iterable[object],
    scanner_requirements: ScannerRequirements,
) -> bool:
    """Whether the check of one assertion about one subject stayed unknown because it needs a value only a server
    supplies (see the module docstring). ``evaluations`` are every evaluation the stage holds of the check,
    ``opened_by`` who opened the run, ``assertion_id`` and ``assertion_source`` the assertion and where it came from,
    ``policy_observations`` the ``evaluation.observations`` of each evaluation the policy evaluator (``opa``) made of
    the check, and ``scanner_requirements`` the groups of scanners the run requires."""
    given = list(evaluations)
    if opened_by != "local" or stage is not Stage.PLAN or not given:
        return False
    if assertion_source != STARTER_SOURCE or assertion_id not in _NEEDS_A_SERVER:
        return False
    observed = list(policy_observations)
    if not observed or not all(conditions_wait_only_for_a_server(each) for each in observed):
        return False
    if any(each.status in NO_DECISION_STATUSES for each in given):
        return False
    return combined_verdict(given, scanner_requirements=scanner_requirements).status == "unknown" and all(
        each.status_reason == _NOT_SUPPLIED for each in given if each.status == "unknown"
    )


def count_values_only_a_server_supplies(
    events: Iterable[AssuranceEvent], *, opened_by: str, stage: Stage, scanner_requirements: ScannerRequirements
) -> int:
    """How many checks among one ``stage``'s ``events`` ``value_only_a_server_supplies`` holds for: what the stage
    counts in its gap, which it lists only when there is at least one."""
    checks: dict[tuple[str, str | None], list[AssuranceEvent]] = {}
    for event in events:
        checks.setdefault((event.assertion.id, event.subject.key), []).append(event)
    return sum(
        value_only_a_server_supplies(
            [Evaluated(each.engine, each.evaluation.status, each.evaluation.status_reason) for each in check],
            opened_by=opened_by,
            stage=stage,
            assertion_id=assertion_id,
            assertion_source=STARTER_SOURCE,
            policy_observations=[each.evaluation.observations for each in check if each.engine == "opa"],
            scanner_requirements=scanner_requirements,
        )
        for (assertion_id, _), check in checks.items()
        if all(each.provenance.assertion_source == STARTER_SOURCE for each in check)
    )


def check_values_only_a_server_supplies(car: CAR) -> None:
    """Raise ``ValueError`` when a run the server opened, or a stage other than the plan stage, counts checks that
    need a value only a server supplies."""
    for stage, record in car.stages.items():
        applies = car.run.opened_by == "local" and stage is Stage.PLAN
        if not applies and count_of(record.coverage.gaps, VALUE_ONLY_A_SERVER_SUPPLIES):
            raise ValueError(
                f"only the plan stage of a run the tool opened counts checks as {VALUE_ONLY_A_SERVER_SUPPLIES}"
            )


def miscounted_values_only_a_server_supplies(car: CAR) -> list[tuple[str, str]]:
    """The plan stage's count of these checks when it is not the one its events give, as (where, what) pairs."""
    record = car.stages.get(Stage.PLAN)
    if record is None:
        return []
    expected = count_values_only_a_server_supplies(
        (event for event in car.events_if_listed if event.evaluation.stage is Stage.PLAN),
        opened_by=car.run.opened_by,
        stage=Stage.PLAN,
        scanner_requirements=stage_scanner_requirements(record),
    )
    if count_of(record.coverage.gaps, VALUE_ONLY_A_SERVER_SUPPLIES) == expected:
        return []
    return [
        (
            "stages.plan.coverage",
            f"counts the wrong number of checks as {VALUE_ONLY_A_SERVER_SUPPLIES}. It counts each check of an "
            "assertion Iltero ships that stayed unknown because it needs a value only a server supplies. It leaves out "
            "a check with an evaluation that was not made or ended in an error, and one with a comparison that is "
            "false, or that is unknown and does not read such a value",
        )
    ]
