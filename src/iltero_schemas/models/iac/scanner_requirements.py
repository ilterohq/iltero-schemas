"""Whether each group of scanners a run requires can lead to a pass: the rule a server and a tool apply to the groups a
policy or a project's settings name.

A group (``ScannerRequirement``) is met for a check when one of its members whose checks are mapped to the assertion
read the input. For an assertion only scanners decide (one with no condition of its own, ``assert: null``), a member
that names resources only when they fail (``scanner_verdicts.REPORTS_ONLY_FAILURES``) never gives a pass, so a group
whose every member mapped to that assertion is such a tool can never give it a pass: at best, no failure is found and
the check stays not evaluated. A group none of whose members is mapped to any assertion places no requirement at all,
which is never what a policy means.

Both problems are reasons to refuse a policy or settings that use the mapping: a group mapped to nothing
(``MAPS_NOTHING``), and a group that can never give some assertion a pass, which is refused for that assertion. A record
is never refused for either: a record of such a group shows that check as failed when one of the group's scanners
reports a failure, and never as passed unless another scanner passes it.
"""

from __future__ import annotations

from collections.abc import Iterable, Sequence

from iltero_schemas.models.common.assertion import TechnicalAssertion
from iltero_schemas.models.common.scanners import ScannerRequirement
from iltero_schemas.models.iac.scanner_check_mapping import ScannerCheckMapping
from iltero_schemas.models.iac.scanner_verdicts import REPORTS_ONLY_FAILURES

__all__ = ["MAPS_NOTHING", "scanner_requirement_problems"]

MAPS_NOTHING = "names no scanner whose checks are mapped to any assertion of the run, so it requires nothing"


def scanner_requirement_problems(
    requirements: Sequence[ScannerRequirement],
    assertions: Iterable[TechnicalAssertion],
    mappings: Iterable[ScannerCheckMapping],
) -> list[tuple[str, str]]:
    """Every group of ``requirements`` that requires nothing or can never give a pass, as (where, what) pairs, given
    the run's ``assertions`` and the scanner check ``mappings`` it applies: one for each assertion only scanners
    decide whose every mapped member reports only failures, at each stage, and one for a group mapped to no assertion
    of the run."""
    assertions = list(assertions)
    in_run = {assertion.metadata.id for assertion in assertions}
    scanner_only = {assertion.metadata.id for assertion in assertions if assertion.spec.observed_by_scanners}
    mapped: dict[tuple[str, str], set[str]] = {}
    for mapping in mappings:
        for entry in mapping.spec.assertion_mappings:
            if entry.assertion.id not in in_run:
                continue
            for checks in entry.scanner_checks:
                mapped.setdefault((entry.assertion.id, checks.stage.value), set()).add(checks.tool)
    problems: list[tuple[str, str]] = []
    for index, requirement in enumerate(requirements):
        where = f"scanner_requirements.{index}"
        group = set(requirement.any_of)
        if not any(group & tools for tools in mapped.values()):
            problems.append((where, MAPS_NOTHING))
            continue
        for (assertion_id, stage), tools in sorted(mapped.items()):
            members = group & tools
            if assertion_id in scanner_only and members and members <= REPORTS_ONLY_FAILURES:
                problems.append(
                    (
                        where,
                        f"can never give {assertion_id} a pass at the {stage} stage: every scanner of the "
                        "group that is mapped to it names resources only when they fail",
                    )
                )
    return problems
