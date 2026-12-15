"""A runtime check's evaluations, read from the files its record lists, and what the files and the record say together.

``read_evaluations`` opens each file the body lists (``IacRuntimeCheck.evaluations.files``) among the files a reader
gives (``KeptFiles.evaluation_files``, by digest), one at a time, reads it as the one rule for a file of evaluations
says (``numbered_files.read_numbered_file``), checks the files together (``numbered_files.check_sequence``), and then
the files against the record:

* each evaluation is of a check the record has a row for, and the files give exactly the outcomes its row counts;
* each evaluation is about a resource a resolution of the record names, as that resolution gives it
  (``check_resolved_subjects``);
* the evaluations the record lists itself are the ones its files give first in the order of that list, and the number
  of resources that reached a result is the one the stage counts.

The evaluations are put back together as events with what their row and the record say once (``runtime_events``), for
the checks that compare them with the reading. A file that is not given gets a message that names it as not given, never
one about a digest that does not match; the problem's type is not yet passed on to the report. The checks that need the
file are skipped.
"""

from __future__ import annotations

from collections import Counter
from dataclasses import dataclass, field
from typing import TYPE_CHECKING

from pydantic import ValidationError

from iltero_schemas.models.common.assertion import Stage
from iltero_schemas.models.common.event import AssuranceEvent
from iltero_schemas.models.common.numbered_files import (
    FileProblem,
    FileSummary,
    ListedFile,
    check_sequence,
    listing_problems,
    read_numbered_file,
)
from iltero_schemas.models.common.verdicts import NO_DECISION_STATUSES
from iltero_schemas.models.iac.runtime_check_rows import checks_digest_of
from iltero_schemas.models.iac.runtime_evaluation_files import (
    EVALUATION_FILES,
    RuntimeEvaluation,
    evaluation_file_ref_id,
    evaluation_files_identity,
)
from iltero_schemas.models.iac.runtime_events import event_of
from iltero_schemas.models.iac.runtime_listed_evaluations import listed_evaluations
from iltero_schemas.models.iac.runtime_resolutions import check_resolved_subjects

if TYPE_CHECKING:
    from iltero_schemas.change_types.iac.runtime_check import IacRuntimeCheck
    from iltero_schemas.models.common.car import CAR
    from iltero_schemas.models.common.kept_files import KeptFiles

# Where the problems of the evaluations the files give are, before each one's place in the order of the files.
EVALUATION_PLACE = "evaluations"
FILES_WHERE = "change.evaluations.files"
CHECKS_WHERE = "change.evaluations.checks"
LISTED_WHERE = "change.evaluations.failed_or_undecided"
# What is listed for an evaluation of the files that is no evaluation of its check.
NOT_AN_EVALUATION_OF_ITS_CHECK = "is not an evaluation its check's row and the record can give"
NO_ROW_FOR_ITS_CHECK = "is an evaluation of a check the record has no row for"
ROW_HAS_NO_EVALUATION_IN_THE_FILES = "counts evaluations of its check, and the files hold none of them"
ROW_NOT_COUNTED_BY_THE_FILES = "does not count the evaluations the files give for the check, by status and reason"
LISTED_NOT_THE_FIRST = "does not list the evaluations of the files that come first in its order, as many as it may list"
SUBJECTS_NOT_COUNTED = "does not count the resources the files' evaluations reached a result for"


@dataclass(frozen=True)
class EvaluationsRead:
    """What reading a runtime check's evaluation files gave: the evaluations as events, in the order of the files, and
    the problems, as (where, what) pairs. A reading with problems gives no events."""

    events: list[AssuranceEvent] = field(default_factory=list)
    problems: list[tuple[str, str]] = field(default_factory=list)


def _identity(car: CAR, change: IacRuntimeCheck) -> dict[str, str]:
    return evaluation_files_identity(
        car.run.id,
        car.unit,
        car.stages[Stage.RUNTIME].redaction.input.digest,
        checks_digest_of(change.evaluations.checks),
    )


def listed_files(car: CAR, change: IacRuntimeCheck) -> list[ListedFile]:
    """What the record says of its evaluation files: each file's digest and count, and its size from the register (zero
    for a file the register does not hold, which the record's own checks refuse)."""
    sizes = {(ref.ref_id, ref.digest): ref.size_bytes for ref in car.evidence_refs}
    return [
        ListedFile(each.digest, each.count, sizes.get((evaluation_file_ref_id(number), each.digest), 0))
        for number, each in enumerate(change.evaluations.files, 1)
    ]


def _file_problems(problems: list[FileProblem]) -> list[tuple[str, str]]:
    return [
        (FILES_WHERE if each.place is None else f"{FILES_WHERE}.{each.place - 1}", each.message) for each in problems
    ]


def read_files(
    car: CAR, change: IacRuntimeCheck, files: KeptFiles
) -> tuple[list[RuntimeEvaluation], list[FileProblem]]:
    """The evaluations of the record's files in order, and the problems of the files: each read on its own and then
    together. No evaluation is given when a problem was found."""
    identity = _identity(car, change)
    listed = listed_files(car, change)
    # What the record lists is checked first, so no file is opened when its listed size or count is over a limit; a
    # consumer reads at most the size the register gives for a file, plus one byte to see that it is longer.
    refused = listing_problems(EVALUATION_FILES, listed, change.evaluations.count)
    if refused:
        return [], refused
    evaluations: list[RuntimeEvaluation] = []
    read: list[FileSummary | FileProblem] = []
    for place, each in enumerate(change.evaluations.files, 1):
        found = read_numbered_file(
            EVALUATION_FILES, identity, files.evaluation_files.get(each.digest), each.digest, place
        )
        if isinstance(found, FileProblem):
            read.append(found)
            continue
        read.append(found.summary)
        evaluations.extend(found.entries)
    problems = check_sequence(EVALUATION_FILES, listed, change.evaluations.count, read)
    return ([] if problems else evaluations), problems


def _counts_problems(change: IacRuntimeCheck, evaluations: list[RuntimeEvaluation]) -> list[tuple[str, str]]:
    """The checks of the record the files do not agree with: an evaluation of a check without a row, or a row whose
    outcomes are not what the files give."""
    rows = {row.assertion.id: row for row in change.evaluations.checks}
    found: Counter[tuple[str, str, str, bool]] = Counter()
    problems: list[tuple[str, str]] = []
    for evaluation in evaluations:
        if evaluation.assertion_id not in rows:
            problems.append((FILES_WHERE, NO_ROW_FOR_ITS_CHECK))
            continue
        found[
            (
                evaluation.assertion_id,
                evaluation.status,
                evaluation.status_reason or "",
                evaluation.subject.key is not None,
            )
        ] += 1
    for index, row in enumerate(change.evaluations.checks):
        counted = {
            (row.assertion.id, outcome.status, outcome.status_reason or "", outcome.about_a_resource): outcome.count
            for outcome in row.outcomes
        }
        given = {key: number for key, number in found.items() if key[0] == row.assertion.id}
        if not given:
            problems.append((f"{CHECKS_WHERE}.{index}", ROW_HAS_NO_EVALUATION_IN_THE_FILES))
        elif counted != given:
            problems.append((f"{CHECKS_WHERE}.{index}", ROW_NOT_COUNTED_BY_THE_FILES))
    return list(dict.fromkeys(problems))


def read_evaluations(car: CAR, change: IacRuntimeCheck, files: KeptFiles) -> EvaluationsRead:
    """The evaluations of ``car``, a runtime check's record, as events, read from ``files``; or the problems that keep
    them from being read (see the module docstring)."""
    evaluations, file_problems = read_files(car, change, files)
    if file_problems:
        return EvaluationsRead(problems=_file_problems(file_problems))
    problems = _counts_problems(change, evaluations)
    if problems:
        return EvaluationsRead(problems=problems)
    rows = {row.assertion.id: row for row in change.evaluations.checks}
    events: list[AssuranceEvent] = []
    for index, evaluation in enumerate(evaluations):
        try:
            events.append(event_of(evaluation, rows[evaluation.assertion_id], car, change))
        except ValidationError:
            problems.append((f"{EVALUATION_PLACE}.{index}", NOT_AN_EVALUATION_OF_ITS_CHECK))
    try:
        check_resolved_subjects(events, change.resolutions, resolves_nothing=car.run.opened_by == "local")
    except ValueError as refused:
        problems.append((EVALUATION_PLACE, str(refused)))
    stage = car.stages[Stage.RUNTIME]
    if listed_evaluations(evaluations) != change.evaluations.failed_or_undecided:
        problems.append((LISTED_WHERE, LISTED_NOT_THE_FIRST))
    reached = {
        event.subject.key
        for event in events
        if event.subject.key is not None and event.evaluation.status not in NO_DECISION_STATUSES
    }
    if len(reached) != stage.coverage.subjects_evaluated:
        problems.append((f"stages.{stage.stage.value}.coverage", SUBJECTS_NOT_COUNTED))
    return EvaluationsRead(problems=problems) if problems else EvaluationsRead(events=events)
