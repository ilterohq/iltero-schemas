"""A runtime check's evaluations, read from the files its record lists, and what the files and the record say together.

``check_evaluations`` takes each file the body lists (``IacRuntimeCheck.evaluations.files``) from the files a reader
gives (``KeptFiles.evaluation_files``, by digest) when it reaches it and never before, reads it as the one rule for a
file of evaluations says (``numbered_files.read_numbered_file``: the digest is checked before anything is parsed), and
lets go of it before it takes the next, so no two files are held at once and each is read once. It checks the files
together (``numbered_files.check_sequence``), and then the files against the record:

* each evaluation is of a check the record has a row for, and the files give exactly the outcomes its row counts;
* each evaluation is about a resource a resolution of the record names, as that resolution gives it
  (``resolved_evaluation_check``), the resolutions being those its resolution files give (``ResolutionsRead``, given to
  ``check_evaluations``); when they are not all given, this is not checked;
* the evaluations the record lists itself are the ones its files give first in the order of that list, and the number
  of resources that reached a result is the one the stage counts.

Each evaluation is put back together as an event with what its row and the record say once (``runtime_events``) and
given to an ``EvaluationObserver``, the check that compares evaluations with the reading, which keeps what it needs of
it. What is kept besides is counts, the resources that reached a result (no more than one beyond the count the stage
gives) and the evaluations the record lists, and what
each check of the observer keeps, which is a few hundred bytes for each resource and never an evaluation. Nothing is
reported as a result before the last file has been read. A file that is not given gets a message that names it as not
given (``numbered_files.FileNotGiven``), never one about a digest that does not match; when it is the only kind of
problem the files have, the problems the files given prove are still listed (``EvaluationsChecked``), and the checks
that need every file are skipped. What a reader gives for each file is in ``kept_files.KeptFiles``.
"""

from __future__ import annotations

from collections import Counter
from dataclasses import dataclass
from typing import TYPE_CHECKING, Literal, Protocol

from iltero_schemas.models.common.assertion import Stage
from iltero_schemas.models.common.event import AssuranceEvent
from iltero_schemas.models.common.numbered_files import (
    FileProblem,
    FileSummary,
    ListedFile,
    check_sequence,
    listing_problems,
    problem_pairs,
    read_numbered_file,
)
from iltero_schemas.models.common.verdicts import NO_DECISION_STATUSES
from iltero_schemas.models.iac.runtime_check_rows import RuntimeCheckRow, checks_digest_of
from iltero_schemas.models.iac.runtime_evaluation_files import (
    EVALUATION_FILES,
    RuntimeEvaluation,
    evaluation_file_ref_id,
    evaluation_files_identity,
)
from iltero_schemas.models.iac.runtime_events import EventsOfEvaluations
from iltero_schemas.models.iac.runtime_listed_evaluations import ListedEvaluationsSoFar
from iltero_schemas.models.iac.runtime_resolution_reading import ResolutionsRead
from iltero_schemas.models.iac.runtime_resolutions import resolved_evaluation_check

if TYPE_CHECKING:
    from iltero_schemas.change_types.iac.runtime_check import IacRuntimeCheck
    from iltero_schemas.models.common.car import CAR
    from iltero_schemas.models.common.kept_files import KeptFiles

__all__ = [
    "BothObservers",
    "CHECKS_WHERE",
    "EVALUATION_PLACE",
    "EvaluationObserver",
    "EvaluationsChecked",
    "FILES_WHERE",
    "IgnoreEvaluations",
    "LISTED_NOT_THE_FIRST",
    "LISTED_WHERE",
    "NOT_AN_EVALUATION_OF_ITS_CHECK",
    "NO_ROW_FOR_ITS_CHECK",
    "ROW_HAS_NO_EVALUATION_IN_THE_FILES",
    "ROW_NOT_COUNTED_BY_THE_FILES",
    "SUBJECTS_NOT_COUNTED",
    "check_evaluations",
    "listed_files",
]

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


class EvaluationObserver(Protocol):
    """What compares the evaluations of the files with the reading: each evaluation, as an event and with its place in
    the order of all the files, counted from 0, is given to it once, in that order."""

    def see(self, index: int, event: AssuranceEvent) -> None:
        """Take the evaluation at place ``index`` into account."""
        ...


class IgnoreEvaluations:
    """The observer of a reader that wants only the problems of the files and of what they say with the record."""

    def see(self, index: int, event: AssuranceEvent) -> None:
        """Take no notice of the evaluation."""


class BothObservers:
    """The observer that gives each evaluation to ``first`` and then to ``second``."""

    def __init__(self, first: EvaluationObserver, second: EvaluationObserver) -> None:
        self._first = first
        self._second = second

    def see(self, index: int, event: AssuranceEvent) -> None:
        """Give the evaluation at place ``index`` to both."""
        self._first.see(index, event)
        self._second.see(index, event)


@dataclass(frozen=True)
class EvaluationsChecked:
    """What checking a runtime check's evaluation files gave: the problems, as (where, what) pairs, and how far the
    files could be read. ``files_read`` is ``complete`` when every file was read, so the problems are all there are;
    ``some_not_given`` when the only problems of the files are files the record lists that are not given, so the
    problems are only those the files that were given prove and the observer has not seen every evaluation; and
    ``refused`` when a file or the listing is refused for another reason, so nothing the files say is taken. The
    message of a file not given is a ``numbered_files.FileNotGiven``."""

    problems: list[tuple[str, str]]
    files_read: Literal["complete", "some_not_given", "refused"]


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


def _file_problems(problems: list[FileProblem], listed: list[ListedFile]) -> list[tuple[str, str]]:
    """The problems of the files as (where, what) pairs; a file not given is given as a ``FileNotGiven``."""
    return problem_pairs(problems, listed, FILES_WHERE, evaluation_file_ref_id)


class _EvaluationTally:
    """What reading the evaluations one at a time keeps: the count of each outcome of each check, the places of the
    evaluations that are not their check's, the first resource no resolution names, the resources that reached a
    result, and the evaluations the record lists. It never keeps an evaluation."""

    def __init__(
        self, car: CAR, change: IacRuntimeCheck, observer: EvaluationObserver, resolutions: ResolutionsRead
    ) -> None:
        self._car = car
        self._change = change
        self._observer = observer
        # An event is put together only for an observer that looks at it.
        self._wants_events = not isinstance(observer, IgnoreEvaluations)
        self._events = EventsOfEvaluations(car, change)
        self._rows = {row.assertion.id: row for row in change.evaluations.checks}
        # The resolutions are known only when every resolution file was given and holds.
        self._resolved = (
            resolved_evaluation_check(resolutions.resources, resolves_nothing=car.run.opened_by == "local")
            if resolutions.files_read == "complete"
            else None
        )
        self.counted: Counter[tuple[str, str, str, bool]] = Counter()
        self.no_row = False
        self.not_an_evaluation: list[int] = []
        self.unresolved: str | None = None
        # The resources that reached a result are kept only up to one more than the stage counts: a larger set could
        # only say the same, that there are more than it counts.
        self._reached_limit = car.stages[Stage.RUNTIME].coverage.subjects_evaluated
        self.reached: set[str] = set()
        self.listed = ListedEvaluationsSoFar()
        self.index = 0

    def skip(self, count: int) -> None:
        """Let the next ``count`` places go by, for a file that could not be read, so the evaluations after it are named
        by their place in the order of all the files."""
        self.index += count

    def see(self, evaluation: RuntimeEvaluation) -> None:
        """Take the evaluation that comes next into account."""
        index = self.index
        self.index += 1
        self.listed.see(evaluation)
        row = self._rows.get(evaluation.assertion_id)
        if row is None:
            self.no_row = True
            return
        self.counted[
            (
                evaluation.assertion_id,
                evaluation.status,
                evaluation.status_reason or "",
                evaluation.subject.key is not None,
            )
        ] += 1
        if not self._events.is_an_event(evaluation, row):
            self.not_an_evaluation.append(index)
            return
        if self.unresolved is None and self._resolved is not None:
            try:
                self._resolved(evaluation)
            except ValueError as refused:
                self.unresolved = str(refused)
        if (
            evaluation.subject.key is not None
            and evaluation.status not in NO_DECISION_STATUSES
            and len(self.reached) <= self._reached_limit
        ):
            self.reached.add(evaluation.subject.key)
        if self._wants_events:
            self._observer.see(index, self._events.event_of(evaluation, row))

    def definite_problems(self) -> list[tuple[str, str]]:
        """What the evaluations seen so far say that no evaluation not yet seen can change, because more evaluations
        only add to the counts: an evaluation of a check without a row, a row that counts fewer evaluations of an
        outcome than are seen or none, an evaluation that is not its check's, one about a resource no resolution names,
        a listed evaluation that is not the start of the order, and more resources that reached a result than the stage
        counts."""
        no_row = [(FILES_WHERE, NO_ROW_FOR_ITS_CHECK)] if self.no_row else []
        exceeded = [
            (f"{CHECKS_WHERE}.{index}", ROW_NOT_COUNTED_BY_THE_FILES)
            for index, row in enumerate(self._change.evaluations.checks)
            if any(number > self._counted_by(row).get(key, 0) for key, number in self._given_for(row).items())
        ]
        stage = self._car.stages[Stage.RUNTIME]
        listed = (
            [(LISTED_WHERE, LISTED_NOT_THE_FIRST)]
            if self.listed.left_out_before(self._change.evaluations.failed_or_undecided)
            else []
        )
        subjects = (
            [(f"stages.{stage.stage.value}.coverage", SUBJECTS_NOT_COUNTED)]
            if len(self.reached) > stage.coverage.subjects_evaluated
            else []
        )
        return [*no_row, *exceeded, *self._of_evaluations(), *listed, *subjects]

    @staticmethod
    def _counted_by(row: RuntimeCheckRow) -> dict[tuple[str, str, str, bool], int]:
        return {
            (row.assertion.id, outcome.status, outcome.status_reason or "", outcome.about_a_resource): outcome.count
            for outcome in row.outcomes
        }

    def _given_for(self, row: RuntimeCheckRow) -> dict[tuple[str, str, str, bool], int]:
        return {key: number for key, number in self.counted.items() if key[0] == row.assertion.id}

    def _of_evaluations(self) -> list[tuple[str, str]]:
        problems = [(f"{EVALUATION_PLACE}.{index}", NOT_AN_EVALUATION_OF_ITS_CHECK) for index in self.not_an_evaluation]
        if self.unresolved is not None:
            problems.append((EVALUATION_PLACE, self.unresolved))
        return problems

    def counts_problems(self) -> list[tuple[str, str]]:
        """The checks of the record the files do not agree with: an evaluation of a check without a row, or a row whose
        outcomes are not what the files give."""
        problems: list[tuple[str, str]] = [(FILES_WHERE, NO_ROW_FOR_ITS_CHECK)] if self.no_row else []
        for index, row in enumerate(self._change.evaluations.checks):
            counted = self._counted_by(row)
            given = self._given_for(row)
            if not given:
                problems.append((f"{CHECKS_WHERE}.{index}", ROW_HAS_NO_EVALUATION_IN_THE_FILES))
            elif counted != given:
                problems.append((f"{CHECKS_WHERE}.{index}", ROW_NOT_COUNTED_BY_THE_FILES))
        return list(dict.fromkeys(problems))

    def record_problems(self) -> list[tuple[str, str]]:
        """What the evaluations say that the record does not: an evaluation that is not its check's, one about a
        resource no resolution names, the evaluations the record lists, and the resources that reached a result."""
        problems = self._of_evaluations()
        stage = self._car.stages[Stage.RUNTIME]
        if self.listed.evaluations() != self._change.evaluations.failed_or_undecided:
            problems.append((LISTED_WHERE, LISTED_NOT_THE_FIRST))
        if len(self.reached) != stage.coverage.subjects_evaluated:
            problems.append((f"stages.{stage.stage.value}.coverage", SUBJECTS_NOT_COUNTED))
        return problems


def _read_one(
    files: KeptFiles, identity: dict[str, str], place: int, listed: ListedFile, reading: _EvaluationTally
) -> FileSummary | FileProblem:
    """Read the file at ``place``: take it from ``files``, check and parse it, give its evaluations to ``reading``, and
    let go of it. Only its summary is kept."""
    found = read_numbered_file(
        EVALUATION_FILES, identity, files.evaluation_files.get(listed.digest), listed.digest, place
    )
    if isinstance(found, FileProblem):
        reading.skip(listed.count)
        return found
    for evaluation in found.entries:
        reading.see(evaluation)
    return found.summary


def check_evaluations(
    car: CAR, change: IacRuntimeCheck, files: KeptFiles, observer: EvaluationObserver, resolutions: ResolutionsRead
) -> EvaluationsChecked:
    """The problems of a runtime check's evaluation files and of what they say with the record, as (where, what) pairs:
    empty exactly when the files and the record agree and every file was given (see the module docstring). Each
    evaluation is given to ``observer``, once, as the file that holds it is read; ``observer`` keeps what it needs, and
    its own problems are complete only when the result's ``files_read`` is ``complete`` and it has no problem.
    ``resolutions`` is what reading the record's resolution files gave; the resources the evaluations are about are
    checked against it only when it is ``complete``, and its own problems are not part of the result."""
    identity = _identity(car, change)
    listed = listed_files(car, change)
    # What the record lists is checked first, so no file is opened when its listed size or count is over a limit; a
    # consumer gives at most the size the register gives for a file, plus one byte to see that it is longer.
    refused = listing_problems(EVALUATION_FILES, listed, change.evaluations.count)
    if refused:
        return EvaluationsChecked(_file_problems(refused, listed), "refused")
    reading = _EvaluationTally(car, change, observer, resolutions)
    read = [_read_one(files, identity, place, each, reading) for place, each in enumerate(listed, 1)]
    problems = check_sequence(EVALUATION_FILES, listed, change.evaluations.count, read)
    if problems:
        found = _file_problems(problems, listed)
        if all(each.type == "absent" for each in problems):
            return EvaluationsChecked([*found, *reading.definite_problems()], "some_not_given")
        return EvaluationsChecked(found, "refused")
    return EvaluationsChecked(reading.counts_problems() or reading.record_problems(), "complete")
