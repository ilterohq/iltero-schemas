"""The evaluations a runtime check's record lists itself, ``failed_or_undecided``: the ones that did not pass.

A person who reads only the record sees what failed and what could not be decided without opening a file. The record
lists, in order, the evaluations that failed, then those that gave an error, were unknown or were not evaluated (those
that passed or did not apply are counted in the check rows, and are in the files). The list is the longest start of
that order that stays within ``LISTED_EVALUATIONS_MAX_COUNT`` evaluations and ``LISTED_EVALUATIONS_MAX_BYTES`` bytes,
measured in canonical JSON, so two writers list the same evaluations. The rows say how many there are in all.
"""

from __future__ import annotations

import heapq
from collections import Counter
from collections.abc import Iterable, Sequence
from typing import Final

from iltero_schemas.canonical.common.encoding import canonical_bytes
from iltero_schemas.models.iac.runtime_check_rows import RuntimeCheckRow
from iltero_schemas.models.iac.runtime_evaluation_files import (
    EVALUATION_FILES,
    LISTED_EVALUATIONS_MAX_BYTES,
    LISTED_EVALUATIONS_MAX_COUNT,
    RuntimeEvaluation,
)

__all__ = [
    "LISTED_STATUS_ORDER",
    "ListedEvaluationsSoFar",
    "ListedKey",
    "failed_or_undecided_count",
    "listed_evaluations",
    "listed_key",
    "listed_problems",
]

# The statuses of the evaluations the record lists, in the order it lists them: what failed first, then what could
# not be decided. An evaluation that passed or did not apply is not listed.
LISTED_STATUS_ORDER: Final = ("fail", "error", "unknown", "not_evaluated")
ListedKey = tuple[int, str, str]


def listed_key(evaluation: RuntimeEvaluation) -> ListedKey:
    """Where an evaluation that did not pass comes in the list: by status in ``LISTED_STATUS_ORDER``, then by the order
    of the files."""
    assertion_id, subject_key = evaluation.order_key
    return (LISTED_STATUS_ORDER.index(evaluation.status), assertion_id, subject_key)


def _entry_length(evaluation: RuntimeEvaluation) -> int:
    """The canonical bytes of one evaluation."""
    return len(canonical_bytes(EVALUATION_FILES.dump(evaluation)))


def _written(evaluations: Sequence[RuntimeEvaluation]) -> int:
    """The canonical bytes of a list of ``evaluations``: the brackets, each entry and a comma between entries."""
    return 2 + sum(_entry_length(evaluation) for evaluation in evaluations) + max(len(evaluations) - 1, 0)


def listed_evaluations(evaluations: Iterable[RuntimeEvaluation]) -> list[RuntimeEvaluation]:
    """The evaluations a record lists for ``evaluations``, all those of its files: the longest start of the order of
    ``listed_key`` that fits the count and the bytes a list may have. It keeps no more than the count the list may
    have at a time."""
    so_far = ListedEvaluationsSoFar()
    for evaluation in evaluations:
        so_far.see(evaluation)
    return so_far.evaluations()


def _fitting(candidates: Iterable[RuntimeEvaluation]) -> list[RuntimeEvaluation]:
    """The longest start of ``candidates``, in the order they are given, that fits the bytes a list may have."""
    listed: list[RuntimeEvaluation] = []
    size = 2
    for evaluation in candidates:
        size += _entry_length(evaluation) + (1 if listed else 0)
        if size > LISTED_EVALUATIONS_MAX_BYTES:
            break
        listed.append(evaluation)
    return listed


class ListedEvaluationsSoFar:
    """The evaluations a record lists, worked out from evaluations given one at a time, in any order: it holds at most
    twice the count a list may have, whatever number it is given."""

    def __init__(self) -> None:
        self._candidates: list[RuntimeEvaluation] = []

    def see(self, evaluation: RuntimeEvaluation) -> None:
        """Take ``evaluation`` into account."""
        if evaluation.status not in LISTED_STATUS_ORDER:
            return
        self._candidates.append(evaluation)
        if len(self._candidates) >= 2 * LISTED_EVALUATIONS_MAX_COUNT:
            self._candidates = heapq.nsmallest(LISTED_EVALUATIONS_MAX_COUNT, self._candidates, key=listed_key)

    def left_out_before(self, listed: Sequence[RuntimeEvaluation]) -> bool:
        """Whether an evaluation seen so far sorts before the last of ``listed`` and is not in it: more evaluations
        can only add to what is seen, so ``listed`` is then not the start of the order, whatever is seen later."""
        if not listed:
            return False
        bound = listed_key(listed[-1])
        listed_keys = {listed_key(each) for each in listed}
        return any(key < bound and key not in listed_keys for key in map(listed_key, self._candidates))

    def evaluations(self) -> list[RuntimeEvaluation]:
        """What ``listed_evaluations`` gives for every evaluation seen."""
        return _fitting(heapq.nsmallest(LISTED_EVALUATIONS_MAX_COUNT, self._candidates, key=listed_key))


def failed_or_undecided_count(rows: Sequence[RuntimeCheckRow], status: str) -> int:
    """How many evaluations the check ``rows`` count with ``status``."""
    return sum(outcome.count for row in rows for outcome in row.outcomes if outcome.status == status)


def listed_problems(listed: Sequence[RuntimeEvaluation], rows: Sequence[RuntimeCheckRow]) -> list[str]:
    """What is wrong with the evaluations a record lists, from the record alone: more bytes than a list may hold, not
    in the order of ``listed_key`` or an evaluation twice, an evaluation that passed or did not apply, more evaluations
    of a check, status, reason and kind (about a resource or not) than its row counts, a list that is empty while a
    row counts an evaluation that did not pass, and a list that skips an evaluation of a status while holding one of
    a later status."""
    problems: list[str] = []
    if _written(listed) > LISTED_EVALUATIONS_MAX_BYTES:
        problems.append(f"the record lists at most {LISTED_EVALUATIONS_MAX_BYTES} bytes of evaluations")
    keys = [listed_key(each) for each in listed] if all(each.status in LISTED_STATUS_ORDER for each in listed) else []
    if len(keys) != len(listed):
        problems.append("the record lists only evaluations that failed or could not be decided")
        return problems
    if any(earlier >= later for earlier, later in zip(keys, keys[1:], strict=False)):
        problems.append(
            "the evaluations the record lists are in strictly increasing order of status, check and subject"
        )
    by_id = {row.assertion.id: row for row in rows}
    held: Counter[tuple[str, str, str | None, bool]] = Counter(
        (each.assertion_id, each.status, each.status_reason, each.subject.key is not None) for each in listed
    )
    counted: dict[tuple[str, str, str | None, bool], int] = {
        (row.assertion.id, outcome.status, outcome.status_reason, outcome.about_a_resource): outcome.count
        for row in by_id.values()
        for outcome in row.outcomes
    }
    if any(number > counted.get(key, 0) for key, number in held.items()):
        problems.append("an evaluation the record lists is one of the evaluations its check's row counts")
    if not listed and any(failed_or_undecided_count(rows, status) for status in LISTED_STATUS_ORDER):
        problems.append("the record lists the first evaluation that did not pass when there is one")
    full = True
    for status in LISTED_STATUS_ORDER:
        in_the_list = sum(each.status == status for each in listed)
        if in_the_list and not full:
            problems.append("the record lists an evaluation only when it lists every one that comes before it")
            break
        full = full and in_the_list == failed_or_undecided_count(rows, status)
    return problems
