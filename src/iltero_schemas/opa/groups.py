"""How the inputs of one assertion are cut into groups, one evaluator process for each group.

A failure of the evaluator process is the answer to every input it was given, unless the group is run again as below. So
the program that writes a record of a run the server opened, and the server that decides its results again, cut the
inputs the same way: ``evaluation_groups`` is the one place that says how. A run the tool opened may use other limits,
and then other groups.

One input can make the policy fail or print too much, and its whole group then has no answer. Such a group is run again
with one process for each input, so only that input keeps the failure (``needs_a_process_for_each_input``).
"""

from __future__ import annotations

from collections.abc import Sequence

from iltero_schemas.opa.limits import EVALUATIONS_PER_PROCESS, INPUT_BYTES_PER_PROCESS
from iltero_schemas.opa.output import EvaluatorFailure, PolicyAnswer

__all__ = [
    "FAILURES_ONE_INPUT_CAN_CAUSE",
    "INPUT_LARGER_THAN_A_GROUP",
    "evaluation_groups",
    "needs_a_process_for_each_input",
]

# The failures of a whole group that one of its inputs can cause, whichever machine runs it.
FAILURES_ONE_INPUT_CAN_CAUSE = frozenset({"policy_evaluation_error", "output_overflow"})

INPUT_LARGER_THAN_A_GROUP = (
    f"an evaluation input is larger than one evaluator process is given ({INPUT_BYTES_PER_PROCESS} bytes)"
)


def evaluation_groups(input_sizes: Sequence[int]) -> list[range]:
    """The groups of an assertion's inputs, in order, as positions in ``input_sizes``, which holds the size in bytes of
    each input's canonical JSON. A group takes the next input while it then holds at most ``EVALUATIONS_PER_PROCESS``
    inputs of at most ``INPUT_BYTES_PER_PROCESS`` bytes together; otherwise that input starts the next group. Raises
    ``ValueError`` for an input larger than a group may be. An evaluation that names other limits (``EvaluationLimits``)
    ran in other groups."""
    groups: list[range] = []
    start = held = 0
    for position, size in enumerate(input_sizes):
        if size > INPUT_BYTES_PER_PROCESS:
            raise ValueError(INPUT_LARGER_THAN_A_GROUP)
        if position - start == EVALUATIONS_PER_PROCESS or held + size > INPUT_BYTES_PER_PROCESS:
            groups.append(range(start, position))
            start, held = position, 0
        held += size
    if input_sizes:
        groups.append(range(start, len(input_sizes)))
    return groups


def needs_a_process_for_each_input(outcomes: Sequence[PolicyAnswer | EvaluatorFailure]) -> bool:
    """Whether a group is run again with one process for each of its inputs, given the ``outcomes`` of its one process:
    it holds more than one input, and every outcome is a failure one input can cause for all of them. The outcomes of
    those processes then take the place of the group's, each named by the same rules and never run again for this
    reason. So one input that makes the policy fail does not hide what the policy says of the others. Each input's
    outcome is that of its own process, a timeout or a crash included. A server that runs out of its total budget before
    they have all run refuses the record (``limits``); no program gives the group's first failure as the answer."""
    return len(outcomes) > 1 and all(
        isinstance(outcome, EvaluatorFailure) and outcome.reason in FAILURES_ONE_INPUT_CAN_CAUSE for outcome in outcomes
    )
