"""The limits an evaluation of the Open Policy Agent (OPA) runs under, and the budget the server allows itself.

The program that runs an assertion and the server that decides the same result again use the same limits, so a record of
a run the server opened is not refused for a limit one side chose. A record names the limits it ran under
(``models.common.event.EvaluationLimits``); a record of a run the server opened names these.

The evaluator is given its inputs in groups of at most ``EVALUATIONS_PER_PROCESS`` inputs and
``INPUT_BYTES_PER_PROCESS`` bytes (``groups.evaluation_groups``). Its output is capped at
``process_output_limit_bytes``, the honest sum of what answers within the contract can take, so an honest run never hits
it. The server decides again with a larger budget, ``SERVER_EVALUATOR_TIMEOUT_SECONDS`` and
``SERVER_EVALUATOR_MEMORY_BYTES``: another machine or platform is slower or uses more memory, and an evaluation the
program finished within its limits must not be refused for that alone. Any overrun of the server's budget (the time or
memory of one process, or the time or input size in total for a record or a run) refuses the record with
``policy_evaluation_exceeded_the_server_budget``, never ``server_could_not_evaluate``. The server
refuses it with the same reason when its evaluator starts and fails each time it is tried, whatever the record states:
an input of the record can cause that. ``server_could_not_evaluate`` is for a fault outside the evaluation, such as an
evaluator that could not be started.
"""

from __future__ import annotations

from typing import Final

from iltero_schemas.compiler.limits import OBSERVATIONS_MAX_BYTES, REASON_MAX_BYTES

__all__ = [
    "ANSWER_BUDGET_BYTES",
    "EVALUATIONS_PER_PROCESS",
    "EVALUATOR_MEMORY_BYTES",
    "EVALUATOR_MEMORY_MIN_BYTES",
    "EVALUATOR_TIMEOUT_MIN_SECONDS",
    "EVALUATOR_TIMEOUT_SECONDS",
    "INPUT_BYTES_PER_PROCESS",
    "NO_MEMORY_LIMIT_KIND",
    "PROCESS_OUTPUT_OVERHEAD_BYTES",
    "SERVER_EVALUATOR_MEMORY_BYTES",
    "SERVER_EVALUATOR_TIMEOUT_SECONDS",
    "process_output_limit_bytes",
]

# The evaluator's limits for one process: generous for a full group of inputs, small enough to fail a runaway policy.
EVALUATOR_TIMEOUT_SECONDS: Final = 60.0
EVALUATOR_MEMORY_BYTES: Final = 512 * 1024 * 1024
# What a program may ask of the evaluator: the evaluator needs about 100 MiB to start, and its timeout is a whole number
# of milliseconds. The longest timeout is ``models.common.event.MAX_TIMEOUT_SECONDS``. The minimum memory also bounds an
# enforced memory limit a record of a run the server opened names (``models.common.provenance``).
EVALUATOR_TIMEOUT_MIN_SECONDS: Final = 0.001
EVALUATOR_MEMORY_MIN_BYTES: Final = 128 * 1024 * 1024
# How many inputs one evaluator process is given. A failure of the process is the answer to every input it was given,
# unless each is run again alone (``groups.needs_a_process_for_each_input``), so the program that runs the evaluator and
# the server cut the inputs of an assertion the same way (``groups.evaluation_groups``).
EVALUATIONS_PER_PROCESS: Final = 64
# How many bytes of canonical JSON the inputs of one process take together: the size of the largest input
# (``models.common.context.MAX_INPUT_BYTES``), so any input fits in a group.
INPUT_BYTES_PER_PROCESS: Final = 16 * 1024 * 1024
# What one answer within the contract takes, written with indentation: under twice its canonical size.
ANSWER_BUDGET_BYTES: Final = 2 * (OBSERVATIONS_MAX_BYTES + REASON_MAX_BYTES + 1024)
# What a process prints beside its answers.
PROCESS_OUTPUT_OVERHEAD_BYTES: Final = 64 * 1024
# The kind of memory limit a record names when the platform enforces none.
NO_MEMORY_LIMIT_KIND: Final = "none"
# The server's own budget: room for a slower machine, so an evaluation the program finished within its limit is not
# refused for time alone, and room for another platform's memory use.
SERVER_EVALUATOR_TIMEOUT_SECONDS: Final = 4 * EVALUATOR_TIMEOUT_SECONDS
SERVER_EVALUATOR_MEMORY_BYTES: Final = 2 * EVALUATOR_MEMORY_BYTES


def process_output_limit_bytes(inputs: int) -> int:
    """The most an evaluator process may print when it is given ``inputs`` inputs."""
    return PROCESS_OUTPUT_OVERHEAD_BYTES + inputs * ANSWER_BUDGET_BYTES
