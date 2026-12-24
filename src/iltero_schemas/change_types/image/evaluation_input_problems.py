"""Why the evaluation inputs of an image stage cannot be worked out.

Each reason has one fixed cause. Most are the record's: its files, its copies of what the server served, or its times
do not hold, so the record is refused (``RECORD_CAUSED_PROBLEMS``). The others are the server's own: it no longer holds
a reply it issued, or a file it accepted earlier (``SERVER_CAUSED_PROBLEMS``). Nothing a pipeline can cause is ever the
server's.
"""

from __future__ import annotations

from dataclasses import dataclass
from enum import StrEnum
from typing import Final

__all__ = [
    "EVALUATION_INPUT_DOES_NOT_HOLD",
    "EVALUATION_INPUT_PROBLEMS",
    "EvaluationInputProblem",
    "NotBuilt",
    "RECORD_CAUSED_PROBLEMS",
    "SERVER_CAUSED_PROBLEMS",
    "SERVER_COULD_NOT_EVALUATE",
    "most_telling",
]

EVALUATION_INPUT_DOES_NOT_HOLD: Final = "evaluation_input_does_not_hold"
SERVER_COULD_NOT_EVALUATE: Final = "server_could_not_evaluate"


class EvaluationInputProblem(StrEnum):
    """The reasons the inputs of a stage cannot be worked out; each is the text a caller reads."""

    served_part_differs_from_the_record = "served_part_differs_from_the_record"
    attestation_outcome_of_another_attestation = "attestation_outcome_of_another_attestation"
    image_index_not_given = "image_index_not_given"
    image_index_does_not_hold = "image_index_does_not_hold"
    scan_file_not_given = "scan_file_not_given"
    scan_file_does_not_hold = "scan_file_does_not_hold"
    evaluation_time_differs_from_its_stage = "evaluation_time_differs_from_its_stage"
    assertion_not_in_the_served_bundle = "assertion_not_in_the_served_bundle"
    reference_time_of_no_reply = "reference_time_of_no_reply"
    no_reply_was_served = "no_reply_was_served"
    cited_scan_file_never_accepted = "cited_scan_file_never_accepted"
    input_too_large = "input_too_large"
    input_not_valid = "input_not_valid"
    served_reply_not_held = "served_reply_not_held"
    cited_scan_file_no_longer_held = "cited_scan_file_no_longer_held"


SERVER_CAUSED_PROBLEMS: Final = (
    EvaluationInputProblem.served_reply_not_held,
    EvaluationInputProblem.cited_scan_file_no_longer_held,
)
RECORD_CAUSED_PROBLEMS: Final = tuple(
    problem for problem in EvaluationInputProblem if problem not in SERVER_CAUSED_PROBLEMS
)
EVALUATION_INPUT_PROBLEMS: Final = RECORD_CAUSED_PROBLEMS + SERVER_CAUSED_PROBLEMS


@dataclass(frozen=True)
class NotBuilt:
    """Why the inputs of a stage cannot be worked out, and where: ``reason`` is one of ``EVALUATION_INPUT_PROBLEMS``,
    ``where`` names the part of the record or the served reply it comes from, by its full path."""

    reason: EvaluationInputProblem
    where: str

    @property
    def outcome(self) -> str:
        """``server_could_not_evaluate`` for the server's own reasons, ``evaluation_input_does_not_hold`` for the
        record's."""
        return SERVER_COULD_NOT_EVALUATE if self.reason in SERVER_CAUSED_PROBLEMS else EVALUATION_INPUT_DOES_NOT_HOLD


def most_telling(problems: list[NotBuilt]) -> NotBuilt:
    """The one of ``problems`` (at least one) a caller is told: the first the record caused, and the first of the
    server's only when every problem is the server's, so a pipeline can never make the server answer for its mistake."""
    return next((problem for problem in problems if problem.reason in RECORD_CAUSED_PROBLEMS), problems[0])
