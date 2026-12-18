"""How the verified source a stage's evaluation inputs name differs from the CI job its run statement signs for that
stage, for ``differences.compare_record``.

The server serves a stage the verified source of the stage's own job, the job that asked for the stage's reply, and
signs that job as the stage's ``ci_job``. Every evaluation input of the stage that names a verified source names that
job: its CI system and instance, repository, run and attempt, commit and pipeline definitions. An input that is not
kept, or cannot be read, is compared with nothing here: the comparison says so, as a part not compared, and the
kept-input check (``models.common.kept_inputs``) finds what is wrong with the input.
"""

from __future__ import annotations

from collections.abc import Mapping
from typing import TYPE_CHECKING

from iltero_schemas.models.common.context import AssuranceContext
from iltero_schemas.models.common.kept_input_reader import read_kept_input
from iltero_schemas.models.common.server_held_parts import VerifiedSource
from iltero_schemas.statement.reasons import VERIFIED_SOURCE_DIFFERS

if TYPE_CHECKING:
    from iltero_schemas.models.common.car import CAR
    from iltero_schemas.models.common.run_statement import StageStatement

__all__ = ["verified_source_differences"]


def verified_source_differences(
    car: CAR, signed: StageStatement, inputs: Mapping[str, bytes]
) -> tuple[list[tuple[str, str]], bool]:
    """The difference, as a code of ``reasons`` and a sentence, when an evaluation input of the stage ``signed`` is
    about names a verified source other than the CI job the statement signs for it, and whether an input the
    evaluations name is not given or cannot be read, so the comparison could not be made on it (every input is
    checked, so that answer does not depend on the order of their digests); ``inputs`` are the
    record's kept evaluation inputs, by the digest each evaluation names its input by."""
    named = {
        event.provenance.input_digest
        for event in car.events_if_listed
        if event.evaluation.stage.value == signed.stage
        and event.provenance.input_digest is not None
        and event.provenance.scanner_checks is None
    }
    unread = False
    found: list[tuple[str, str]] = []
    for digest in sorted(named):
        context = read_kept_input(inputs.get(digest), digest)
        if not isinstance(context, AssuranceContext):
            unread = True
            continue
        if not isinstance(context.verified_source, VerifiedSource):
            continue
        if not found and any(
            getattr(context.verified_source, field) != getattr(signed.ci_job, field)
            for field in VerifiedSource.model_fields
        ):
            sentence = (
                f"the {signed.stage} stage's evaluation input names another CI job identity than the one the run "
                "statement signs for that stage"
            )
            found = [(VERIFIED_SOURCE_DIFFERS, sentence)]
    return found, unread
