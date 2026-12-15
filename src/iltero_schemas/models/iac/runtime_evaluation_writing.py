"""A runtime check's evaluations written as the files and the body a record lists them in.

``write_evaluations`` is the one way two writers cut the same evaluations into the same files: it works out the check
rows, binds each file to them and to the reading, puts the evaluations in the order of the files, cuts them where the
rule for numbered files cuts them (``numbered_files.split_into_files``), and lists the ones that did not pass first.
"""

from __future__ import annotations

from collections.abc import Iterable
from dataclasses import dataclass
from typing import TYPE_CHECKING

from iltero_schemas.models.common.assertion import Stage
from iltero_schemas.models.common.change_type import IAC_RUNTIME_CHECK_ACTIVITY
from iltero_schemas.models.common.checked_content import CheckedDeployedResources
from iltero_schemas.models.common.event import AssuranceEvent, Executor
from iltero_schemas.models.common.fields import Digest
from iltero_schemas.models.common.numbered_files import NumberedFilesWriterFaultError, split_into_files
from iltero_schemas.models.iac.runtime_check_rows import (
    ListedEvaluationFile,
    RuntimeCheckEvaluations,
    checks_digest_of,
)
from iltero_schemas.models.iac.runtime_evaluation_files import (
    EVALUATION_FILES,
    evaluation_files_identity,
    short_evaluation_of,
)
from iltero_schemas.models.iac.runtime_events import rows_of
from iltero_schemas.models.iac.runtime_listed_evaluations import listed_evaluations

if TYPE_CHECKING:
    from iltero_schemas.models.common.car import CAR


@dataclass(frozen=True)
class WrittenEvaluations:
    """What ``write_evaluations`` gives: the body's part for the evaluations, and the bytes of each file in order (the
    first is file 1)."""

    body: RuntimeCheckEvaluations
    files: list[bytes]


@dataclass(frozen=True)
class RecordFacts:
    """What a runtime check's record says once and every one of its evaluations must agree with: the run and unit, the
    reading, who ran the evaluations, the time they were made, the commit of the source and the digests of the applied
    identities documents they were resolved against (sorted)."""

    run: str
    unit: str
    reading_digest: Digest
    executor: Executor
    observed_at: str
    source_commit: str
    identities_digests: list[str]


def record_facts(car: CAR) -> RecordFacts:
    """What the runtime check record ``car`` says once, for ``write_evaluations``."""
    change = car.change
    if change.activity != IAC_RUNTIME_CHECK_ACTIVITY:
        raise ValueError("only a runtime check's record says what its evaluations agree with")
    stage = car.stages[Stage.RUNTIME]
    return RecordFacts(
        run=car.run.id,
        unit=car.unit,
        reading_digest=stage.redaction.input.digest,
        executor=change.evaluations.executor,
        observed_at=stage.observed_at,
        source_commit=car.subject.source.commit.sha,
        identities_digests=sorted(entry.digest for entry in change.applied_identities),
    )


def _differs(event: AssuranceEvent, facts: RecordFacts) -> str | None:
    """What ``event`` says that is not what the record says once, or None."""
    provenance = event.provenance
    checked = provenance.checked_content
    found = {
        "the run": (provenance.run.id, provenance.run.unit) == (facts.run, facts.unit),
        "the executor": provenance.executor == facts.executor,
        "the time it was made": event.observed_at == facts.observed_at,
        "the source commit": provenance.source_commit == facts.source_commit,
        "the reading": checked is not None
        and isinstance(checked, CheckedDeployedResources)
        and checked.reading_digest == facts.reading_digest
        and checked.identities_digests == facts.identities_digests,
    }
    return next((name for name, same in found.items() if not same), None)


def write_evaluations(events: Iterable[AssuranceEvent], facts: RecordFacts) -> WrittenEvaluations:
    """The body's part and the files for the evaluations ``events`` of a unit's runtime check, which agree with
    ``facts``. ``ValueError`` when an event is not a runtime check's (``rows_of``, ``short_evaluation_of``);
    ``NumberedFilesWriterFaultError`` when one says something other than the record says once;
    ``NumberedFilesLimitError`` when the evaluations pass a limit of the files."""
    listed = list(events)
    for event in listed:
        differs = _differs(event, facts)
        if differs is not None:
            raise NumberedFilesWriterFaultError(f"a runtime check's evaluation names {differs} other than the record's")
    rows = rows_of(listed)
    shorts = sorted((short_evaluation_of(event) for event in listed), key=lambda each: each.order_key)
    identity = evaluation_files_identity(facts.run, facts.unit, facts.reading_digest, checks_digest_of(rows))
    written = list(split_into_files(EVALUATION_FILES, identity, shorts))
    body = RuntimeCheckEvaluations(
        executor=facts.executor,
        checks=rows,
        count=len(shorts),
        files=[ListedEvaluationFile(digest=each.summary.digest, count=each.summary.count) for each in written],
        failed_or_undecided=listed_evaluations(shorts),
    )
    return WrittenEvaluations(body=body, files=[each.data for each in written])
