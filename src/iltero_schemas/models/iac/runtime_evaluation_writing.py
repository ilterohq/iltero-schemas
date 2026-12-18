"""A runtime check's evaluations written as the files and the body a record lists them in.

``EvaluationFileWriter`` is the one way two writers cut the same evaluations into the same files. It takes the
evaluations one at a time, already in the order of the files, and gives each file as it fills, so what it holds does not
grow with the evaluations: only the check rows, the digests of the files written, a digest of the evaluations given and
the evaluations the record lists. The files name the digest of the check rows, which are worked out from every
evaluation, so the evaluations are given twice, and the second time must give exactly the evaluations of the first: a
caller gives a function that gives them from the start each time it is called. The rule for numbered files cuts the
files (``numbered_files.split_into_files``), and the evaluations that did not pass are listed first.

Measured with scripts/measure_runtime_check.py in a Linux container on arm64, for the evaluations of a run the server
opened, written one at a time (times vary with the hardware): on Python 3.13, 100,000 evaluations are written in 13 s
and 1,000,000 in 137 s (on 3.11, 12 s and 107 s), both at a peak of about 195 MiB, which is the memory of the process
before it writes.
"""

from __future__ import annotations

import hashlib
from collections.abc import Callable, Iterable, Iterator
from dataclasses import dataclass
from typing import TYPE_CHECKING

from iltero_schemas.canonical.common.encoding import canonical_bytes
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
    RuntimeEvaluation,
    evaluation_files_identity,
    short_evaluation_of,
)
from iltero_schemas.models.iac.runtime_events import RowsOfEvaluations
from iltero_schemas.models.iac.runtime_listed_evaluations import ListedEvaluationsSoFar

if TYPE_CHECKING:
    from iltero_schemas.models.common.car import CAR

__all__ = ["EvaluationFileWriter", "RecordFacts", "record_facts"]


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
    """What the runtime check record ``car`` says once, for ``EvaluationFileWriter``."""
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


class _Encoder:
    """Writes a short evaluation as canonical bytes once, for each caller that asks for it in turn: the bytes of the
    last evaluation are kept until the next is asked for."""

    def __init__(self) -> None:
        self._last: tuple[RuntimeEvaluation, bytes] | None = None

    def __call__(self, short: RuntimeEvaluation) -> bytes:
        if self._last is not None and self._last[0] is short:
            return self._last[1]
        data = canonical_bytes(EVALUATION_FILES.dump(short))
        self._last = (short, data)
        return data


class _Given:
    """What the evaluations given in a pass amount to: how many, and a running digest of each one as it is written, so
    two passes can be compared in constant memory."""

    def __init__(self, encode: _Encoder) -> None:
        self.count = 0
        self._digest = hashlib.sha256()
        self._encode = encode

    def see(self, short: RuntimeEvaluation) -> None:
        self.count += 1
        self._digest.update(self._encode(short) + b"\n")

    def same_as(self, other: _Given) -> bool:
        return self.count == other.count and self._digest.digest() == other._digest.digest()


class EvaluationFileWriter:
    """The writer of a unit's runtime check evaluations, which agree with ``facts``: ``evaluations`` gives them from
    the start each time it is called, in strictly increasing order of the files. Its check rows are worked out when it
    is made, each file is given by ``files`` as it fills, and the body is known once every file has been given.

    ``ValueError`` when an event is not a runtime check's (``short_evaluation_of``, ``RowsOfEvaluations``);
    ``NumberedFilesWriterFaultError`` when one says something other than the record says once, or the evaluations are
    not in order or not the same each time they are given; ``NumberedFilesLimitError`` when they pass a limit of the
    files (both while the files are given)."""

    def __init__(self, evaluations: Callable[[], Iterable[AssuranceEvent]], facts: RecordFacts) -> None:
        self._evaluations = evaluations
        self._facts = facts
        rows = RowsOfEvaluations()
        self._encode = _Encoder()
        self._first = _Given(self._encode)
        for event in evaluations():
            self._check(event)
            short = short_evaluation_of(event)
            rows.see(event, short)
            self._first.see(short)
        self._rows = rows.rows()
        self._identity = evaluation_files_identity(
            facts.run, facts.unit, facts.reading_digest, checks_digest_of(self._rows)
        )
        self._body: RuntimeCheckEvaluations | None = None

    def _check(self, event: AssuranceEvent) -> None:
        differs = _differs(event, self._facts)
        if differs is not None:
            raise NumberedFilesWriterFaultError(f"a runtime check's evaluation names {differs} other than the record's")

    def files(self) -> Iterator[bytes]:
        """The bytes of each file, in order, as it fills. A second call writes them again."""
        listed = ListedEvaluationsSoFar()
        listed_files: list[ListedEvaluationFile] = []
        given = _Given(self._encode)

        def shorts() -> Iterator[RuntimeEvaluation]:
            for event in self._evaluations():
                self._check(event)
                short = short_evaluation_of(event)
                given.see(short)
                listed.see(short)
                yield short

        for each in split_into_files(EVALUATION_FILES, self._identity, shorts(), self._encode):
            listed_files.append(ListedEvaluationFile(digest=each.summary.digest, count=each.summary.count))
            yield each.data
        if not given.same_as(self._first):
            raise NumberedFilesWriterFaultError("the evaluations are the same each time they are given")
        self._body = RuntimeCheckEvaluations(
            executor=self._facts.executor,
            checks=self._rows,
            count=given.count,
            files=listed_files,
            failed_or_undecided=listed.evaluations(),
        )

    @property
    def body(self) -> RuntimeCheckEvaluations:
        """The body's part for the evaluations. ``ValueError`` until ``files`` has given every file."""
        if self._body is None:
            raise ValueError("the body is known when every file has been given")
        return self._body
