"""The short evaluation of a runtime check, and the numbered files that hold a unit's evaluations beside its record.

An evaluation of a runtime check, written as an event, repeats for every resource what the record or the check says
once. The short evaluation keeps only what differs from one evaluation to the next: the assertion, the resource, the
answer, and the checks of the scanner that failed or were left undecided. ``FIELD_PLACES`` places every field of an
event, so a field added to events has to be placed before the tests pass. A field a runtime check never gives is
refused (``short_evaluation_of``), never dropped.

A file holds at most ``EVALUATIONS_PER_FILE`` evaluations and ``BYTES_PER_FILE`` bytes, in the order every stage lists
its evaluations in (``models.common.event_order``), which across the files of one list never repeats an evaluation.
The shared rules for cutting a list into files, reading one file and checking the files together are those of
``models.common.numbered_files``. Each file names the run, the unit, the reading it was made from and the digest of the
check rows of the record that lists it (``checks_digest``), so a file of another run, unit, reading or set of checks is
not taken for it.
"""

from __future__ import annotations

from collections.abc import Iterable, Mapping
from enum import Enum
from typing import Annotated, Any, Final, Literal

from pydantic import Field, model_validator

from iltero_schemas.models.common.base import StrictModel, sorted_unique
from iltero_schemas.models.common.bundle import MAX_BUNDLE_ASSERTIONS
from iltero_schemas.models.common.checked_content import CheckedDeployedResources
from iltero_schemas.models.common.event import AssuranceEvent
from iltero_schemas.models.common.event_reasons import (
    EVALUATOR_UNAVAILABLE_REASON,
    NO_EVALUATOR_REASONS,
    NO_SUBJECT_IN_SCOPE_REASON,
    SUBJECT_UNRESOLVED_REASON,
)
from iltero_schemas.models.common.fields import (
    MAX_SUBJECT_IDENTITIES,
    Address,
    AssertionId,
    Digest,
    Identifier,
    Identity,
    Status,
    UnitName,
)
from iltero_schemas.models.common.numbered_files import (
    FileLimits,
    NumberedFileKind,
    OrderKey,
)
from iltero_schemas.models.common.subjects import CLOUD_IDENTITY_SCHEMES, check_identities_order, check_subject
from iltero_schemas.models.iac.scanner_check_mapping import MAX_RULE_IDS, RuleId
from iltero_schemas.models.iac.scanner_evaluator import (
    NO_RESULT_IN_THE_REPORT,
    NOT_REPORTED_BY_TOOL,
    SCANNER_REPORT_INCOMPLETE,
    SCANNER_RESULT_UNRESOLVED,
    SCANNER_VERSION_NOT_ALLOWED,
    ScannerEvaluator,
)

__all__ = [
    "BYTES_PER_FILE",
    "EVALUATIONS_FILE_KIND",
    "EVALUATIONS_PER_FILE",
    "EVALUATION_FILES",
    "EVALUATION_FILE_LIMITS",
    "EVALUATION_FILE_REF_ID_FOLDER",
    "FIELD_PLACES",
    "FieldPlace",
    "LISTED_EVALUATIONS_MAX_BYTES",
    "LISTED_EVALUATIONS_MAX_COUNT",
    "MAX_BYTES_PER_RUN",
    "MAX_BYTES_PER_UNIT_AND_STAGE",
    "MAX_CHECKS",
    "MAX_CITED_FILES_BYTES",
    "MAX_EVALUATIONS",
    "MAX_EVALUATION_FILES",
    "MAX_EVALUATION_FILES_BYTES",
    "MAX_FILES_PER_UNIT_AND_STAGE",
    "NO_RESULT_REASONS",
    "NO_SUBJECT_REASONS",
    "RUNTIME_OUTCOMES",
    "RuntimeEvaluation",
    "RuntimeEvaluationFile",
    "RuntimeSubject",
    "VALUES_PER_FILE",
    "check_evaluation_subject",
    "cited_files_size_problem",
    "evaluation_file_path",
    "evaluation_file_ref_id",
    "evaluation_files_folder",
    "evaluation_files_identity",
    "input_digest_of",
    "short_evaluation_of",
]

# The kind of a file of a unit's runtime evaluations.
EVALUATIONS_FILE_KIND: Final = "RuntimeEvaluations"
# The most evaluations, and the most bytes, one file holds. Even the longest evaluation there can be, 5,000 times over,
# is under the most JSON values a file may hold (``VALUES_PER_FILE``).
EVALUATIONS_PER_FILE: Final = 5_000
BYTES_PER_FILE: Final = 5 * 1024 * 1024
VALUES_PER_FILE: Final = 200_000
# The most files, and the most evaluations, a unit's runtime check keeps: at the limit of evaluations of 1,000,000 a
# file of 5,000 gives 200 files, and the byte limit may cut some sooner. Measured with scripts/measure_runtime_check.py
# in a Linux container on arm64 (times vary with the hardware and from run to run), for a record of a run the server
# opened with 1,000,000 evaluations of 40 checks about 25,000 resources each: on Python 3.13 writing the evaluations
# takes 137 s at a peak of 195 MiB, and checking the record 224 s at 378 MiB, or 196 s at 516 MiB when each evaluation
# is also given to a reader that keeps what it reads of it (the run with the reader was the faster though it does more,
# which is the variation between runs); on Python 3.11 writing takes 107 s, and checking 139 s without that reader and
# 146 s with it (386 MiB and 540 MiB).
MAX_EVALUATION_FILES: Final = 400
MAX_EVALUATIONS: Final = 1_000_000
# The most checks a unit's runtime check has a row for: a check is one assertion of the served bundle, which holds at
# most this many.
MAX_CHECKS: Final = MAX_BUNDLE_ASSERTIONS
# The most bytes of all of a unit's evaluation files. It is two thirds of ``MAX_CITED_FILES_BYTES``; the rest is for the
# unit's resolution files, so a record within every limit stays within ``MAX_CITED_FILES_BYTES``. Files of the largest
# evaluations reach it before the evaluations limit (400 files of 5 MiB would be 2000 MiB).
MAX_EVALUATION_FILES_BYTES: Final = 1024 * 1024 * 1024
# The most evaluations, and the most canonical bytes of the whole list, a record lists itself
# (``runtime_listed_evaluations``).
LISTED_EVALUATIONS_MAX_COUNT: Final = 2_000
LISTED_EVALUATIONS_MAX_BYTES: Final = 1024 * 1024
# The most numbered files (evaluation files and resolution files) one unit's runtime stage may send, every upload
# counted, repeats included; the record, the reports and what the run holds once are not counted. One full attempt is at
# most 400 evaluation files and 120 resolution files, so sending every file again after a refused attempt (1,040)
# fits under the limit.
MAX_FILES_PER_UNIT_AND_STAGE: Final = 1_100
# The most bytes of all the files a runtime record cites, from the sizes its evidence register gives: the evaluation
# files (``MAX_EVALUATION_FILES_BYTES``) and the unit's resolution files together.
MAX_CITED_FILES_BYTES: Final = 1536 * 1024 * 1024
# The most bytes one unit's runtime stage may send, every upload counted, those refused and those sent again too. Two
# records of the largest size (``MAX_CITED_FILES_BYTES``) fit, with room for the records themselves and refused
# attempts, so a valid correction after a refused upload of the largest size can still be sent.
MAX_BYTES_PER_UNIT_AND_STAGE: Final = 3584 * 1024 * 1024
# The most bytes one run may send, counted the same way: every unit's runtime stage and the run's own uploads (its
# reports, observations, list of reports and unresolved resources document). A run's evaluations are bounded by the
# account's resources, not by its units: a run of 1,000,000 results sends about 1.3 GB of evaluation files and about
# 0.8 GB of reports, so the limit leaves room for two or three full retries.
MAX_BYTES_PER_RUN: Final = 8 * 1024 * 1024 * 1024
EVALUATION_FILE_LIMITS: Final = FileLimits(
    entries_per_file=EVALUATIONS_PER_FILE,
    bytes_per_file=BYTES_PER_FILE,
    values_per_file=VALUES_PER_FILE,
    files=MAX_EVALUATION_FILES,
    entries_in_all=MAX_EVALUATIONS,
    bytes_in_all=MAX_EVALUATION_FILES_BYTES,
)

# The reasons an evaluation names no resource (``models.common.event`` names every reason once).
NO_SUBJECT_REASONS: Final = frozenset({SUBJECT_UNRESOLVED_REASON, NO_SUBJECT_IN_SCOPE_REASON})
# What a runtime check's evaluation may say, as (status, reason): the verdicts a scanner's results give about a
# resource as deployed (``scanner_verdicts.deployed_resource_verdicts``) and the three that follow from the unit's
# resources alone.
RUNTIME_OUTCOMES: Final = frozenset(
    {
        ("pass", None),
        ("fail", None),
        ("unknown", SCANNER_RESULT_UNRESOLVED),
        ("unknown", SCANNER_REPORT_INCOMPLETE),
        ("unknown", NOT_REPORTED_BY_TOOL),
        ("not_evaluated", SCANNER_VERSION_NOT_ALLOWED),
        ("not_evaluated", NO_RESULT_IN_THE_REPORT),
        ("not_evaluated", EVALUATOR_UNAVAILABLE_REASON),
        ("not_evaluated", SUBJECT_UNRESOLVED_REASON),
        ("not_applicable", NO_SUBJECT_IN_SCOPE_REASON),
    }
)
# The reasons that name no result about the resource: the scanner's version is not allowed, or its report holds nothing.
NO_RESULT_REASONS: Final = frozenset({SCANNER_VERSION_NOT_ALLOWED, NO_RESULT_IN_THE_REPORT})


class FieldPlace(Enum):
    """Where a field of an event is said, for a runtime check's evaluation."""

    IN_EACH_EVALUATION = "kept in each evaluation"
    IN_THE_RECORD_BODY = "said once, in the body of the record"
    IN_THE_STAGE = "said once, in the runtime stage of the record"
    IN_THE_CHECK_ROW = "said once for each check, in the check's row of the record"
    THE_SAME_IN_EVERY_EVALUATION = "the same in every evaluation of a runtime check, so not kept"
    NEVER_GIVEN = "never given by a runtime check, and refused when it is"
    WORKED_OUT = "worked out from other fields"


FIELD_PLACES: Final[Mapping[str, FieldPlace]] = {
    "assertion.id": FieldPlace.IN_EACH_EVALUATION,
    "assertion.version": FieldPlace.IN_THE_CHECK_ROW,
    "assertion.digest": FieldPlace.IN_THE_CHECK_ROW,
    "subject.kind": FieldPlace.THE_SAME_IN_EVERY_EVALUATION,
    "subject.key": FieldPlace.IN_EACH_EVALUATION,
    "subject.identities": FieldPlace.IN_EACH_EVALUATION,
    "evaluation.activity": FieldPlace.THE_SAME_IN_EVERY_EVALUATION,
    "evaluation.stage": FieldPlace.THE_SAME_IN_EVERY_EVALUATION,
    "evaluation.status": FieldPlace.IN_EACH_EVALUATION,
    "evaluation.status_reason": FieldPlace.IN_EACH_EVALUATION,
    "evaluation.status_detail": FieldPlace.NEVER_GIVEN,
    "evaluation.policy_reason": FieldPlace.NEVER_GIVEN,
    "evaluation.observations": FieldPlace.NEVER_GIVEN,
    "observed_at": FieldPlace.IN_THE_STAGE,
    "provenance.run": FieldPlace.IN_THE_RECORD_BODY,
    "provenance.source_commit": FieldPlace.IN_THE_RECORD_BODY,
    "provenance.checked_content": FieldPlace.IN_THE_RECORD_BODY,
    "provenance.input_digest": FieldPlace.WORKED_OUT,
    "provenance.evaluator.engine": FieldPlace.IN_THE_CHECK_ROW,
    "provenance.evaluator.version": FieldPlace.IN_THE_CHECK_ROW,
    "provenance.evaluator.rule_ids": FieldPlace.IN_THE_CHECK_ROW,
    "provenance.evaluator.subject_match": FieldPlace.IN_THE_CHECK_ROW,
    "provenance.evaluator.result_addresses": FieldPlace.IN_EACH_EVALUATION,
    "provenance.evaluator.unknown_paths": FieldPlace.NEVER_GIVEN,
    "provenance.evaluator.failed_rule_ids": FieldPlace.IN_EACH_EVALUATION,
    "provenance.evaluator.undecided_rule_ids": FieldPlace.IN_EACH_EVALUATION,
    "provenance.evaluator.local_exception": FieldPlace.NEVER_GIVEN,
    "provenance.bundle": FieldPlace.NEVER_GIVEN,
    "provenance.scanner_checks": FieldPlace.IN_THE_CHECK_ROW,
    "provenance.assertion_source": FieldPlace.IN_THE_CHECK_ROW,
    "provenance.assertion_source_digest": FieldPlace.IN_THE_CHECK_ROW,
    # Null when a scanner decided; otherwise the check's one value.
    "provenance.compiled_digest": FieldPlace.WORKED_OUT,
    "provenance.compiler": FieldPlace.WORKED_OUT,
    "provenance.executor": FieldPlace.IN_THE_RECORD_BODY,
    "provenance.served_by": FieldPlace.NEVER_GIVEN,
}


class RuntimeSubject(StrictModel):
    """The resource an evaluation is about: its key and identities, or neither when it names none."""

    key: Digest | None
    """The resource's key: the digest of its kind and its local identity, its address in its unit; null when the
    evaluation names no resource."""
    identities: Annotated[list[Identity], Field(max_length=MAX_SUBJECT_IDENTITIES)]
    """The identities that name the resource: its address in its unit, then its cloud identifier when it has one;
    empty when the evaluation names no resource."""

    @model_validator(mode="after")
    def _cloud_identities_have_no_scope(self) -> RuntimeSubject:
        if any(each.scheme in CLOUD_IDENTITY_SCHEMES and each.scope is not None for each in self.identities):
            raise ValueError("a cloud identity of a resource has no scope")
        return self


class RuntimeEvaluation(StrictModel):
    """One evaluation of a runtime check, in short form: only what differs from one evaluation to the next, the
    assertion, the resource, the answer, and the scanner's checks that failed or decided nothing.

    ``result_addresses`` is the identifier of the resource itself when a result of the scanner named it, otherwise
    empty. Whether a result named it does not follow from the status and its reason, so it is kept. ``failed_rule_ids``
    and ``undecided_rule_ids`` are the scanner's checks that failed for the resource and that decided nothing about it,
    sorted, each once, and together at most 16; all three are empty when no evaluator ran. A pass or a fail names the
    resource's own cloud identifier, so a resource with none can have neither.
    """

    assertion_id: AssertionId
    """The id of the assertion that was evaluated."""
    subject: RuntimeSubject
    """The resource the evaluation is about; one with no key and no identities when no resource was in scope or the
    unit's resources could not be resolved."""
    status: Status
    """The status of the evaluation, such as ``pass``, ``fail``, ``unknown`` or ``not_evaluated``; one a runtime check
    can give."""
    status_reason: Identifier | None
    """A short code saying why the status was given, such as ``no_subject_in_scope``; null for a pass or a fail."""
    result_addresses: Annotated[list[Address], Field(max_length=1)]
    """The resource's own cloud identifier when a result of the scanner named it, otherwise empty; a pass or a fail
    always names it."""
    failed_rule_ids: Annotated[list[RuleId], Field(max_length=MAX_RULE_IDS)]
    """The ids of the scanner's checks that failed for the resource; sorted, each once; not empty exactly when the
    status is ``fail``."""
    undecided_rule_ids: Annotated[list[RuleId], Field(max_length=MAX_RULE_IDS)]
    """The ids of the scanner's checks that decided nothing about the resource; sorted, each once; empty for a pass
    and when no scanner ran."""

    @property
    def order_key(self) -> OrderKey:
        """Where the evaluation comes among those of its unit: its assertion and its subject's key (none sorts
        first). This is the order of ``models.common.event_order`` only where a runtime stage holds one version of an
        assertion and one evaluation for each assertion and subject, which the record's own rules give."""
        return (self.assertion_id, self.subject.key or "")

    @model_validator(mode="after")
    def _consistent(self) -> RuntimeEvaluation:
        outcome = (self.status, self.status_reason)
        reason = self.status_reason
        if outcome not in RUNTIME_OUTCOMES:
            raise ValueError("a runtime check's evaluation is one of the outcomes a runtime check gives")
        subject = self.subject
        own = [each.value for each in subject.identities if each.scheme in CLOUD_IDENTITY_SCHEMES]
        if (subject.key is None) != (not subject.identities):
            raise ValueError("a subject has a key exactly when it has identities")
        if (subject.key is None) and reason not in NO_SUBJECT_REASONS:
            raise ValueError("an evaluation names no resource only when none was in scope or it could not be resolved")
        if reason == NO_SUBJECT_IN_SCOPE_REASON and subject.key is not None:
            raise ValueError("an evaluation for which no subject was in scope names none")
        if any(address not in own for address in self.result_addresses):
            raise ValueError("a result names the resource's own cloud identifier and no other")
        if self.status in ("pass", "fail") and (not own or self.result_addresses != own):
            raise ValueError("a pass or a fail rests on a result that names the resource's own cloud identifier")
        if not (sorted_unique(self.failed_rule_ids) and sorted_unique(self.undecided_rule_ids)):
            raise ValueError("failed_rule_ids and undecided_rule_ids are sorted, each once")
        if set(self.failed_rule_ids) & set(self.undecided_rule_ids):
            raise ValueError("a check failed or decided nothing, not both")
        if len(self.failed_rule_ids) + len(self.undecided_rule_ids) > MAX_RULE_IDS:
            raise ValueError(f"an evaluation names at most {MAX_RULE_IDS} checks, failed and undecided together")
        if (self.status == "fail") != bool(self.failed_rule_ids):
            raise ValueError("an evaluation fails exactly when a check failed")
        if self.status == "pass" and self.undecided_rule_ids:
            raise ValueError("an evaluation passes only when no check decided nothing")
        if reason in NO_EVALUATOR_REASONS or reason in NO_RESULT_REASONS:
            if self.result_addresses or self.failed_rule_ids:
                raise ValueError("an evaluation that names no result about the resource names none and no failed check")
        if reason in NO_EVALUATOR_REASONS and self.undecided_rule_ids:
            raise ValueError("an evaluation no evaluator ran for names no check")
        return self


class RuntimeEvaluationFile(StrictModel):
    """A file of a unit's runtime evaluations: the run, unit, reading and set of checks they come from, its place in
    the list, and the evaluations, in strictly increasing order."""

    api_version: Literal["iltero.com/v1"] = Field(alias="apiVersion")
    """The version of the document format, always ``iltero.com/v1``."""
    kind: Literal["RuntimeEvaluations"]
    """Always ``RuntimeEvaluations``, which tells this document apart from other kinds."""
    run: Identifier
    """The id of the run the evaluations belong to."""
    unit: UnitName
    """The name of the unit the evaluations belong to."""
    reading_digest: Digest
    """The digest of the reading of the deployed resources that the evaluations were made from."""
    checks_digest: Digest
    """The digest of the checks the evaluations were decided under: for each check row of the record, in order, the
    assertion's id, version and digest and the digest of its scanner checks entry."""
    number: Annotated[int, Field(ge=1, le=MAX_EVALUATION_FILES)]
    """The file's number in the unit's numbered list of evaluation files, which starts at 1."""
    evaluations: Annotated[list[RuntimeEvaluation], Field(min_length=1, max_length=EVALUATIONS_PER_FILE)]
    """The evaluations the file holds, at least one, in strictly increasing order of assertion id, then the
    resource's key."""

    @model_validator(mode="after")
    def _consistent(self) -> RuntimeEvaluationFile:
        for evaluation in self.evaluations:
            check_evaluation_subject(evaluation, self.unit)
        keys = [evaluation.order_key for evaluation in self.evaluations]
        if any(earlier >= later for earlier, later in zip(keys, keys[1:], strict=False)):
            raise ValueError("the evaluations of a file are in strictly increasing order")
        return self


def check_evaluation_subject(evaluation: RuntimeEvaluation, unit: str) -> None:
    """Raise ``ValueError`` unless the subject's key is the digest of its identity, its identity is of ``unit`` and the
    cloud identity comes after the local one."""
    subject = evaluation.subject
    if subject.key is not None:
        check_subject("resource", subject.key, subject.identities, "runtime", unit)
        check_identities_order(subject.identities)


def _read_evaluation(written: Any, identity: Mapping[str, str]) -> RuntimeEvaluation:
    evaluation = RuntimeEvaluation.model_validate(written)
    check_evaluation_subject(evaluation, identity["unit"])
    return evaluation


EVALUATION_FILES: Final[NumberedFileKind[RuntimeEvaluation]] = NumberedFileKind(
    kind=EVALUATIONS_FILE_KIND,
    entries_key="evaluations",
    limits=EVALUATION_FILE_LIMITS,
    parse=_read_evaluation,
    dump=lambda evaluation: evaluation.model_dump(mode="json"),
    order_key=lambda evaluation: evaluation.order_key,
)


def evaluation_files_identity(run: str, unit: str, reading_digest: str, checks_digest: str) -> dict[str, str]:
    """What every file of one unit's evaluations says: the run, the unit, the digest of the reading and the digest of
    the checks the evaluations were decided under (``runtime_check_rows.checks_digest_of``)."""
    return {"checks_digest": checks_digest, "reading_digest": reading_digest, "run": run, "unit": unit}


def evaluation_files_folder(unit: str) -> str:
    """The folder of a unit's evaluation files in a record as uploaded; the register names each file in it."""
    return f"units/{unit}/runtime/evaluations/"


EVALUATION_FILE_REF_ID_FOLDER: Final = "runtime/evaluations/"


def evaluation_file_ref_id(number: int) -> str:
    """The name the register gives the evaluation file ``number``; a package moves a file's path and keeps this name."""
    return f"{EVALUATION_FILE_REF_ID_FOLDER}{number:03d}.json"


def evaluation_file_path(unit: str, number: int) -> str:
    """The path the register of the record of ``unit`` names the evaluation file ``number`` at. Three digits keep the
    paths of up to ``MAX_EVALUATION_FILES`` files in the order of their numbers."""
    return f"{evaluation_files_folder(unit)}{number:03d}.json"


def cited_files_size_problem(sizes: Iterable[int]) -> str | None:
    """Why the files a runtime record cites (the sizes its evidence register gives) are too large together, or None."""
    if sum(sizes) > MAX_CITED_FILES_BYTES:
        return f"the files a runtime record cites hold at most {MAX_CITED_FILES_BYTES} bytes together"
    return None


def input_digest_of(evaluation: RuntimeEvaluation, reading_digest: str) -> str | None:
    """The input digest an event of ``evaluation`` names: the digest of the reading when a scanner's results decided
    it, none when no evaluator ran."""
    return None if evaluation.status_reason in NO_EVALUATOR_REASONS else reading_digest


def _refuse(reason: str) -> ValueError:
    return ValueError(f"a runtime check's evaluation {reason}")


def short_evaluation_of(event: AssuranceEvent) -> RuntimeEvaluation:
    """The short form of ``event``. ``ValueError`` when the event is not a runtime check's, gives a field a runtime
    check never gives, or names its input in a way ``input_digest_of`` does not give. Whether what the record or the
    check says once agrees with the event is for the caller to check against the record."""
    evaluation = event.evaluation
    if (evaluation.activity, evaluation.stage.value, event.subject.kind.value) != (
        "iac_runtime_check",
        "runtime",
        "resource",
    ):
        raise _refuse("is an evaluation of a resource at the runtime stage of a runtime check")
    if (
        evaluation.status_detail is not None
        or evaluation.policy_reason is not None
        or evaluation.observations is not None
    ):
        raise _refuse("gives no detail, no policy reason and no observations")
    provenance = event.provenance
    if provenance.served_by is not None or provenance.bundle is not None:
        raise _refuse("reads no value from the server and runs no bundle")
    evaluator = provenance.evaluator
    ran = evaluation.status_reason not in NO_EVALUATOR_REASONS
    if (evaluator is not None) != ran or (provenance.scanner_checks is not None) != ran:
        raise _refuse("names a scanner and its checks entry exactly when a scanner's results decided it")
    content = provenance.checked_content
    if not isinstance(content, CheckedDeployedResources):
        raise _refuse("checks the deployed resources")
    result_addresses: list[str] = []
    failed: list[str] = []
    undecided: list[str] = []
    if evaluator is not None:
        if not isinstance(evaluator, ScannerEvaluator):
            raise _refuse("is decided by a scanner's results, never by a program this tool ran")
        if evaluator.unknown_paths or evaluator.local_exception is not None:
            raise _refuse("names no unknown path and no exception")
        result_addresses = list(evaluator.result_addresses)
        failed = list(evaluator.failed_rule_ids)
        undecided = list(evaluator.undecided_rule_ids)
    short = RuntimeEvaluation(
        assertion_id=event.assertion.id,
        subject=RuntimeSubject(key=event.subject.key, identities=list(event.subject.identities)),
        status=evaluation.status,
        status_reason=evaluation.status_reason,
        result_addresses=result_addresses,
        failed_rule_ids=failed,
        undecided_rule_ids=undecided,
    )
    if provenance.input_digest != input_digest_of(short, content.reading_digest):
        raise _refuse("names the reading as its input exactly when a scanner's results decided it")
    return short
