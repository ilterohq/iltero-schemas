"""Deciding whether to admit an image a tracked build checked: ``admit_image``.

The decision is pure: the same inputs give the same decision, and nothing is read from the network or the clock. It
admits an image only when the build's record, attached to the image, is the record its run statement lists as the
one that counts, the run statement's signature holds against the keys the caller trusts, and the record says the
checks the server required of the build were met with its evidence whole. It admits images a tracked build checked,
not deployments.

The first check that fails decides, in the order of ``AdmissionReason``. What it does not check: the build's age; the
CI job of the evaluation inputs the record keeps (the server checked it when it accepted the record); whether the
server decided the build's policy results again, unless the expectations ask for it; any key revoked after the caller
loaded its trust set. A caller treats any exception ``admit_image`` raises as not admitted.
"""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass
from typing import Final, Literal, get_args

from pydantic import ValidationError

from iltero_schemas.admission.image.expectations import AdmissionExpectations, expectations_digest
from iltero_schemas.canonical.common.encoding import digest
from iltero_schemas.change_types.image.build import ImageBuild
from iltero_schemas.models.common.assertion import Stage
from iltero_schemas.models.common.car import CAR
from iltero_schemas.models.common.kept_files import KeptFiles
from iltero_schemas.models.common.pipeline_definitions import definition_allowed
from iltero_schemas.models.common.sent_documents import RECORD_LIMITS, SentDocumentError, read_sent_document
from iltero_schemas.models.image.attached_build_record import (
    AttachedBuildRecord,
    AttachedBuildRecordError,
    LayerRef,
    read_attached_build_record,
)
from iltero_schemas.statement import RunStatementError, compare_record, verify_run_statement
from iltero_schemas.statement.verify import VerifiedRunStatement
from iltero_schemas.trust import OperatorSigningKeys, SignatureCheck, SigningKey, TrustedKey, trusted_keys

AdmissionReason = Literal[
    "attached_record_unreadable",
    "record_unreadable",
    "run_statement_not_verified",
    "another_server",
    "another_organization",
    "not_an_image_build",
    "run_abandoned",
    "run_statement_does_not_hold",
    "not_the_record_that_counts",
    "run_left_gaps",
    "source_not_allowed",
    "pipeline_definition_not_allowed",
    "expected_assertion_not_required",
    "policy_results_not_decided_again",
    "verdict_not_met",
    "evidence_has_gaps",
    "another_image",
    "admitted",
]
ADMISSION_REASONS: Final[tuple[str, ...]] = get_args(AdmissionReason)
# The files a reader gives the checks that read them: none. The record's evaluation inputs and served exceptions are
# not attached, so the comparison leaves out the CI job of the evaluation inputs, which the server checked when it
# accepted the record, and the check of a served exception its run's starter approved, which cannot matter here: a
# build with an excepted failure reads not met.
NO_KEPT_FILES: Final = KeptFiles(
    scanner_check_mappings={},
    observations={},
    reports={},
    plans={},
    assertions={},
    local_exceptions={},
    served_exceptions={},
    inputs={},
    identities={},
    build_metadata={},
    served_bundles={},
    platform_manifests={},
    package_counts={},
    vulnerability_database_metadata={},
    image_indexes={},
)
SENTENCES: Final[Mapping[AdmissionReason, str]] = {
    "record_unreadable": "the attached record is not the layer it names, or is not a record",
    "another_server": "the build ran on another server than the one this check admits",
    "another_organization": "the build ran for another organization than the one this check admits",
    "not_an_image_build": "the record is not one of an image build",
    "run_abandoned": "the build's run was abandoned",
    "not_the_record_that_counts": "the record is not the one that counts for its unit",
    "run_left_gaps": "the build's run left a required result unanswered or a document unaccepted",
    "source_not_allowed": "the build ran in a repository this check does not allow",
    "pipeline_definition_not_allowed": "the build ran from a pipeline definition this check does not allow",
    "expected_assertion_not_required": "the build's record holds no evaluation of an assertion this check expects",
    "policy_results_not_decided_again": "the server did not decide the build's policy results again",
    "verdict_not_met": "the build's checks were not all met",
    "evidence_has_gaps": "the build's evidence has gaps",
    "another_image": "the record names another image",
}


@dataclass(frozen=True)
class AdmissionDecision:
    """What ``admit_image`` decided about one image.

    ``admitted`` is true exactly when ``reason`` is ``admitted``; ``sentence`` says why in plain words.
    ``image_digest`` is the digest asked about, and ``expectations_digest`` the digest of the expectations the decision
    was made against (``expectations.expectations_digest``). Once the run statement's signature held, ``run_id``,
    ``record_digest``, ``key_id`` and ``run_ended_at`` (by the server's clock) name the run, the record, the key and the
    time; before that they are None. ``matched`` says whether an admitted image is the build's ``image``, its index or
    single manifest, or one of its ``platform_image`` digests; None when not admitted. A decision is about one image
    at the moment it is made, and nothing keeps it.
    """

    admitted: bool
    reason: AdmissionReason
    sentence: str
    image_digest: str
    expectations_digest: str
    run_id: str | None
    record_digest: str | None
    key_id: str | None
    run_ended_at: str | None
    matched: Literal["image", "platform_image"] | None


class _RefusedError(Exception):
    """The check that failed: its reason and sentence."""

    def __init__(self, reason: AdmissionReason, sentence: str) -> None:
        super().__init__(sentence)
        self.reason: AdmissionReason = reason
        self.sentence = sentence


def _refuse(reason: AdmissionReason) -> _RefusedError:
    return _RefusedError(reason, SENTENCES[reason])


def _is_layer(data: bytes, layer: LayerRef) -> bool:
    return len(data) == layer.size and digest(data) == layer.digest


def _read_manifest(manifest: bytes, image_digest: str) -> AttachedBuildRecord:
    try:
        return read_attached_build_record(manifest, image_digest)
    except AttachedBuildRecordError as error:
        raise _RefusedError("attached_record_unreadable", str(error)) from None


def _read_record(record: bytes, layer: LayerRef) -> CAR:
    """The record, which is exactly the layer the manifest names, canonical JSON within ``RECORD_LIMITS``, and a record
    that holds every check the model makes."""
    try:
        document = read_sent_document(record, size_bytes=layer.size, named_digest=layer.digest, limits=RECORD_LIMITS)
        return CAR.model_validate(document)
    except (SentDocumentError, ValidationError, RecursionError, UnicodeError):
        raise _refuse("record_unreadable") from None


def _verify_statement(
    statement: bytes,
    layer: LayerRef,
    keys: Mapping[str, TrustedKey],
    signature_check: SignatureCheck,
) -> VerifiedRunStatement[TrustedKey]:
    if not _is_layer(statement, layer):
        raise _RefusedError(
            "run_statement_not_verified", "the run statement does not verify: it is not the layer it names"
        )
    try:
        return verify_run_statement(statement, keys, signature_check)
    except RunStatementError as error:
        raise _RefusedError("run_statement_not_verified", f"the run statement does not verify: {error}") from None


def _check_run(car: CAR, verified: VerifiedRunStatement[TrustedKey], expectations: AdmissionExpectations) -> ImageBuild:
    """Checks 4 to 7: the server and organization are those expected, and the run is an image build that closed.
    Returns the record's change."""
    run = verified.statement.predicate.run
    if run.server != expectations.server:
        raise _refuse("another_server")
    if run.organization_id != expectations.organization_id:
        raise _refuse("another_organization")
    if run.activity != "image_build" or not isinstance(car.change, ImageBuild):
        raise _refuse("not_an_image_build")
    if run.ending != "closed":
        raise _refuse("run_abandoned")
    return car.change


def _check_listing(
    car: CAR, verified: VerifiedRunStatement[TrustedKey], keys: Mapping[str, SigningKey], record_digest: str
) -> None:
    """Check 8: the statement lists the record, the one the manifest names, as the one that counts for its unit, and
    holds no difference with it."""
    found = compare_record(car, verified, keys, NO_KEPT_FILES)
    if found.record_digest != record_digest:
        raise _refuse("not_the_record_that_counts")
    if found.differences:
        raise _RefusedError(
            "run_statement_does_not_hold",
            f"the run statement does not hold for the record: {found.differences[0].problem}",
        )
    if found.listed_as != "subject":
        raise _refuse("not_the_record_that_counts")


def _check_gaps(car: CAR, verified: VerifiedRunStatement[TrustedKey]) -> None:
    """Check 9: for the record's unit the run left no required result unanswered and no document unaccepted. The other
    lists of gaps do not bear on an accepted record: a build has one stage, where the record that counts is the
    subject, and refused records and uploads are other uploads."""
    gaps = verified.statement.predicate.gaps
    if any(gap.unit == car.unit for gap in gaps.unanswered_results) or any(
        gap.unit == car.unit for gap in gaps.documents_never_accepted
    ):
        raise _refuse("run_left_gaps")


def _check_plan_stage(
    car: CAR,
    verified: VerifiedRunStatement[TrustedKey],
    record_digest: str,
    expectations: AdmissionExpectations,
) -> None:
    """Checks 10 to 13, about the plan stage the build's one record counts at: the CI job's repository and pipeline
    definition, the assertions it was required to evaluate, and what the server says of its policy results."""
    unit = next((listed for listed in verified.statement.predicate.units if listed.unit == car.unit), None)
    stage = next((listed for listed in unit.stages if listed.stage == Stage.PLAN.value), None) if unit else None
    # The comparison of check 8 lists the record as its unit's subject, so the unit and its stage are there; a statement
    # that lacks either lists no record that counts.
    if stage is None:
        raise _refuse("not_the_record_that_counts")
    job = stage.ci_job
    if not any(
        (source.ci_provider, source.ci_instance, source.repository_id)
        == (job.ci_provider, job.ci_instance, job.repository_id)
        for source in expectations.allowed_sources
    ):
        raise _refuse("source_not_allowed")
    allowed = expectations.allowed_pipeline_definitions
    if allowed is not None and not definition_allowed(
        job.job_definition, job.job_definition_admitted_by_protected_tag, allowed
    ):
        raise _refuse("pipeline_definition_not_allowed")
    evaluated = {event.assertion.digest for event in car.events if event.evaluation.stage is Stage.PLAN}
    if expectations.required_assertions is not None and not expectations.required_assertions <= evaluated:
        raise _refuse("expected_assertion_not_required")
    counting = next((accepted for accepted in stage.accepted_records if accepted.digest == record_digest), None)
    if counting is None:
        raise _refuse("not_the_record_that_counts")
    if expectations.require_policy_results_decided_again and counting.policy_results_decided_again != "same_results":
        raise _refuse("policy_results_not_decided_again")


def _decision(
    reason: AdmissionReason,
    sentence: str,
    image_digest: str,
    asked: str,
    stated: tuple[VerifiedRunStatement[TrustedKey], str] | None,
    matched: Literal["image", "platform_image"] | None,
) -> AdmissionDecision:
    """The decision ``reason`` and ``sentence`` give; ``stated`` is the run statement whose signature held and the
    digest of the record, once they did."""
    verified, record_digest = stated if stated is not None else (None, None)
    run = verified.statement.predicate.run if verified is not None else None
    return AdmissionDecision(
        admitted=reason == "admitted",
        reason=reason,
        sentence=sentence,
        image_digest=image_digest,
        expectations_digest=asked,
        run_id=run.id if run is not None else None,
        record_digest=record_digest,
        key_id=verified.key.key_id if verified is not None else None,
        run_ended_at=run.ended_at if run is not None else None,
        matched=matched,
    )


def _the_build(
    car: CAR,
    verified: VerifiedRunStatement[TrustedKey],
    record_digest: str,
    image_digest: str,
    expectations: AdmissionExpectations,
    keys: Mapping[str, SigningKey],
) -> Literal["image", "platform_image"]:
    """Checks 4 to 16, once the run statement's signature holds: which of the build's images ``image_digest`` is."""
    build = _check_run(car, verified, expectations)
    _check_listing(car, verified, keys, record_digest)
    _check_gaps(car, verified)
    _check_plan_stage(car, verified, record_digest, expectations)
    if car.verdict.value != "met":
        raise _refuse("verdict_not_met")
    if car.evidence_status.value != "whole":
        raise _refuse("evidence_has_gaps")
    if image_digest == build.image.digest:
        return "image"
    if image_digest in build.platform_digests:
        return "platform_image"
    raise _refuse("another_image")


def admit_image(
    image_digest: str,
    manifest: bytes,
    record: bytes,
    statement: bytes,
    expectations: AdmissionExpectations,
    *,
    iltero: Mapping[str, SigningKey],
    operator: OperatorSigningKeys | None,
    signature_check: SignatureCheck,
) -> AdmissionDecision:
    """Whether to admit the image ``image_digest``, given the ``manifest`` of the build's record attached to it, the
    ``record`` and the run statement's envelope ``statement`` the manifest names as its two layers, and what the check
    ``expectations`` expect. ``iltero`` is Iltero's published trust set (``SIGNING_KEYS``), ``operator`` an operator's
    trust file or None, and ``signature_check`` the reader's own signature check.

    The first check that fails decides (``AdmissionReason``). Raises ``TrustFileError`` when ``operator`` is not a
    file the trust set accepts; a caller treats any exception as not admitted.
    """
    keys = trusted_keys(iltero, operator)
    asked = expectations_digest(expectations)
    try:
        layers = _read_manifest(manifest, image_digest)
        car = _read_record(record, layers.record)
        verified = _verify_statement(statement, layers.run_statement, keys, signature_check)
    except _RefusedError as refused:
        return _decision(refused.reason, refused.sentence, image_digest, asked, None, None)
    stated = (verified, layers.record.digest)
    try:
        matched = _the_build(car, verified, layers.record.digest, image_digest, expectations, keys)
    except _RefusedError as refused:
        return _decision(refused.reason, refused.sentence, image_digest, asked, stated, None)
    sentence = (
        f"admitted: the run statement signed by {verified.key.key_id} lists this build's record as accepted; the "
        "record states the checks the server required were met and its evidence whole"
    )
    return _decision("admitted", sentence, image_digest, asked, stated, matched)
