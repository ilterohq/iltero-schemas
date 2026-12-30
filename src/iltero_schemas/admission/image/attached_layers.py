"""Checking the two layers a tracked build attaches to its image: ``check_attached_layers``.

A build's record and the run statement the server signed when its run ended are attached to the image as two layers.
The check is pure and is the same one image admission makes (``decision.admit_image``), so a program that attaches the
layers and one that admits the image never disagree about these checks. It checks that:

1. the record is canonical JSON within ``RECORD_LIMITS`` and a record the model accepts (``record_unreadable``);
2. the run statement's signature holds against the keys the caller trusts (``run_statement_not_verified``);
3. the run is an image build and the record is one of an image build (``not_an_image_build``);
4. the statement lists the record, by the digest of its exact bytes, as the one that counts for its unit, with no
   difference but a bundle key the caller's keys do not list, which check 5 refuses, and its plan stage accepted that
   record (``run_statement_does_not_hold``, ``not_the_record_that_counts``: one check, which names whichever it finds
   first);
5. the caller's keys list the key that signed the build's assertion bundle (``bundle_signing_key_not_held``);
6. that key is not revoked (``bundle_signing_key_revoked``), whenever the build ran.

The first check that fails decides. Passing them does not mean the image is admitted: which server and organization ran
the build, how its run ended and what the record says of the build's checks are admission's own checks, and a program
that attaches the layers checks the server, organization and ending it expects itself.
"""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass
from typing import Final, Literal

from pydantic import ValidationError

from iltero_schemas.canonical.common.encoding import digest
from iltero_schemas.change_types.image.build import ImageBuild
from iltero_schemas.models.common.accepted_record import AcceptedRecord
from iltero_schemas.models.common.assertion import Stage
from iltero_schemas.models.common.car import CAR
from iltero_schemas.models.common.kept_bundles import key_id_of
from iltero_schemas.models.common.kept_files import NO_EVALUATION_FILES, NO_RESOLUTION_FILES, KeptFiles
from iltero_schemas.models.common.run_statement import StageStatement
from iltero_schemas.models.common.sent_documents import RECORD_LIMITS, SentDocumentError, read_sent_document
from iltero_schemas.models.image.attached_build_record import LayerRef
from iltero_schemas.statement import MAX_RUN_STATEMENT_BYTES, RunStatementError, compare_record, verify_run_statement
from iltero_schemas.statement.reasons import BUNDLE_SIGNING_KEY_NOT_HELD
from iltero_schemas.statement.verify import VerifiedRunStatement
from iltero_schemas.trust import SignatureCheck, SigningKey

__all__ = [
    "AttachedLayers",
    "AttachedLayersReason",
    "AttachedLayersRefusedError",
    "LAYER_SENTENCES",
    "NO_KEPT_FILES",
    "check_attached_layers",
    "check_build_listed",
    "plan_stage_of",
    "read_record_layer",
    "verify_statement_layer",
]

AttachedLayersReason = Literal[
    "record_unreadable",
    "run_statement_not_verified",
    "not_an_image_build",
    "run_statement_does_not_hold",
    "not_the_record_that_counts",
    "bundle_signing_key_not_held",
    "bundle_signing_key_revoked",
]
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
    attestations={},
    served_bundles={},
    platform_manifests={},
    package_counts={},
    vulnerability_database_metadata={},
    plan_readings={},
    image_indexes={},
    evaluation_files=NO_EVALUATION_FILES,
    resolution_files=NO_RESOLUTION_FILES,
)
LAYER_SENTENCES: Final[Mapping[AttachedLayersReason, str]] = {
    "record_unreadable": "the attached record is not the layer it names, or is not a record",
    "not_an_image_build": "the record is not one of an image build",
    "not_the_record_that_counts": "the record is not the one that counts for its unit",
}


@dataclass(frozen=True)
class AttachedLayers:
    """The two layers, checked: the ``record``, the digest of its bytes (``record_digest``) and the run statement whose
    signature held (``statement``), with the key that signed it."""

    record: CAR
    record_digest: str
    statement: VerifiedRunStatement


class AttachedLayersRefusedError(Exception):
    """A check of the attached layers failed: its ``reason`` and a ``sentence`` saying why in plain words."""

    def __init__(self, reason: AttachedLayersReason, sentence: str) -> None:
        super().__init__(sentence)
        self.reason: AttachedLayersReason = reason
        self.sentence = sentence


def _refuse(reason: AttachedLayersReason) -> AttachedLayersRefusedError:
    return AttachedLayersRefusedError(reason, LAYER_SENTENCES[reason])


def _is_layer(data: bytes, layer: LayerRef) -> bool:
    return len(data) == layer.size and digest(data) == layer.digest


def read_record_layer(record: bytes, layer: LayerRef) -> CAR:
    """``record``, which is exactly ``layer``, is canonical JSON within ``RECORD_LIMITS`` and a record that
    holds every check the model makes."""
    try:
        document = read_sent_document(record, size_bytes=layer.size, named_digest=layer.digest, limits=RECORD_LIMITS)
        return CAR.model_validate(document)
    except (SentDocumentError, ValidationError, RecursionError, UnicodeError):
        raise _refuse("record_unreadable") from None


def verify_statement_layer(
    statement: bytes, layer: LayerRef, keys: Mapping[str, SigningKey], signature_check: SignatureCheck
) -> VerifiedRunStatement:
    """``statement``, which is exactly ``layer``, is a run statement whose signature holds against ``keys``."""
    if not _is_layer(statement, layer):
        raise AttachedLayersRefusedError(
            "run_statement_not_verified", "the run statement could not be verified: it is not the layer it names"
        )
    try:
        return verify_run_statement(statement, keys, signature_check)
    except RunStatementError as error:
        raise AttachedLayersRefusedError(
            "run_statement_not_verified", f"the run statement could not be verified: {error}"
        ) from None


def check_build_listed(
    car: CAR, verified: VerifiedRunStatement, keys: Mapping[str, SigningKey], record_digest: str
) -> ImageBuild:
    """The run is an image build, and the statement lists ``car``, whose bytes have the digest
    ``record_digest``, as the one that counts for its unit, with no difference but a bundle key ``keys`` do not list,
    which is refused after it, and ``keys`` list the key that signed the build's assertion bundle, not revoked.
    Returns the record's change."""
    if verified.statement.predicate.run.activity != "image_build" or not isinstance(car.change, ImageBuild):
        raise _refuse("not_an_image_build")
    found = compare_record(car, verified, keys, NO_KEPT_FILES)
    if found.record_digest != record_digest:
        raise _refuse("not_the_record_that_counts")
    # A bundle key the caller's keys do not list says nothing against the statement: ``_check_bundle_keys`` refuses it.
    differences = [each for each in found.differences if each.reason != BUNDLE_SIGNING_KEY_NOT_HELD]
    if differences:
        raise AttachedLayersRefusedError(
            "run_statement_does_not_hold",
            f"the run statement does not hold for the record: {differences[0].problem}",
        )
    if found.listed_as != "subject":
        raise _refuse("not_the_record_that_counts")
    plan_stage_of(car, verified, record_digest)
    _check_bundle_keys(car, keys)
    return car.change


def _check_bundle_keys(car: CAR, keys: Mapping[str, SigningKey]) -> None:
    """``keys`` list each key the stages of ``car`` name as the signer of a served assertion bundle, none revoked."""
    for stage in car.stages.values():
        bundle = stage.execution.bundle
        if bundle is None or bundle.kind != "server":
            continue
        key_id = key_id_of(bundle)
        key = keys.get(key_id)
        if key is None:
            raise AttachedLayersRefusedError(
                "bundle_signing_key_not_held",
                f"the signing keys file does not list the key {key_id}, which the record names as the signer of the "
                "build's assertion bundle, so the build's results were not looked at; get the current signing keys "
                "file from the server that opened the run",
            )
        if not key.can_verify:
            raise AttachedLayersRefusedError(
                "bundle_signing_key_revoked",
                f"the key {key.key_id}, which signed the build's assertion bundle, was revoked at {key.revoked_at} "
                f"({key.revocation_reason}), so its signature no longer shows that the bundle was the server's; the "
                "build's results were not looked at; build the image again in a new tracked run",
            )


def plan_stage_of(
    car: CAR, verified: VerifiedRunStatement, record_digest: str
) -> tuple[StageStatement, AcceptedRecord]:
    """The plan stage the statement lists for ``car``'s unit and the record it accepted there with the digest
    ``record_digest``: the stage a build's one record counts at. A statement that lacks either lists no record that
    counts."""
    unit = next((listed for listed in verified.statement.predicate.units if listed.unit == car.unit), None)
    stage = next((listed for listed in unit.stages if listed.stage == Stage.PLAN.value), None) if unit else None
    counting = (
        next((accepted for accepted in stage.accepted_records if accepted.digest == record_digest), None)
        if stage
        else None
    )
    if stage is None or counting is None:
        raise _refuse("not_the_record_that_counts")
    return stage, counting


def check_attached_layers(
    record: bytes,
    statement: bytes,
    *,
    keys: Mapping[str, SigningKey],
    signature_check: SignatureCheck,
) -> AttachedLayers:
    """The build's ``record`` and the run statement's envelope ``statement``, as the two layers attached to its image
    hold them, checked as image admission checks them. ``keys`` are the keys of the server's
    signing keys file (``trust.SigningKeysFile``), which the caller has checked is not expired (``has_expired``), and
    ``signature_check`` the reader's own signature check.

    It does not check which server and organization ran the build or how its run ended: the caller still compares
    ``statement.statement.predicate.run.server``, ``organization_id`` and ``ending`` with what it expects.

    Raises ``AttachedLayersRefusedError`` naming the first check that failed.
    """
    # Refused by size before any is hashed, as reading them would refuse them.
    if len(record) > RECORD_LIMITS.max_bytes:
        raise _refuse("record_unreadable")
    if len(statement) > MAX_RUN_STATEMENT_BYTES:
        raise AttachedLayersRefusedError(
            "run_statement_not_verified",
            "the run statement could not be verified: it is larger than a run statement may be",
        )
    record_layer = LayerRef(digest=digest(record), size=len(record))
    car = read_record_layer(record, record_layer)
    verified = verify_statement_layer(
        statement, LayerRef(digest=digest(statement), size=len(statement)), keys, signature_check
    )
    check_build_listed(car, verified, keys, record_layer.digest)
    return AttachedLayers(record=car, record_digest=record_layer.digest, statement=verified)
