"""The admission decision vector cases, for ``sign_run_statement_vectors.py``: ``admission/image/cases.json``.

Each case attaches the build's record and a run statement signed while the script runs to an image, and says which
reason ``admit_image`` gives it. The script checks that the decision's reason is the one the case declares, then writes
every field of the decision. The base is the build ``records/image/tracked_run_build.json``; each case changes one
thing of it, and one fails two checks to show that the first decides.
"""

from __future__ import annotations

import copy
import json
from collections.abc import Mapping
from typing import Any

from attached_build_record_vectors import manifest_document, subject_of
from es256 import verify_es256
from image_admission_records import build_with_a_failed_check, build_with_gaps_in_its_evidence
from run_statement_vector_builders import OTHER_DIGEST, Edit, Signer, ended_for, final_is, payload_of, sets

from iltero_schemas.admission import admit_image
from iltero_schemas.canonical import canonical_bytes, digest, digest_of
from iltero_schemas.models.common.car import CAR
from iltero_schemas.models.common.run_statement import RunClosePredicate
from iltero_schemas.models.common.run_statement_subjects import StatementSubject
from iltero_schemas.models.image.naming import OCI_INDEX_MEDIA_TYPE
from iltero_schemas.models.image.platform_manifest import OCI_MANIFEST_MEDIA_TYPE
from iltero_schemas.statement import run_statement_payload
from iltero_schemas.trust import SigningKey
from iltero_schemas.vectors.kept_files import kept_files_by_digest
from iltero_schemas.vectors.paths import VECTORS
from iltero_schemas.vectors.vector_accepted_records import stand_in_record
from iltero_schemas.vectors.vector_admission import case_inputs, expectations_of
from iltero_schemas.vectors.vector_run_statements import (
    ANOTHER_ORGANIZATION_ID,
    CI_JOB,
    VECTOR_ORGANIZATION_ID,
    vector_run_statement_predicate,
)
from iltero_schemas.vectors.vector_sample_runs import CI_JOB_REPOSITORIES
from iltero_schemas.vectors.vector_signing_keys import DEVELOPMENT_SERVER

BUILD = "image/tracked_run_build.json"
SCAN = "image/tracked_run_external_scan.json"
DEPLOY = "image/tracked_run_deploy_rolled_out.json"
LOCAL_BUILD = "image/local_run_build.json"
# The second unit of the two-unit build, whose record no case holds: its statement lists it beside the build's unit.
SECOND_UNIT = "worker"
# What the server says of the policy results of a build it could not decide again.
UNDECIDED = "server_could_not_evaluate"
BASE_EXPECTATIONS: dict[str, Any] = {
    "server": DEVELOPMENT_SERVER,
    "organization_id": VECTOR_ORGANIZATION_ID,
    "allowed_sources": [
        {
            "ci_provider": CI_JOB["ci_provider"],
            "ci_instance": CI_JOB["ci_instance"],
            "repository_id": CI_JOB_REPOSITORIES["image_release"]["repository_id"],
        }
    ],
    "allowed_pipeline_definitions": None,
    "required_assertions": None,
    "require_policy_results_decided_again": False,
}
# The decision's fields the cases keep, in the order they are written.
DECISION_FIELDS = (
    "admitted",
    "reason",
    "sentence",
    "image_digest",
    "expectations_digest",
    "run_id",
    "record_digest",
    "key_id",
    "run_ended_at",
    "matched",
)


def _document(path: str) -> dict[str, Any]:
    document: dict[str, Any] = json.loads((VECTORS / "records" / path).read_bytes())
    return document


def _payload_of_document(document: dict[str, Any], edit: Edit | None = None) -> bytes:
    """The payload of the statement of the build ``document`` (a record derived from ``BUILD``, which kept the same
    evaluation inputs), changed by ``edit`` first."""
    car = CAR.model_validate(document)
    record_digest = digest(canonical_bytes(document))
    predicate = vector_run_statement_predicate(car, record_digest, kept_files_by_digest(BUILD))
    subjects = [{"name": car.unit, "digest": {"sha256": record_digest.removeprefix("sha256:")}}]
    if edit is not None:
        edit(predicate, subjects)
    predicate["settings_digest"] = digest_of(predicate["settings"])
    return run_statement_payload(
        [StatementSubject.model_validate(subject) for subject in subjects], RunClosePredicate.model_validate(predicate)
    ).payload


class _Cases:
    """The cases being written: the signers, the trust sets, and every case so far."""

    def __init__(
        self,
        signer: Signer,
        trust_sets: Mapping[str, Mapping[str, SigningKey]],
    ) -> None:
        self.signer = signer
        self.trust_sets = trust_sets
        self.cases: list[dict[str, Any]] = []
        build = _document(BUILD)
        self.index = build["change"]["image"]["digest"]
        self.platform = build["change"]["platform_digests"][0]
        self.assertion_digests = sorted(event["assertion"]["digest"] for event in build["events"])
        self.unit = build["unit"]
        self.statement = signer.envelope(payload_of({"record": BUILD}))

    def add(
        self,
        name: str,
        reason: str,
        *,
        envelope: dict[str, Any] | None = None,
        record: str | dict[str, Any] = BUILD,
        manifest_of: str | dict[str, Any] | None = None,
        image: str | None = None,
        media_type: str = OCI_INDEX_MEDIA_TYPE,
        expectations: dict[str, Any] | None = None,
        trust_set: str = "development",
        artifact_type: str | None = None,
    ) -> None:
        """Add the case ``name``, which must give ``reason``: ``record`` attached to ``image`` with ``envelope`` (the
        build's statement by default), the manifest naming ``manifest_of`` as its record layer (``record`` by
        default)."""
        image = image or self.index
        layered = manifest_of if manifest_of is not None else record
        layer = (VECTORS / "records" / layered).read_bytes() if isinstance(layered, str) else canonical_bytes(layered)
        statement = envelope or self.statement
        manifest = manifest_document(subject_of(image, media_type), layer, canonical_bytes(statement))
        if artifact_type is not None:
            manifest["artifactType"] = artifact_type
        case: dict[str, Any] = {"name": name, "image_digest": image, "manifest": manifest}
        case["record_vector" if isinstance(record, str) else "record"] = record
        case |= {
            "run_statement": statement,
            "expectations": expectations or BASE_EXPECTATIONS,
            "trust_set": trust_set,
        }
        manifest_bytes, record_bytes, statement_bytes = case_inputs(case)
        decision = admit_image(
            image,
            manifest_bytes,
            record_bytes,
            statement_bytes,
            expectations_of(case["expectations"]),
            keys=self.trust_sets[trust_set],
            signature_check=verify_es256,
        )
        if decision.reason != reason:
            raise ValueError(f"the case {name} gives {decision.reason}, not {reason}: {decision.sentence}")
        case["expected"] = {field: getattr(decision, field) for field in DECISION_FIELDS}
        self.cases.append(case)


def _with_a_second_unit(predicate: dict[str, Any], subjects: list[dict[str, Any]]) -> None:
    """The run built a second unit, ``SECOND_UNIT``, in the same job as the first: its stages are the first unit's,
    with a record of its own (one no vector holds) that counts, and its subject names that record."""
    record = digest_of(f"the record of the unit {SECOND_UNIT}")
    second = copy.deepcopy(predicate["units"][0]) | {"unit": SECOND_UNIT}
    for stage in second["stages"]:
        stage["accepted_records"] = [
            stand_in_record(
                record, counts=True, decided_again="same_results", scanner_results="not_counted_for_this_activity"
            )
        ]
    predicate["units"].append(second)
    predicate["run"]["units"].append(SECOND_UNIT)
    subjects.append({"name": SECOND_UNIT, "digest": {"sha256": record.removeprefix("sha256:")}})


def _allowed_definition() -> dict[str, Any]:
    """The pipeline definition the build's job ran from, as an allowed entry: the file at its Git reference."""
    build = _document(BUILD)
    predicate = vector_run_statement_predicate(
        CAR.model_validate(build), digest(canonical_bytes(build)), kept_files_by_digest(BUILD)
    )
    definition = predicate["units"][0]["stages"][0]["ci_job"]["job_definition"]
    return {key: definition[key] for key in ("repository", "path", "ref")} | {"commit": None}


def _strict(assertions: list[str], **changed: Any) -> dict[str, Any]:
    """Expectations that name the build's pipeline definition and assertions, and ask for the policy results decided
    again."""
    return {
        **BASE_EXPECTATIONS,
        "allowed_pipeline_definitions": [_allowed_definition()],
        "required_assertions": assertions,
        "require_policy_results_decided_again": True,
        **changed,
    }


def admission_cases(
    signer: Signer,
    run_list: dict[str, Any],
    trust_sets: Mapping[str, Mapping[str, SigningKey]],
) -> list[dict[str, Any]]:
    """Every case of ``admission/image/cases.json``; ``signer`` signs the statements as the development key, and
    ``run_list`` is the envelope of a run list signed with the same key."""
    made = _Cases(signer, trust_sets)
    strict = _strict(made.assertion_digests)
    made.add("admitted_by_the_index_digest", "admitted", expectations=strict)
    made.add(
        "admitted_by_a_platform_digest",
        "admitted",
        image=made.platform,
        media_type=OCI_MANIFEST_MEDIA_TYPE,
        expectations=strict,
    )
    made.add("admitted_with_no_pipeline_definitions_or_assertions_named", "admitted")
    made.add(
        "admitted_from_a_run_of_two_units",
        "admitted",
        envelope=signer.envelope(payload_of({"record": BUILD}, _with_a_second_unit)),
    )
    made.add("attached_record_of_another_artifact_type", "attached_record_unreadable", artifact_type="text/plain")
    gaps = build_with_gaps_in_its_evidence(_document(BUILD))
    made.add("record_that_is_not_the_layer_the_manifest_names", "record_unreadable", record=gaps, manifest_of=BUILD)
    made.add(
        "statement_signed_with_a_revoked_key",
        "run_statement_not_verified",
        trust_set="development_key_revoked",
    )
    made.add(
        "run_list_given_as_the_run_statement",
        "run_statement_not_verified",
        envelope=run_list,
    )
    made.add(
        "build_whose_assertion_bundle_key_the_signing_keys_file_does_not_list",
        "bundle_signing_key_not_held",
        trust_set="assertion_bundle_key_not_listed",
    )
    made.add(
        "build_whose_assertion_bundle_was_signed_with_a_revoked_key",
        "bundle_signing_key_revoked",
        trust_set="assertion_bundle_key_revoked",
    )
    made.add(
        "the_revoked_key_of_the_assertion_bundle_decides_before_the_server",
        "bundle_signing_key_revoked",
        trust_set="assertion_bundle_key_revoked",
        expectations={**BASE_EXPECTATIONS, "server": "other.example"},
    )
    made.add("build_on_another_server", "another_server", expectations={**BASE_EXPECTATIONS, "server": "other.example"})
    made.add(
        "build_for_another_organization",
        "another_organization",
        expectations={**BASE_EXPECTATIONS, "organization_id": ANOTHER_ORGANIZATION_ID},
    )
    for name, record in (("scan_of_an_external_image", SCAN), ("deploy_of_an_image", DEPLOY)):
        envelope = signer.envelope(payload_of({"record": record}))
        image = _document(record)["change"].get("image", {}).get("digest", OTHER_DIGEST)
        made.add(f"record_of_a_{name}", "not_an_image_build", record=record, envelope=envelope, image=image)
    made.add(
        "run_abandoned",
        "run_abandoned",
        envelope=signer.envelope(payload_of({"record": BUILD}, ended_for("idle", "failed"))),
    )
    local = _document(LOCAL_BUILD)
    made.add(
        "record_of_a_run_the_tool_opened",
        "run_statement_does_not_hold",
        record=LOCAL_BUILD,
        envelope=signer.envelope(payload_of({"record": LOCAL_BUILD})),
        image=local["change"]["image"]["digest"],
    )
    record_digest = digest(canonical_bytes(_document(BUILD)))
    earlier = stand_in_record(
        record_digest, counts=False, decided_again="same_results", scanner_results="not_counted_for_this_activity"
    )
    earlier_copy = signer.envelope(payload_of({"record": BUILD}, final_is(OTHER_DIGEST, also=[earlier])))
    made.add("an_earlier_copy_a_later_record_replaced", "not_the_record_that_counts", envelope=earlier_copy)
    unanswered = {"unit": made.unit, "stage": "plan", "assertion": _document(BUILD)["events"][0]["assertion"]["id"]}
    made.add(
        "run_left_a_result_unanswered",
        "run_left_gaps",
        envelope=signer.envelope(payload_of({"record": BUILD}, sets({"/gaps/unanswered_results": [unanswered]}))),
    )
    unaccepted = {
        "unit": made.unit,
        "stage": "plan",
        "document": "image_index",
        "evidence_ref": "plan/image-index.json",
        "reason": "not_received",
        "received_digest": None,
    }
    made.add(
        "run_left_a_document_unaccepted",
        "run_left_gaps",
        envelope=signer.envelope(payload_of({"record": BUILD}, sets({"/gaps/documents_never_accepted": [unaccepted]}))),
    )
    other_source = {**BASE_EXPECTATIONS["allowed_sources"][0], "repository_id": "7002"}
    made.add(
        "build_in_another_repository",
        "source_not_allowed",
        expectations={**BASE_EXPECTATIONS, "allowed_sources": [other_source]},
    )
    other_definition = {**_allowed_definition(), "path": ".github/workflows/release.yml"}
    made.add(
        "build_from_another_pipeline_definition",
        "pipeline_definition_not_allowed",
        expectations={**BASE_EXPECTATIONS, "allowed_pipeline_definitions": [other_definition]},
    )
    made.add(
        "assertion_the_build_was_not_required_to_evaluate",
        "expected_assertion_not_required",
        expectations={**BASE_EXPECTATIONS, "required_assertions": [OTHER_DIGEST]},
    )
    made.add(
        "policy_results_the_server_could_not_decide_again",
        "policy_results_not_decided_again",
        envelope=signer.envelope(
            payload_of(
                {"record": BUILD},
                sets({"/units/0/stages/0/accepted_records/0/policy_results_decided_again": UNDECIDED}),
            )
        ),
        expectations={**BASE_EXPECTATIONS, "require_policy_results_decided_again": True},
    )
    failed = build_with_a_failed_check(_document(BUILD))
    failed_statement = signer.envelope(_payload_of_document(failed))
    made.add("build_whose_checks_were_not_all_met", "verdict_not_met", record=failed, envelope=failed_statement)
    made.add(
        "build_whose_evidence_has_gaps",
        "evidence_has_gaps",
        record=gaps,
        envelope=signer.envelope(_payload_of_document(gaps)),
    )
    made.add("image_the_record_does_not_name", "another_image", image=OTHER_DIGEST)
    made.add(
        "the_first_failing_check_decides",
        "source_not_allowed",
        record=failed,
        envelope=failed_statement,
        expectations={**BASE_EXPECTATIONS, "allowed_sources": [other_source]},
    )
    made.add(
        "the_check_of_the_attached_layers_decides_before_the_server",
        "not_the_record_that_counts",
        envelope=earlier_copy,
        expectations={**BASE_EXPECTATIONS, "server": "other.example"},
    )
    return made.cases
