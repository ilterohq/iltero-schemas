"""Deciding whether to admit an image a tracked build checked: each reason, in the order the checks run."""

from __future__ import annotations

import dataclasses
import json
import sys
from collections.abc import Mapping
from typing import Any, TypeVar

import pytest
from pydantic import BaseModel

from iltero_schemas.admission import (
    ADMISSION_REASONS,
    AdmissionDecision,
    AdmissionExpectations,
    admit_image,
)
from iltero_schemas.admission.image.attached_layers import AttachedLayersRefusedError, check_build_listed, plan_stage_of
from iltero_schemas.admission.image.decision import SENTENCES
from iltero_schemas.canonical import canonical_bytes, digest
from iltero_schemas.models.common.car import CAR
from iltero_schemas.models.common.coverage import Coverage, stage_outcome
from iltero_schemas.models.image.platform_manifest import OCI_MANIFEST_MEDIA_TYPE
from iltero_schemas.statement import VerifiedRunStatement, verify_run_statement
from iltero_schemas.trust import SigningKey
from iltero_schemas.vectors.vector_admission import ADMISSION_CASES, case_inputs, expectations_of
from iltero_schemas.vectors.vector_signing_keys import SERVER_KEY_ID
from iltero_schemas.vectors.vector_trust_sets import RUN_STATEMENT_TRUST_SETS, vector_trust_sets
from tests.conftest import ROOT, VECTORS
from tests.server_runs import verify_es256
from tests.statements import Signer, statement_document, statement_parts

sys.path.insert(0, str(ROOT / "scripts"))
from attached_build_record_vectors import manifest_document, subject_of  # noqa: E402

Model = TypeVar("Model", bound=BaseModel)
CASES: dict[str, dict[str, Any]] = {
    case["name"]: case for case in json.loads(ADMISSION_CASES.read_text(encoding="utf-8"))
}
TRUST_SETS = vector_trust_sets(RUN_STATEMENT_TRUST_SETS)
BUILD = "image/tracked_run_build.json"
OPERATOR_SERVER = "iltero.operator.example"


def _with(model: Model, **fields: Any) -> Model:
    """``model`` with ``fields`` changed, as written, so a changed set is exactly the set given."""
    return model.model_copy(update=fields)


def _decide(
    name: str,
    *,
    expectations: AdmissionExpectations | None = None,
    trust: Mapping[str, SigningKey] | None = None,
    inputs: tuple[bytes, bytes, bytes] | None = None,
    image: str | None = None,
) -> AdmissionDecision:
    """The decision the case ``name`` gives, with the expectations, trust set, inputs or image asked about changed."""
    case = CASES[name]
    manifest, record, statement = inputs or case_inputs(case)
    return admit_image(
        image or case["image_digest"],
        manifest,
        record,
        statement,
        expectations or expectations_of(case["expectations"]),
        keys=trust if trust is not None else TRUST_SETS[case["trust_set"]],
        signature_check=verify_es256,
    )


def _refused(name: str, reason: str) -> AdmissionDecision:
    """The decision of the case ``name``, which gives ``reason`` and its fixed sentence, admits nothing and names no
    image it matched."""
    decision = _decide(name)
    assert (decision.reason, decision.admitted, decision.matched) == (reason, False, None)
    if decision.reason in SENTENCES:
        assert decision.sentence.startswith(SENTENCES[decision.reason].split(":")[0])
    return decision


def test_admitted_by_the_index_digest() -> None:
    decision = _decide("admitted_by_the_index_digest")
    assert (decision.admitted, decision.reason, decision.matched) == (True, "admitted", "image")
    assert decision.key_id == SERVER_KEY_ID
    assert decision.sentence == (
        f"admitted: the run statement signed by {SERVER_KEY_ID} lists this build's record as accepted; the "
        "record states the checks the server required were met and its evidence whole"
    )
    assert decision.image_digest == CASES["admitted_by_the_index_digest"]["image_digest"]
    assert decision.record_digest == digest(case_inputs(CASES["admitted_by_the_index_digest"])[1])
    assert decision.run_id is not None and decision.run_ended_at is not None


def test_admitted_by_a_platform_digest() -> None:
    decision = _decide("admitted_by_a_platform_digest")
    assert (decision.admitted, decision.matched) == (True, "platform_image")
    assert decision.image_digest != CASES["admitted_by_the_index_digest"]["image_digest"]


def test_admitted_with_no_required_assertions_named() -> None:
    expectations = expectations_of(CASES["admitted_with_no_pipeline_definitions_or_assertions_named"]["expectations"])
    assert expectations.required_assertions is None and expectations.allowed_pipeline_definitions is None
    assert _decide("admitted_with_no_pipeline_definitions_or_assertions_named").admitted


def test_attached_record_unreadable() -> None:
    decision = _refused("attached_record_of_another_artifact_type", "attached_record_unreadable")
    assert decision.sentence == "the attached build record's artifact type is not that of a build's record"
    assert (decision.run_id, decision.record_digest, decision.key_id, decision.run_ended_at) == (None,) * 4


def test_record_unreadable() -> None:
    decision = _refused("record_that_is_not_the_layer_the_manifest_names", "record_unreadable")
    assert decision.sentence == "the attached record is not the layer it names, or is not a record"
    assert decision.key_id is None


def test_a_record_the_model_refuses_is_unreadable_though_it_is_the_layer_it_names() -> None:
    manifest, record, statement = case_inputs(CASES["admitted_by_the_index_digest"])
    document = json.loads(record)
    document["verdict"]["value"] = "not_met"
    changed = canonical_bytes(document)
    layers = json.loads(manifest)
    layers["layers"][0] = {**layers["layers"][0], "digest": digest(changed), "size": len(changed)}
    decision = _decide("admitted_by_the_index_digest", inputs=(canonical_bytes(layers), changed, statement))
    assert decision.reason == "record_unreadable"


def test_a_statement_that_is_not_the_layer_the_manifest_names_does_not_verify() -> None:
    manifest, record, statement = case_inputs(CASES["admitted_by_the_index_digest"])
    decision = _decide("admitted_by_the_index_digest", inputs=(manifest, record, statement + b" "))
    assert decision.reason == "run_statement_not_verified"
    assert decision.sentence == "the run statement could not be verified: it is not the layer it names"


def test_run_statement_not_verified() -> None:
    decision = _decide("statement_signed_with_a_revoked_key")
    assert decision.reason == "run_statement_not_verified"
    assert decision.sentence.startswith("the run statement could not be verified: the run statement's key is revoked")
    assert decision.key_id is None


def test_an_image_whose_assertion_bundle_was_signed_with_a_revoked_key_is_not_admitted() -> None:
    refused = _decide("build_whose_assertion_bundle_was_signed_with_a_revoked_key")
    assert (refused.admitted, refused.reason) == (False, "bundle_signing_key_revoked")
    assert (
        "dev-signing-key-vectors" in refused.sentence and "2026-11-27T00:00:00Z (key_compromised)" in refused.sentence
    )
    assert refused.sentence.endswith("build the image again in a new tracked run")


def test_an_image_whose_assertion_bundle_was_signed_with_a_key_retired_since_is_admitted() -> None:
    held = TRUST_SETS["development"]
    key = dataclasses.replace(held["dev-signing-key-vectors"], status="retired", retired_at="2026-11-26T00:00:00Z")
    assert _decide("admitted_by_the_index_digest", trust={**held, key.key_id: key}).admitted


def test_a_revoked_key_is_not_admitted() -> None:
    revoked = _decide("statement_signed_with_a_revoked_key")
    assert (revoked.admitted, revoked.reason) == (False, "run_statement_not_verified")
    assert revoked.sentence.startswith("the run statement could not be verified: the run statement's key is revoked")
    assert _decide("admitted_by_the_index_digest").admitted


def test_a_run_list_signed_with_the_same_key_is_not_a_run_statement() -> None:
    decision = _decide("run_list_given_as_the_run_statement")
    assert decision.reason == "run_statement_not_verified"
    assert decision.sentence.startswith(
        "the run statement could not be verified: the envelope's payload is not a run statement this contract reads"
    )


def _operator_inputs() -> tuple[tuple[bytes, bytes, bytes], Signer]:
    """The build's inputs with a run statement an operator's key signs, naming the operator's server."""
    manifest, record, _statement = case_inputs(CASES["admitted_by_the_index_digest"])
    subjects, predicate = statement_parts(BUILD)
    predicate["run"]["server"] = OPERATOR_SERVER
    signer = Signer()
    statement = signer.envelope(canonical_bytes(statement_document(subjects, predicate)), key_id="operator-signing-key")
    layers = json.loads(manifest)
    layers["layers"][1] = {**layers["layers"][1], "digest": digest(statement), "size": len(statement)}
    return (canonical_bytes(layers), record, statement), signer


def test_a_build_of_another_server_is_admitted_only_with_that_servers_keys() -> None:
    inputs, signer = _operator_inputs()
    key_id = "operator-signing-key"
    key = dataclasses.replace(signer.key(key_id=key_id), server=OPERATOR_SERVER)
    # The build's checks came in a bundle signed by a key of the same server, which the record names.
    bundle_key_id = json.loads(case_inputs(CASES["admitted_by_the_index_digest"])[1])["stages"]["plan"]["execution"][
        "bundle"
    ]["key_id"]
    bundle_key = dataclasses.replace(signer.key(key_id=bundle_key_id), server=OPERATOR_SERVER)
    keys = {key_id: key, bundle_key_id: bundle_key}
    expectations = _with(
        expectations_of(CASES["admitted_by_the_index_digest"]["expectations"]),
        server=OPERATOR_SERVER,
        allowed_pipeline_definitions=None,
        required_assertions=None,
    )
    without = _decide("admitted_by_the_index_digest", inputs=inputs, expectations=expectations, trust={})
    assert (without.admitted, without.reason) == (False, "run_statement_not_verified")
    assert (
        without.sentence
        == "the run statement could not be verified: the run statement's signature was not checked: the signing keys "
        "file given does not list the key it names (operator-signing-key), or no such file was given"
    )
    given = _decide(
        "admitted_by_the_index_digest",
        inputs=inputs,
        expectations=expectations,
        trust=keys,
    )
    assert (given.admitted, given.key_id) == (True, key_id)


def test_another_server() -> None:
    decision = _refused("build_on_another_server", "another_server")
    assert decision.sentence == "the build ran on another server than the one this check admits"
    assert decision.key_id == SERVER_KEY_ID


def test_another_organization() -> None:
    decision = _refused("build_for_another_organization", "another_organization")
    assert decision.sentence == "the build ran for another organization than the one this check admits"


def test_not_an_image_build() -> None:
    for name in ("record_of_a_scan_of_an_external_image", "record_of_a_deploy_of_an_image"):
        decision = _refused(name, "not_an_image_build")
        assert decision.sentence == "the record is not one of an image build"


def test_run_abandoned() -> None:
    assert _refused("run_abandoned", "run_abandoned").sentence == "the build's run was abandoned"


def test_run_statement_does_not_hold() -> None:
    decision = _refused("record_of_a_run_the_tool_opened", "run_statement_does_not_hold")
    assert decision.sentence == (
        "the run statement does not hold for the record: the record says the server did not open its run"
    )


def test_a_record_of_a_run_the_tool_opened_is_not_admitted() -> None:
    assert not _decide("record_of_a_run_the_tool_opened").admitted


def test_not_the_record_that_counts() -> None:
    decision = _refused("an_earlier_copy_a_later_record_replaced", "not_the_record_that_counts")
    assert decision.sentence == "the record is not the one that counts for its unit"


def test_an_earlier_copy_is_not_admitted() -> None:
    assert not _decide("an_earlier_copy_a_later_record_replaced").admitted


def test_run_left_gaps() -> None:
    for name in ("run_left_a_result_unanswered", "run_left_a_document_unaccepted"):
        decision = _refused(name, "run_left_gaps")
        assert decision.sentence == "the build's run left a required result unanswered or a document unaccepted"


def test_source_not_allowed() -> None:
    decision = _refused("build_in_another_repository", "source_not_allowed")
    assert decision.sentence == "the build ran in a repository this check does not allow"


def test_a_source_is_the_ci_system_its_instance_and_the_repositorys_id_together() -> None:
    base = expectations_of(CASES["admitted_by_the_index_digest"]["expectations"])
    (source,) = base.allowed_sources
    for changed in (
        _with(source, ci_instance="github.example.com"),
        _with(source, repository_id="7002"),
    ):
        decision = _decide(
            "admitted_by_the_index_digest", expectations=_with(base, allowed_sources=frozenset({changed}))
        )
        assert decision.reason == "source_not_allowed"
    both = _with(base, allowed_sources=frozenset({source, _with(source, repository_id="1")}))
    assert _decide("admitted_by_the_index_digest", expectations=both).admitted


def test_pipeline_definition_not_allowed() -> None:
    decision = _refused("build_from_another_pipeline_definition", "pipeline_definition_not_allowed")
    assert decision.sentence == "the build ran from a pipeline definition this check does not allow"


def test_an_empty_list_of_allowed_pipeline_definitions_allows_none() -> None:
    base = expectations_of(CASES["admitted_by_the_index_digest"]["expectations"])
    decision = _decide(
        "admitted_by_the_index_digest", expectations=_with(base, allowed_pipeline_definitions=frozenset())
    )
    assert decision.reason == "pipeline_definition_not_allowed"


def test_expected_assertion_not_required() -> None:
    decision = _refused("assertion_the_build_was_not_required_to_evaluate", "expected_assertion_not_required")
    assert decision.sentence == "the build's record holds no evaluation of an assertion this check expects"


def test_an_expected_assertion_the_build_was_required_to_evaluate_is_admitted_beside_another() -> None:
    base = expectations_of(CASES["admitted_by_the_index_digest"]["expectations"])
    assert base.required_assertions
    one = _with(base, required_assertions=frozenset({min(base.required_assertions)}))
    assert _decide("admitted_by_the_index_digest", expectations=one).admitted
    more = _with(base, required_assertions=base.required_assertions | {"sha256:" + "0" * 64})
    assert _decide("admitted_by_the_index_digest", expectations=more).reason == "expected_assertion_not_required"


def test_policy_results_not_decided_again() -> None:
    decision = _refused("policy_results_the_server_could_not_decide_again", "policy_results_not_decided_again")
    assert decision.sentence == "the server did not decide the build's policy results again"


def test_whether_the_server_decided_the_policy_results_again_is_checked_only_when_asked() -> None:
    case = CASES["policy_results_the_server_could_not_decide_again"]
    relaxed = _with(expectations_of(case["expectations"]), require_policy_results_decided_again=False)
    assert _decide("policy_results_the_server_could_not_decide_again", expectations=relaxed).admitted


def test_verdict_not_met() -> None:
    decision = _refused("build_whose_checks_were_not_all_met", "verdict_not_met")
    assert decision.sentence == "the build's checks were not all met"


def test_evidence_has_gaps() -> None:
    decision = _refused("build_whose_evidence_has_gaps", "evidence_has_gaps")
    assert decision.sentence == "the build's evidence has gaps"


def test_a_record_with_no_required_assertion_has_gaps() -> None:
    """A stage required to evaluate no assertion gives a verdict of ``met`` and evidence with gaps, so the check of the
    evidence also refuses a build no check was required of."""
    record = json.loads((VECTORS / "records" / BUILD).read_bytes())
    coverage = record["stages"]["plan"]["coverage"]
    coverage["assertions_required"].update(value=0)
    coverage.update(assertions_evaluated=0, evaluations=0, subjects_evaluated=0, subjects_per_assertion={})
    coverage["evaluator_status_counts"] = {}
    coverage["status_counts"] = dict.fromkeys(coverage["status_counts"], 0)
    outcome = stage_outcome(Coverage.model_validate(coverage))
    assert outcome.verdict.value == "met"
    assert [gap.reason for gap in outcome.evidence_status.reasons] == ["no_assertion_required"]


def test_another_image() -> None:
    decision = _refused("image_the_record_does_not_name", "another_image")
    assert decision.sentence == "the record names another image"
    assert decision.key_id == SERVER_KEY_ID


def test_the_first_failing_check_decides() -> None:
    decision = _decide("the_first_failing_check_decides")
    assert decision.reason == "source_not_allowed"
    only_the_verdict = _decide(
        "the_first_failing_check_decides",
        expectations=expectations_of(CASES["build_whose_checks_were_not_all_met"]["expectations"]),
    )
    assert only_the_verdict.reason == "verdict_not_met"


def _manifest_of(record: bytes, statement: bytes, subject: str) -> bytes:
    return canonical_bytes(manifest_document(subject_of(subject, OCI_MANIFEST_MEDIA_TYPE), record, statement))


def test_a_manifest_naming_the_wrong_statement_is_not_the_one_the_server_signed() -> None:
    """The server's signature covers the statement, never the manifest: a manifest that names a statement another
    build's key signed for another record gives the checks of that statement."""
    _manifest, record, _statement = case_inputs(CASES["admitted_by_the_index_digest"])
    other = case_inputs(CASES["record_of_a_run_the_tool_opened"])[2]
    subject = CASES["admitted_by_the_index_digest"]["image_digest"]
    decision = _decide("admitted_by_the_index_digest", inputs=(_manifest_of(record, other, subject), record, other))
    assert decision.reason == "run_statement_does_not_hold"
    assert decision.sentence.endswith("the run statement is the statement of another run")


def test_an_image_whose_assertion_bundle_key_the_signing_keys_file_does_not_list_is_not_admitted() -> None:
    decision = _refused(
        "build_whose_assertion_bundle_key_the_signing_keys_file_does_not_list", "bundle_signing_key_not_held"
    )
    assert "does not list the key dev-signing-key-vectors" in decision.sentence
    assert decision.sentence.endswith("get the current signing keys file from the server that opened the run")


def test_an_image_whose_assertion_bundle_was_signed_with_a_key_of_another_server_is_not_admitted() -> None:
    held = TRUST_SETS["development"]
    key = dataclasses.replace(held["dev-signing-key-vectors"], server=OPERATOR_SERVER)
    decision = _decide("admitted_by_the_index_digest", trust={**held, key.key_id: key})
    assert (decision.admitted, decision.reason) == (False, "run_statement_does_not_hold")
    assert decision.sentence.endswith("signed by a key that is not one of the server that opened the run")


def test_a_record_that_does_not_count_decides_before_a_bundle_key_the_file_does_not_list() -> None:
    decision = _decide("an_earlier_copy_a_later_record_replaced", trust=TRUST_SETS["assertion_bundle_key_not_listed"])
    assert decision.reason == "not_the_record_that_counts"


def test_a_statement_that_does_not_hold_decides_before_a_bundle_key_the_file_does_not_list() -> None:
    """The comparison lists the unlisted key before the enforcement mode, and it does not hide that difference."""
    car, verified, record_digest = _read_case("admitted_by_the_index_digest")
    predicate = verified.statement.predicate
    advisory = _with(predicate, settings=_with(predicate.settings, enforcement_mode="advisory"))
    changed = dataclasses.replace(verified, statement=_with(verified.statement, predicate=advisory))
    with pytest.raises(AttachedLayersRefusedError) as refused:
        check_build_listed(car, changed, TRUST_SETS["assertion_bundle_key_not_listed"], record_digest)
    assert refused.value.reason == "run_statement_does_not_hold"
    assert refused.value.sentence.endswith("ran in another enforcement mode than the run's settings")


def test_every_reason_has_a_fixed_sentence_but_admitted_and_the_ones_that_quote_a_message() -> None:
    quoting = {
        "attached_record_unreadable",
        "run_statement_not_verified",
        "run_statement_does_not_hold",
        "bundle_signing_key_not_held",
        "bundle_signing_key_revoked",
        "admitted",
    }
    assert set(ADMISSION_REASONS) - quoting == set(SENTENCES)


def test_the_decision_is_the_same_for_the_same_inputs() -> None:
    assert _decide("admitted_by_the_index_digest") == _decide("admitted_by_the_index_digest")
    assert _decide("build_whose_checks_were_not_all_met") == _decide("build_whose_checks_were_not_all_met")


def _read_case(name: str) -> tuple[CAR, VerifiedRunStatement, str]:
    """The record, the verified run statement and the record's digest of the case ``name``."""
    case = CASES[name]
    _manifest, record, statement = case_inputs(case)
    verified = verify_run_statement(statement, TRUST_SETS[case["trust_set"]], verify_es256)
    return CAR.model_validate(json.loads(record)), verified, digest(record)


def _without(verified: VerifiedRunStatement, **units: Any) -> VerifiedRunStatement:
    """``verified`` with its first unit changed by the fields of ``units``, or, with ``units`` empty, with no unit."""
    predicate = verified.statement.predicate
    changed = [predicate.units[0].model_copy(update=units)] if units else []
    statement = verified.statement.model_copy(update={"predicate": predicate.model_copy(update={"units": changed})})
    return dataclasses.replace(verified, statement=statement)


def _refusal_of_the_plan_stage(verified: VerifiedRunStatement, car: CAR, record_digest: str) -> str:
    """The reason the plan stage lookup the check of the attached layers makes, and admission with it, refuses ``car``
    with ``verified``."""
    with pytest.raises(AttachedLayersRefusedError) as refused:
        plan_stage_of(car, verified, record_digest)
    return refused.value.reason


def test_a_statement_that_lists_no_unit_of_the_record_lists_no_record_that_counts() -> None:
    car, verified, record_digest = _read_case("admitted_by_the_index_digest")
    assert _refusal_of_the_plan_stage(_without(verified), car, record_digest) == "not_the_record_that_counts"


def test_a_statement_that_lists_no_plan_stage_for_the_unit_lists_no_record_that_counts() -> None:
    car, verified, record_digest = _read_case("admitted_by_the_index_digest")
    reason = _refusal_of_the_plan_stage(_without(verified, stages=[]), car, record_digest)
    assert reason == "not_the_record_that_counts"


def test_a_plan_stage_that_accepted_no_record_with_the_digest_lists_no_record_that_counts() -> None:
    car, verified, record_digest = _read_case("admitted_by_the_index_digest")
    stage = verified.statement.predicate.units[0].stages[0].model_copy(update={"accepted_records": []})
    reason = _refusal_of_the_plan_stage(_without(verified, stages=[stage]), car, record_digest)
    assert reason == "not_the_record_that_counts"


def test_a_record_whose_digest_is_not_the_one_the_manifest_names_is_not_the_record_that_counts() -> None:
    car, verified, record_digest = _read_case("admitted_by_the_index_digest")
    check_build_listed(car, verified, TRUST_SETS["development"], record_digest)
    with pytest.raises(AttachedLayersRefusedError) as refused:
        check_build_listed(car, verified, TRUST_SETS["development"], "sha256:" + "0" * 64)
    assert (refused.value.reason, refused.value.sentence) == (
        "not_the_record_that_counts",
        SENTENCES["not_the_record_that_counts"],
    )
