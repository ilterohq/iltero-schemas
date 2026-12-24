"""Approvals and earlier evaluations: each names what it covers, and says what it cannot show."""

from __future__ import annotations

import json
from typing import Any

import pytest
from pydantic import TypeAdapter, ValidationError

from iltero_schemas.models.common.checked_content import CheckedPlan
from iltero_schemas.models.common.server_held_parts import (
    MAX_ROLES,
    Approval,
    EarlierEvaluation,
    RefusedAttestation,
    VerifiedAttestation,
    VerifiedSource,
)
from tests.conftest import VECTORS

RUN_ID = "99b4f87b-c9e7-5eeb-a02b-9849b7f6a5fb"
POLICY_VERSION = "5e6f7a8b-9c0d-4e1f-8a2b-3c4d5e6f7a8b"
OF_RUN: dict[str, Any] = {
    "id": "apr_0001",
    "actor": {"provider": "github", "id": "583232", "account_kind": "user"},
    "roles": [],
    "status": "approved",
    "subject": {"kind": "run", "id": RUN_ID},
    "method": "ci_deployment_review",
    "independence": "independent",
    "authorship": "not_an_author",
    "policy_version": None,
    "timestamp": "2026-09-22T13:05:30.000Z",
    "reviewer_configuration": {"outcome": "no_reviewers_required", "read_at": "2026-09-22T13:05:30.000Z"},
    "bound_to": {"ci_run_id": "11223344", "ci_run_attempt": 1, "ci_job_id": "31400000001"},
}
OF_CHANGE: dict[str, Any] = {
    **OF_RUN,
    "actor": {"provider": "iltero_user_id", "id": "3f2a1b4c-5d6e-4f70-8a9b-1c2d3e4f5a6b", "account_kind": "user"},
    "roles": ["security"],
    "subject": {"kind": "change", "digest": "sha256:" + "4" * 64},
    "method": "iltero_review",
    "bound_to": None,
}
APPROVAL: TypeAdapter[Any] = TypeAdapter(Approval)


@pytest.mark.parametrize("approval", [OF_RUN, OF_CHANGE], ids=["of a run", "of a change"])
def test_an_approval_names_what_it_approves(approval: dict[str, Any]) -> None:
    APPROVAL.validate_python(approval)


@pytest.mark.parametrize(
    ("changes", "message"),
    [
        ({"subject": {"kind": "plan", "id": RUN_ID}}, "does not match any of the expected tags"),
        ({"subject": {"kind": "run", "id": "9876543"}}, "String should match pattern"),
        ({"subject": {"kind": "change"}}, "digest"),
        ({"status": "pending"}, "Input should be 'approved'"),
        ({"method": "github_review"}, "Input should be"),
    ],
    ids=["an unknown kind", "a CI run id", "a change with no digest", "not approved", "a vendor method"],
)
def test_an_approval_that_does_not_name_what_it_approves_is_refused(changes: dict[str, Any], message: str) -> None:
    with pytest.raises(ValidationError, match=message):
        APPROVAL.validate_python({**OF_RUN, **changes})


@pytest.mark.parametrize("kind", ["user", "machine_user", "app"])
def test_an_approval_names_its_approvers_account_kind(kind: str) -> None:
    approval = APPROVAL.validate_python({**OF_RUN, "actor": {**OF_RUN["actor"], "account_kind": kind}})
    assert approval.actor.account_kind == kind


@pytest.mark.parametrize("changes", [{"account_kind": "bot"}, {"account_kind": None}], ids=["another kind", "no kind"])
def test_an_approval_without_an_account_kind_is_refused(changes: dict[str, Any]) -> None:
    actor = {**OF_RUN["actor"], **changes}
    with pytest.raises(ValidationError, match="account_kind"):
        APPROVAL.validate_python({**OF_RUN, "actor": actor})
    del actor["account_kind"]
    with pytest.raises(ValidationError, match="account_kind"):
        APPROVAL.validate_python({**OF_RUN, "actor": actor})


@pytest.mark.parametrize("authorship", ["not_an_author", "could_not_tell"])
def test_an_authorship_that_is_not_permitted_by_policy_names_no_policy(authorship: str) -> None:
    APPROVAL.validate_python({**OF_RUN, "authorship": authorship})
    with pytest.raises(ValidationError, match="names the policy version exactly when"):
        APPROVAL.validate_python({**OF_RUN, "authorship": authorship, "policy_version": POLICY_VERSION})


def test_an_approval_by_an_author_the_policy_permits_names_the_policy_version() -> None:
    permitted = {**OF_RUN, "authorship": "author_permitted_by_policy"}
    APPROVAL.validate_python({**permitted, "policy_version": POLICY_VERSION})
    with pytest.raises(ValidationError, match="names the policy version exactly when"):
        APPROVAL.validate_python(permitted)


def test_a_self_approval_by_an_author_both_permitted_names_one_policy_version() -> None:
    both = {**OF_RUN, "independence": "self_permitted_by_policy", "authorship": "author_permitted_by_policy"}
    APPROVAL.validate_python({**both, "policy_version": POLICY_VERSION})
    with pytest.raises(ValidationError, match="names the policy version exactly when"):
        APPROVAL.validate_python(both)


def test_an_approval_without_an_authorship_or_with_another_value_is_refused() -> None:
    without = {key: value for key, value in OF_RUN.items() if key != "authorship"}
    with pytest.raises(ValidationError, match="authorship"):
        APPROVAL.validate_python(without)
    with pytest.raises(ValidationError, match="authorship"):
        APPROVAL.validate_python({**OF_RUN, "authorship": "author"})


@pytest.mark.parametrize("approval", [OF_RUN, OF_CHANGE], ids=["of a run", "of a change"])
def test_an_independence_the_server_could_not_tell_names_no_policy(approval: dict[str, Any]) -> None:
    APPROVAL.validate_python({**approval, "independence": "could_not_tell"})
    with pytest.raises(ValidationError, match="names the policy version exactly when"):
        APPROVAL.validate_python(
            {
                **approval,
                "independence": "could_not_tell",
                "policy_version": "5e6f7a8b-9c0d-4e1f-8a2b-3c4d5e6f7a8b",
            }
        )


@pytest.mark.parametrize("approval", [OF_RUN, OF_CHANGE], ids=["of a run", "of a change"])
def test_a_self_approval_names_the_policy_version_that_permitted_it(approval: dict[str, Any]) -> None:
    APPROVAL.validate_python(
        {
            **approval,
            "independence": "self_permitted_by_policy",
            "policy_version": "5e6f7a8b-9c0d-4e1f-8a2b-3c4d5e6f7a8b",
        }
    )
    for changes in (
        {"independence": "self_permitted_by_policy"},
        {"policy_version": "5e6f7a8b-9c0d-4e1f-8a2b-3c4d5e6f7a8b"},
    ):
        with pytest.raises(ValidationError, match="names the policy version exactly when"):
            APPROVAL.validate_python({**approval, **changes})


@pytest.mark.parametrize(
    "approval",
    [{**OF_RUN, "bound_to": None}, {**OF_CHANGE, "bound_to": OF_RUN["bound_to"]}],
    ids=["a CI deployment review naming no job", "a review in Iltero naming a job"],
)
def test_an_approval_names_the_ci_job_it_approved_exactly_when_a_ci_deployment_review_gave_it(
    approval: dict[str, Any],
) -> None:
    with pytest.raises(
        ValidationError, match="names the CI job it approved exactly when a CI deployment review gave it"
    ):
        APPROVAL.validate_python(approval)


def test_an_approval_a_ci_deployment_review_gave_names_no_role() -> None:
    with pytest.raises(ValidationError, match="names no role"):
        APPROVAL.validate_python({**OF_RUN, "roles": ["security"]})
    with pytest.raises(ValidationError, match=f"at most {MAX_ROLES}"):
        APPROVAL.validate_python({**OF_CHANGE, "roles": ["security"] * (MAX_ROLES + 1)})


def test_an_approval_made_in_iltero_naming_an_iltero_user_is_read() -> None:
    approval = Approval.model_validate(OF_CHANGE)
    assert approval.actor.provider == "iltero_user_id"
    assert approval.actor.id == OF_CHANGE["actor"]["id"]


def test_a_ci_deployment_review_naming_an_iltero_user_is_refused() -> None:
    message = "names the approver's account at the CI system, never an Iltero user id"
    with pytest.raises(ValidationError, match=message):
        APPROVAL.validate_python({**OF_RUN, "actor": OF_CHANGE["actor"]})


def test_an_approval_made_in_iltero_naming_a_github_account_is_refused() -> None:
    message = "an approval made in Iltero names the approver by their Iltero user id in the organization"
    with pytest.raises(ValidationError, match=message):
        APPROVAL.validate_python({**OF_CHANGE, "actor": OF_RUN["actor"]})


def test_an_approval_made_in_iltero_naming_the_provider_iltero_is_refused() -> None:
    with pytest.raises(ValidationError, match="Input should be 'github' or 'iltero_user_id'"):
        APPROVAL.validate_python({**OF_CHANGE, "actor": {**OF_CHANGE["actor"], "provider": "iltero"}})


CHECKED_PLAN = {"kind": "plan", "digest": "sha256:" + "8" * 64, "digest_version": "redacted-1", "tool": "terraform"}
EARLIER = {
    "id": "aevt_0001",
    "assertion": {"id": "ILT.IAC.RESOURCE.AWS.RDS.STORAGE_ENCRYPTED", "version": "1.0.0"},
    "stage": "plan",
    "subject": {"kind": "resource", "key": "sha256:" + "5" * 64},
    "result": {"status": "pass", "decided_by": ["checkov", "opa"]},
    "checked_content": CHECKED_PLAN,
    "observed_at": "2026-09-22T13:00:13.568Z",
}


def test_an_earlier_evaluation_names_its_assertion_stage_subject_and_result() -> None:
    EarlierEvaluation.model_validate(EARLIER)


@pytest.mark.parametrize(
    ("decided_by", "message"),
    [([], "at least 1 item"), (["opa", "checkov"], "decided_by is sorted"), (["an_unknown_tool"], "Input should be")],
)
def test_an_earlier_result_names_each_engine_that_decided_it_once_in_order(decided_by: list[str], message: str) -> None:
    with pytest.raises(ValidationError, match=message):
        EarlierEvaluation.model_validate({**EARLIER, "result": {"status": "pass", "decided_by": decided_by}})


@pytest.mark.parametrize(
    ("stage", "checked_content"),
    [("plan", None), ("post_deploy", None), ("runtime", CHECKED_PLAN)],
    ids=["a plan check without its plan", "a post-deploy check without its plan", "a runtime check with a plan"],
)
def test_an_earlier_evaluation_names_the_content_it_checked_exactly_when_its_stage_reads_it(
    stage: str, checked_content: dict[str, str] | None
) -> None:
    EarlierEvaluation.model_validate({**EARLIER, "stage": "runtime", "checked_content": None})
    with pytest.raises(ValidationError, match="exactly when its stage reads that content"):
        EarlierEvaluation.model_validate({**EARLIER, "stage": stage, "checked_content": checked_content})


def test_an_earlier_evaluation_names_the_plan_by_its_digest_and_rule_as_an_evaluation_does() -> None:
    earlier = EarlierEvaluation.model_validate(EARLIER)
    assert isinstance(earlier.checked_content, CheckedPlan) and earlier.checked_content.digest_version == "redacted-1"
    old_shape = {"value": CHECKED_PLAN["digest"], "version": "1", "tool": "terraform"}
    with pytest.raises(ValidationError, match="Unable to extract tag using discriminator 'kind'"):
        EarlierEvaluation.model_validate({**EARLIER, "checked_content": old_shape})


def test_an_earlier_build_check_names_the_image_it_checked() -> None:
    image = {"kind": "container_image", "repository": "ghcr.io/acme/api", "digest": "sha256:" + "6" * 64}
    earlier = EarlierEvaluation.model_validate(
        {**EARLIER, "subject": {"kind": "artifact", "key": "sha256:" + "5" * 64}, "checked_content": image}
    )
    assert earlier.checked_content is not None and earlier.checked_content.kind == "container_image"


DEFINITION = {
    "repository": "acme/api",
    "path": ".github/workflows/deploy.yml",
    "ref": "refs/heads/main",
    "commit": "a" * 40,
}
VERIFIED = {
    "commit": "a" * 40,
    "ci_provider": "github_actions",
    "ci_instance": "github.com",
    "repository_id": "812345678",
    "repository": "acme/api",
    "ci_run_id": "14520384761",
    "ci_run_attempt": 1,
    "pipeline_definition": DEFINITION,
    "job_definition": DEFINITION,
    "job_definition_admitted_by_protected_tag": None,
}
TAG_DEFINITION = {**DEFINITION, "ref": "refs/tags/v1.2.0"}
BRANCH_ENTRY = {
    "repository": "acme/api",
    "path": ".github/workflows/deploy.yml",
    "ref": "refs/heads/main",
    "commit": None,
}
TAG_ADMITTED = {**VERIFIED, "job_definition": TAG_DEFINITION, "job_definition_admitted_by_protected_tag": BRANCH_ENTRY}


def test_the_verified_source_names_its_commit_and_what_the_ci_identity_named() -> None:
    assert VerifiedSource.model_validate(VERIFIED).commit == "a" * 40
    with pytest.raises(ValidationError, match="String should match pattern"):
        VerifiedSource.model_validate({**VERIFIED, "commit": "main"})
    for field in (
        "ci_provider",
        "ci_instance",
        "repository_id",
        "ci_run_id",
        "ci_run_attempt",
        "pipeline_definition",
        "job_definition",
        "job_definition_admitted_by_protected_tag",
    ):
        with pytest.raises(ValidationError, match="Field required"):
            VerifiedSource.model_validate({key: value for key, value in VERIFIED.items() if key != field})


def test_the_verified_source_names_the_pipeline_definition_the_run_started_from_and_the_jobs() -> None:
    shared = {"repository": "acme/workflows", "path": ".github/workflows/deploy.yml", "ref": None, "commit": "b" * 40}
    verified = VerifiedSource.model_validate({**VERIFIED, "job_definition": shared})
    assert verified.pipeline_definition.repository == "acme/api"
    assert verified.job_definition.ref is None and verified.job_definition.commit == "b" * 40
    with pytest.raises(ValidationError, match="Input should be a valid string"):
        VerifiedSource.model_validate({**VERIFIED, "job_definition": {**shared, "commit": None}})
    with pytest.raises(ValidationError, match="relative path inside the project"):
        VerifiedSource.model_validate({**VERIFIED, "job_definition": {**shared, "path": "/etc/deploy.yml"}})


def test_a_job_definition_read_at_a_tag_is_admitted_by_the_listed_branch_entry() -> None:
    verified = VerifiedSource.model_validate(TAG_ADMITTED)
    assert verified.job_definition_admitted_by_protected_tag is not None
    assert verified.job_definition_admitted_by_protected_tag.ref == "refs/heads/main"


@pytest.mark.parametrize(
    "definition", [DEFINITION, {**DEFINITION, "ref": None}], ids=["read at a branch", "pinned to a commit"]
)
def test_a_job_definition_not_read_at_a_tag_is_not_admitted_by_a_protected_tag(definition: dict[str, Any]) -> None:
    with pytest.raises(ValidationError, match="admitted by a protected tag only when the job's definition was read"):
        VerifiedSource.model_validate({**TAG_ADMITTED, "job_definition": definition})


@pytest.mark.parametrize("changes", [{"repository": "acme/other"}, {"path": ".github/workflows/other.yml"}])
def test_the_admitting_entry_names_the_repository_and_path_of_the_job_definition(changes: dict[str, Any]) -> None:
    with pytest.raises(ValidationError, match="names the same repository and path as the job's definition"):
        VerifiedSource.model_validate(
            {**TAG_ADMITTED, "job_definition_admitted_by_protected_tag": {**BRANCH_ENTRY, **changes}}
        )


@pytest.mark.parametrize(
    "changes",
    [{"ref": "refs/tags/v1.2.0"}, {"ref": None, "commit": "a" * 40}],
    ids=["a tag entry", "a commit entry"],
)
def test_the_admitting_entry_names_a_branch_and_no_commit(changes: dict[str, Any]) -> None:
    with pytest.raises(ValidationError, match="names a branch as its Git reference and no commit"):
        VerifiedSource.model_validate(
            {**TAG_ADMITTED, "job_definition_admitted_by_protected_tag": {**BRANCH_ENTRY, **changes}}
        )


def test_a_verified_run_attempt_counts_from_one() -> None:
    with pytest.raises(ValidationError, match="greater than or equal to 1"):
        VerifiedSource.model_validate({**VERIFIED, "ci_run_attempt": 0})


ATTESTATION: dict[str, Any] = json.loads(
    (VECTORS / "contexts" / "image" / "plan_artifact.json").read_text(encoding="utf-8")
)["attestation_outcome"]


def test_a_attestation_outcome_names_its_log_entry_exactly_when_the_log_timed_its_signature() -> None:
    assert VerifiedAttestation.model_validate(ATTESTATION).log_entry is not None
    by_authority = {**ATTESTATION, "timestamp_source": "timestamp_authority", "log_entry": None}
    assert VerifiedAttestation.model_validate(by_authority).log_entry is None
    for changed in ({**ATTESTATION, "log_entry": None}, {**by_authority, "log_entry": ATTESTATION["log_entry"]}):
        with pytest.raises(ValidationError, match="names its transparency log entry exactly when the log timed"):
            VerifiedAttestation.model_validate(changed)


def test_an_attestation_was_signed_no_later_than_it_was_verified() -> None:
    with pytest.raises(ValidationError, match="signed no later than the server verified it"):
        VerifiedAttestation.model_validate({**ATTESTATION, "signed_at": "2026-11-01T10:05:30Z"})


def test_a_refused_attestation_keeps_what_the_server_checked_it_against() -> None:
    refused = {
        "outcome": "refused",
        "reason": "not_an_attestation",
        "attestation_digest": ATTESTATION["attestation_digest"],
    }
    for field in ("trust_root", "verifier", "verified_at"):
        with pytest.raises(ValidationError, match="Field required"):
            RefusedAttestation.model_validate(
                {
                    **refused,
                    **{key: ATTESTATION[key] for key in ("trust_root", "verifier", "verified_at") if key != field},
                }
            )


def test_a_attestation_outcome_names_no_repository_name_only_its_id() -> None:
    with pytest.raises(ValidationError, match="Extra inputs are not permitted"):
        VerifiedAttestation.model_validate({**ATTESTATION, "repository": "acme/api"})


def test_an_earlier_evaluation_names_its_subject_by_its_key() -> None:
    for subject in ({"kind": "resource", "key": "aws_db_instance.payments"}, {"kind": "resource", "id": "x"}):
        with pytest.raises(ValidationError):
            EarlierEvaluation.model_validate({**EARLIER, "subject": subject})


def test_an_earlier_evaluation_names_the_kind_of_content_its_stage_reads() -> None:
    image = {"kind": "container_image", "repository": "ghcr.io/acme/api", "digest": "sha256:" + "6" * 64}
    deployment = {"kind": "deployment", "key": "sha256:" + "5" * 64}
    at_verify = {**EARLIER, "stage": "post_verify", "subject": deployment}
    EarlierEvaluation.model_validate({**at_verify, "checked_content": image})
    EarlierEvaluation.model_validate({**at_verify, "checked_content": None})
    # A check the plan stage postponed is settled at post-verify over the plan it came from.
    EarlierEvaluation.model_validate({**at_verify, "checked_content": CHECKED_PLAN})
    with pytest.raises(ValidationError, match="exactly when its stage reads that content"):
        EarlierEvaluation.model_validate({**EARLIER, "stage": "runtime", "checked_content": CHECKED_PLAN})
