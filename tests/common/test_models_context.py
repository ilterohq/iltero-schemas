"""The context contract: the envelope, the parts, and that the parts present match the profile exactly."""

from __future__ import annotations

import copy
import json
import re
from typing import Any, get_args

import pytest
from pydantic import ValidationError

import iltero_schemas.models.common.context as context_module
from iltero_schemas.canonical import change_digest
from iltero_schemas.categories.common.shipped import RESOURCE_CATEGORIES_DIGEST
from iltero_schemas.models.common.base import API_VERSION
from iltero_schemas.models.common.context import PARTS, AssuranceContext
from iltero_schemas.models.common.context_parts import ResourceTypeNotReviewed
from iltero_schemas.models.common.event_reasons import STATUS_REASONS
from iltero_schemas.models.common.fields import Identity
from iltero_schemas.models.common.subjects import subject_key
from iltero_schemas.models.common.unknown_markers import NotReported, UnknownReason
from iltero_schemas.models.iac.deployment import Deployment
from iltero_schemas.models.iac.markers import ApplyLogIncomplete, ReferencedResourceNotShown, StateNotRead
from iltero_schemas.models.image.deploy import AcceptedBuild
from iltero_schemas.models.image.vulnerability_findings_input import unscanned_image_findings
from iltero_schemas.profiles import PROFILES
from tests.common.category_tables import ship_earlier
from tests.conftest import POST_DEPLOY, VECTORS
from tests.server_runs import SERVED_ALLOWED_PIPELINE_DEFINITIONS

VECTOR: dict[str, Any] = json.loads((VECTORS / "contexts" / "iac" / "plan_resource.json").read_text(encoding="utf-8"))


def _without(*names: str) -> dict[str, Any]:
    document = copy.deepcopy(VECTOR)
    for name in names:
        del document[name]
    return document


def test_the_vector_validates_and_names_exactly_the_profile_parts() -> None:
    context = AssuranceContext.model_validate(VECTOR)
    assert context.subject is not None and context.resource is not None
    assert context.subject.key.startswith("sha256:")
    assert context.subject.identities[0].value == context.resource.id == "aws_db_instance.payments"
    named = {name for name, part in VECTOR.items() if part is not None}
    assert named - {"apiVersion", "kind", "evaluation", "organization_scope", "reference_time"} == {
        "source",
        "change",
        "plan",
        "subject",
        "resource",
    }


def test_every_profile_root_is_a_field_of_the_contract() -> None:
    roots = set().union(*(profile.roots for profile in PROFILES.values()))
    assert roots - {"evaluation", "organization_scope", "reference_time"} == set(PARTS)
    assert set(PARTS) <= set(AssuranceContext.model_fields)


def test_the_api_version_constant_is_the_one_the_model_accepts() -> None:
    assert VECTOR["apiVersion"] == API_VERSION


@pytest.mark.parametrize("name", ["source", "change", "plan", "resource"])
def test_a_required_part_missing_is_refused_by_name(name: str) -> None:
    with pytest.raises(ValidationError, match=f"plan_resource: missing {name}"):
        AssuranceContext.model_validate(_without(name))


def test_a_part_outside_the_profile_is_refused_by_name() -> None:
    document = copy.deepcopy(VECTOR)
    document["approvals"] = []
    with pytest.raises(ValidationError, match="plan_resource: not part of this profile: approvals"):
        AssuranceContext.model_validate(document)


def test_the_subject_is_always_required() -> None:
    with pytest.raises(ValidationError, match="subject is required"):
        AssuranceContext.model_validate(_without("subject"))


def test_an_unknown_key_anywhere_is_refused() -> None:
    document = copy.deepcopy(VECTOR)
    document["plan"]["id"] = "plan_001"
    with pytest.raises(ValidationError, match="plan.id"):
        AssuranceContext.model_validate(document)


@pytest.mark.parametrize(
    ("path", "value", "message"),
    [
        (("plan", "digest"), "sha256:abc", "String should match pattern"),
        (("source", "commit", "sha"), "c84e7a1", "String should match pattern"),
        (("evaluation", "timestamp"), "2026-09-16 18:05:00", "String should match pattern"),
        (("subject", "identities"), [], "at least 1 item"),
        (("subject", "identities", 0, "value"), "a\x00b", "control characters"),
        (("subject", "identities", 0, "value"), "a\u202eb", "control characters"),
        (("subject", "identities", 0, "value"), "a\u00adb", "control characters"),
        (("subject", "identities", 0, "value"), "a\u034fb", "control characters"),
        (("subject", "identities", 0, "value"), "a\u061cb", "control characters"),
        (("subject", "identities", 0, "value"), "a\u115fb", "control characters"),
        (("subject", "identities", 0, "value"), "a\u1160b", "control characters"),
        (("subject", "identities", 0, "value"), "a\u180eb", "control characters"),
        (("subject", "identities", 0, "value"), "a\u3164b", "control characters"),
        (("subject", "identities", 0, "value"), "a\uffa0b", "control characters"),
        (("subject", "identities", 0, "value"), "x" * 2049, "at most 2048"),
        (("subject", "key"), "aws_db_instance.payments", "String should match pattern"),
        (("resource", "action"), "read", "Input should be"),
        (("reference_time", "source"), "wall_clock", "Input should be"),
        (("evaluation", "timestamp"), "2026-13-45T25:61:61Z", "real date and time"),
        (("plan", "complete"), "yes", "Input should be a valid boolean"),
        (("plan", "complete"), 1, "Input should be a valid boolean"),
        (("plan", "source_commit"), "d" * 40, "must be the source commit"),
    ],
)
def test_a_malformed_value_is_refused(path: tuple[str, ...], value: Any, message: str) -> None:
    document = copy.deepcopy(VECTOR)
    node = document
    for key in path[:-1]:
        node = node[key]
    node[path[-1]] = value
    with pytest.raises(ValidationError, match=message):
        AssuranceContext.model_validate(document)


def test_the_context_and_source_are_sparse() -> None:
    document = copy.deepcopy(VECTOR)
    document["organization_scope"] = {}
    # A change made outside any environment is named by a digest whose environment key is null.
    plan = VECTOR["plan"]
    checked = {"kind": "plan", "digest": plan["digest"], "digest_version": plan["digest_version"], "tool": plan["tool"]}
    document["change"]["digest"] = change_digest("iac_change", "root", None, checked)
    document["source"] = {"vcs": "git", "commit": {"sha": VECTOR["source"]["commit"]["sha"]}}
    context = AssuranceContext.model_validate(document)
    assert context.organization_scope.environment is None
    assert context.source is not None and context.source.repository is None


def test_a_redacted_name_is_accepted_where_a_name_may_have_been_redacted() -> None:
    marker = {"__redacted": True, "reason": "sensitive_value_reuse", "present": True, "type": "string"}
    document = copy.deepcopy(VECTOR)
    document["resource"]["name"] = marker
    document["resource"]["related"] = [
        {
            "address": marker,
            "type": marker,
            "relation": "configures",
            "via": [marker],
            "resource": None,
            "tool_data": {"tool": "terraform", "match": "instance"},
        }
    ]
    document["resource"]["tool_data"]["action_reason"] = marker
    AssuranceContext.model_validate(document)
    document["resource"]["id"] = marker
    with pytest.raises(ValidationError, match="resource.id"):
        AssuranceContext.model_validate(document)


def test_a_long_terraform_address_is_accepted_where_an_id_would_not_be() -> None:
    document = copy.deepcopy(VECTOR)
    address = "module." + ("x" * 300) + '["k"].aws_db_instance.payments'
    document["subject"]["identities"][0]["value"] = address
    identities = [Identity.model_validate(document["subject"]["identities"][0])]
    document["subject"]["key"] = subject_key("resource", identities)
    document["resource"]["id"] = address
    AssuranceContext.model_validate(document)
    document["organization_scope"]["environment"]["name"] = "x" * 257
    with pytest.raises(ValidationError, match="at most 256"):
        AssuranceContext.model_validate(document)


def test_the_deployment_is_refused_outside_its_profile() -> None:
    document = copy.deepcopy(VECTOR)
    document["deployment"] = POST_DEPLOY["deployment"]
    with pytest.raises(ValidationError, match="not part of this profile: deployment"):
        AssuranceContext.model_validate(document)


def test_a_replan_is_a_plan_other_than_the_evaluated_one() -> None:
    document = copy.deepcopy(POST_DEPLOY)
    document["deployment"]["superseded_by"] = {"reason": "dependency_replanned"}
    with pytest.raises(ValidationError, match="a re-plan is a plan other than the evaluated one"):
        AssuranceContext.model_validate(document)
    document["deployment"]["plan"]["digest"] = "sha256:" + "b" * 64
    context = AssuranceContext.model_validate(document)
    assert isinstance(context.deployment, Deployment) and context.deployment.superseded_by is not None


@pytest.mark.parametrize("part", ["plan", "deployment"])
@pytest.mark.parametrize(
    ("digest", "basis"),
    [(None, "saved_plan"), ("sha256:" + "d" * 64, "not_provided")],
    ids=["saved plan without digest", "digest without saved plan"],
)
def test_an_artifact_digest_is_present_exactly_when_a_saved_plan_was_given(part: str, digest: Any, basis: str) -> None:
    document = copy.deepcopy(POST_DEPLOY)
    target = document["plan"] if part == "plan" else document["deployment"]["plan"]
    target.update(artifact_digest=digest, artifact_digest_source=basis)
    with pytest.raises(ValidationError, match="present exactly when artifact_digest_source is saved_plan"):
        AssuranceContext.model_validate(document)


def test_a_plan_digest_version_other_than_its_tools_is_refused() -> None:
    document = copy.deepcopy(POST_DEPLOY)
    document["plan"]["digest_version"] = "2"
    with pytest.raises(
        ValidationError,
        match="a plan digest that is not keyed names the version of the terraform redacted plan digest rule",
    ):
        AssuranceContext.model_validate(document)


PRE_DEPLOY: dict[str, Any] = json.loads(
    (VECTORS / "contexts" / "iac" / "pre_deploy_change.json").read_text(encoding="utf-8")
)
MARKER = {"__unknown": True, "reason": "not_supplied_by_the_server"}


@pytest.mark.parametrize("part", ["evaluations", "approvals"])
def test_a_server_held_part_is_a_list_or_the_unknown_marker(part: str) -> None:
    assert PRE_DEPLOY[part] == MARKER
    AssuranceContext.model_validate(PRE_DEPLOY)
    AssuranceContext.model_validate({**PRE_DEPLOY, part: []})
    with pytest.raises(ValidationError):
        AssuranceContext.model_validate({**PRE_DEPLOY, part: {**MARKER, "reason": "redacted"}})
    with pytest.raises(ValidationError):
        AssuranceContext.model_validate({**PRE_DEPLOY, part: {"__redacted": True}})


def _refused_as_unknown(document: dict[str, Any], location: tuple[str, ...]) -> None:
    with pytest.raises(ValidationError) as refused:
        AssuranceContext.model_validate(document)
    assert [(e["loc"], e["type"]) for e in refused.value.errors()] == [(location, "extra_forbidden")]


def test_an_evaluation_input_carries_no_exceptions() -> None:
    _refused_as_unknown({**PRE_DEPLOY, "exceptions": []}, ("exceptions",))
    since = {**ASSURANCE["since_previous"], "exceptions": []}
    _refused_as_unknown(
        {**POST_VERIFY_CONTEXT, "assurance": {**ASSURANCE, "since_previous": since}},
        ("assurance", "since_previous", "exceptions"),
    )


def test_the_commit_review_is_served_or_the_unknown_marker() -> None:
    assert PRE_DEPLOY["commit_review"]["outcome"] == "not_reviewed"
    AssuranceContext.model_validate({**PRE_DEPLOY, "commit_review": MARKER})
    with pytest.raises(ValidationError, match="pre_deploy_change: missing commit_review"):
        AssuranceContext.model_validate({**PRE_DEPLOY, "commit_review": None})
    with pytest.raises(ValidationError):
        AssuranceContext.model_validate({**PRE_DEPLOY, "commit_review": {**MARKER, "reason": "redacted"}})


def test_an_infrastructure_changes_commit_review_starts_at_its_source_commit() -> None:
    review = {**PRE_DEPLOY["commit_review"], "head_commit": "1" * 40}
    with pytest.raises(ValidationError, match="commit_review.head_commit is source.commit.sha"):
        AssuranceContext.model_validate({**PRE_DEPLOY, "commit_review": review})


def test_only_a_server_that_opened_the_run_reviews_its_commits() -> None:
    environment = _environment("production", MARKER)
    scope = {**PRE_DEPLOY["organization_scope"], "environment": environment}
    with pytest.raises(ValidationError, match="commit_review holds the unknown marker when the input names no environ"):
        AssuranceContext.model_validate({**PRE_DEPLOY, "organization_scope": scope})
    AssuranceContext.model_validate({**PRE_DEPLOY, "organization_scope": scope, "commit_review": MARKER})


def test_a_change_with_no_environment_has_its_commits_reviewed_by_no_server() -> None:
    document = copy.deepcopy(PRE_DEPLOY)
    document["organization_scope"]["environment"] = None
    plan = PRE_DEPLOY["plan"]
    checked = {"kind": "plan", "digest": plan["digest"], "digest_version": plan["digest_version"], "tool": plan["tool"]}
    document["change"]["digest"] = change_digest("iac_change", "root", None, checked)
    with pytest.raises(ValidationError, match="when the input names no environment or its production flag is the"):
        AssuranceContext.model_validate(document)
    AssuranceContext.model_validate({**document, "commit_review": MARKER})


def test_an_infrastructure_changes_commit_review_is_not_about_an_image() -> None:
    review = {key: PRE_DEPLOY["commit_review"][key] for key in ("host_reading_id", "host_reading_digest", "decided_at")}
    review |= {
        "repository": PRE_DEPLOY["commit_review"]["repository"],
        "head_commit": PRE_DEPLOY["source"]["commit"]["sha"],
        "written_by": MARKER,
    }
    with pytest.raises(ValidationError, match="not about an image's build"):
        AssuranceContext.model_validate(
            {**PRE_DEPLOY, "commit_review": {**review, "outcome": "build_commit_not_verified_commit"}}
        )


def _environment(name: str, production: object) -> dict[str, Any]:
    """An environment named ``name`` whose production flag is ``production``, and the pipeline definitions it allows:
    the unknown marker exactly when its production flag holds it."""
    allowed = production if isinstance(production, dict) else SERVED_ALLOWED_PIPELINE_DEFINITIONS
    return {"name": name, "production": production, "allowed_pipeline_definitions": allowed}


@pytest.mark.parametrize("production", [True, False, {"__unknown": True, "reason": "not_supplied_by_the_server"}])
def test_the_environment_says_whether_it_is_production_or_that_nobody_knows(production: object) -> None:
    environment = _environment("production", production)
    AssuranceContext.model_validate(
        {**VECTOR, "organization_scope": {**VECTOR["organization_scope"], "environment": environment}}
    )


def test_the_environment_names_the_pipeline_definitions_it_allows_or_that_nobody_knows() -> None:
    marker = {"__unknown": True, "reason": "not_supplied_by_the_server"}
    message = "allowed pipeline definitions hold the unknown marker exactly when its production flag does"
    for production, allowed in ((True, marker), (marker, SERVED_ALLOWED_PIPELINE_DEFINITIONS)):
        environment = {"name": "production", "production": production, "allowed_pipeline_definitions": allowed}
        with pytest.raises(ValidationError, match=message):
            AssuranceContext.model_validate(
                {**VECTOR, "organization_scope": {**VECTOR["organization_scope"], "environment": environment}}
            )
    environment = _environment("production", True) | {"allowed_pipeline_definitions": []}
    AssuranceContext.model_validate(
        {**VECTOR, "organization_scope": {**VECTOR["organization_scope"], "environment": environment}}
    )


def test_an_input_of_a_run_no_server_opened_holds_the_marker_for_its_verified_source() -> None:
    marker = {"__unknown": True, "reason": "not_supplied_by_the_server"}
    scope = {**PRE_DEPLOY["organization_scope"], "environment": _environment("production", marker)}
    later_job = json.loads((VECTORS / "contexts" / "iac" / "pre_deploy_apply_in_a_later_job.json").read_text("utf-8"))
    verified = later_job["verified_source"]
    served = {**PRE_DEPLOY, "organization_scope": scope, "commit_review": marker, "verified_source": verified}
    with pytest.raises(ValidationError, match="holds the unknown marker for verified_source"):
        AssuranceContext.model_validate(served)
    AssuranceContext.model_validate({**served, "verified_source": marker})


ADMITTED_BY_PROTECTED_TAG_MESSAGE = (
    "a job's definition is admitted by a protected tag only by an entry of the environment's allowed pipeline "
    "definitions"
)


def _admitted_by_protected_tag(document: dict[str, Any], entry_ref: str) -> dict[str, Any]:
    """The document with its job started by a tag and admitted by the entry of the job's file at ``entry_ref``."""
    document = copy.deepcopy(document)
    verified = document["verified_source"]
    verified["job_definition"]["ref"] = "refs/tags/v1.2.0"
    verified["job_definition_admitted_by_protected_tag"] = {
        "repository": verified["job_definition"]["repository"],
        "path": verified["job_definition"]["path"],
        "ref": entry_ref,
        "commit": None,
    }
    return document


def test_a_job_admitted_by_a_protected_tag_names_an_entry_the_environment_lists() -> None:
    later_job = json.loads((VECTORS / "contexts" / "iac" / "pre_deploy_apply_in_a_later_job.json").read_text("utf-8"))
    listed = later_job["organization_scope"]["environment"]["allowed_pipeline_definitions"][0]["ref"]
    context = AssuranceContext.model_validate(_admitted_by_protected_tag(later_job, listed))
    assert context.verified_source is not None
    with pytest.raises(ValidationError, match=ADMITTED_BY_PROTECTED_TAG_MESSAGE):
        AssuranceContext.model_validate(_admitted_by_protected_tag(later_job, "refs/heads/release"))


def test_a_job_admitted_by_a_protected_tag_needs_an_environment() -> None:
    with pytest.raises(ValidationError, match=ADMITTED_BY_PROTECTED_TAG_MESSAGE):
        AssuranceContext.model_validate(_admitted_by_protected_tag(BUILD, "refs/heads/main"))


@pytest.mark.parametrize("production", [None, "yes"], ids=["null", "text"])
def test_an_environment_without_a_production_answer_is_refused(production: object) -> None:
    environment = _environment("production", production)
    with pytest.raises(ValidationError, match="production"):
        AssuranceContext.model_validate(
            {**VECTOR, "organization_scope": {**VECTOR["organization_scope"], "environment": environment}}
        )


def test_only_a_pre_deploy_input_names_the_run_it_belongs_to() -> None:
    assert PRE_DEPLOY["run"]["id"]
    without = {key: value for key, value in PRE_DEPLOY.items() if key != "run"}
    with pytest.raises(ValidationError, match="pre_deploy_change: missing run"):
        AssuranceContext.model_validate(without)
    with pytest.raises(ValidationError, match="plan_resource: not part of this profile: run"):
        AssuranceContext.model_validate({**VECTOR, "run": PRE_DEPLOY["run"]})


NOT_REVIEWED = {"__unknown": True, "reason": "resource_type_not_reviewed"}


@pytest.mark.parametrize(
    ("entry", "message"),
    [
        ({"provider": "aws", "type": "aws_kms_key", "category": None}, "names the category the terraform table gives"),
        (
            {"provider": "aws", "type": "aws_kms_key", "category": "iam_role"},
            "names the category the terraform table gives",
        ),
        (
            {"provider": "aws", "type": "aws_kms_key", "category": NOT_REVIEWED},
            "names the category the terraform table gives",
        ),
        ({"provider": "aws", "type": "aws_new_thing", "category": "kms_key"}, "names the category the terraform table"),
        (
            {"provider": "google", "type": "google_kms_key", "category": "kms_key"},
            "names the category the terraform table",
        ),
        ({"provider": "hashicorp/aws", "type": "aws_kms_key", "category": "kms_key"}, "String should match pattern"),
        (
            {"provider": "aws", "type": "aws_placement_group", "category": NOT_REVIEWED},
            "names the category the terraform table",
        ),
        ({"provider": "aws", "type": "aws_new_thing", "category": "uncategorized"}, "names the category the terraform"),
        ({"provider": "aws", "type": "aws_kms_key", "category": "uncategorized"}, "names the category the terraform"),
    ],
    ids=[
        "no category for a type the table holds",
        "another category than the table's",
        "the marker for a type the table holds",
        "a category for a type the table lacks",
        "a category for a provider with no categories",
        "a long provider",
        "the marker for a type in no category",
        "in no category for a type nobody reviewed",
        "in no category for a type the table holds",
    ],
)
def test_a_resource_names_the_kind_its_tools_table_gives_its_type(entry: dict[str, Any], message: str) -> None:
    resources = [{"id": "r.x", "action": "update", "module": None, **entry}]
    with pytest.raises(ValidationError, match=message):
        AssuranceContext.model_validate({**VECTOR, "change": {**VECTOR["change"], "resources": resources}})


@pytest.mark.parametrize(
    "entry",
    [
        {"provider": "aws", "type": "aws_kms_key", "category": "kms_key"},
        {"provider": "aws", "type": "aws_new_thing", "category": NOT_REVIEWED},
        {"provider": "google", "type": "google_kms_key", "category": None},
        {"provider": "google-beta", "type": "google_kms_key", "category": None},
    ],
    ids=[
        "the table's category",
        "a type the table lacks",
        "a provider with no categories",
        "a provider named with a hyphen",
    ],
)
def test_a_resource_kind_is_the_tables_unknown_or_absent_for_a_provider_with_none(entry: dict[str, Any]) -> None:
    resources = [{"id": "r.x", "action": "update", "module": None, **entry}]
    AssuranceContext.model_validate({**VECTOR, "change": {**VECTOR["change"], "resources": resources}})


@pytest.mark.parametrize(
    "field", ["provider_source", "action_reason", "previous_address", "importing", "replace_paths"]
)
def test_what_only_the_tool_says_about_a_resource_is_under_tool_data(field: str) -> None:
    document = copy.deepcopy(VECTOR)
    document["resource"][field] = None
    with pytest.raises(ValidationError, match="Extra inputs are not permitted"):
        AssuranceContext.model_validate(document)


def test_a_related_resource_says_how_it_matched_under_tool_data() -> None:
    related: dict[str, Any] = {"address": "a.b", "type": "t", "relation": "configures", "via": [], "resource": None}
    document = copy.deepcopy(VECTOR)
    document["resource"]["related"] = [{**related, "match": "instance"}]
    with pytest.raises(ValidationError, match="Extra inputs are not permitted"):
        AssuranceContext.model_validate(document)


@pytest.mark.parametrize(
    ("match", "taken"),
    [
        ("instance", True),
        ("inferred_instance", True),
        ({"__unknown": True, "reason": "referenced_resource_not_shown"}, True),
        ("every_instance", False),
        ({"__unknown": True, "reason": "path_missing"}, False),
        (None, False),
    ],
    ids=["shown", "inferred", "not shown", "every instance", "another marker", "null"],
)
def test_a_related_resource_says_how_sure_it_is_that_the_plan_names_this_one(match: Any, taken: bool) -> None:
    document = _set(copy.deepcopy(VECTOR), ("resource", "related"), [copy.deepcopy(RELATED)])
    _set(document, ("resource", "related", 0, "tool_data", "match"), match)
    if taken:
        read = AssuranceContext.model_validate(document).model_dump(mode="json")
        assert read["resource"]["related"][0]["tool_data"]["match"] == match
    else:
        with pytest.raises(ValidationError, match=re.escape("tool_data.match")):
            AssuranceContext.model_validate(document)


def test_the_categories_of_an_input_an_earlier_release_wrote_are_the_ones_that_release_shipped(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A type may get a category, or be reviewed as in no category, after an input was written."""
    earlier = ship_earlier(monkeypatch, "aws_iam_role", "aws_placement_group")
    then: list[tuple[str, object]] = [("aws_iam_role", NOT_REVIEWED), ("aws_placement_group", NOT_REVIEWED)]
    now: list[tuple[str, object]] = [("aws_iam_role", "iam_role"), ("aws_placement_group", "uncategorized")]
    for digest, right, wrong in ((earlier, then, now), (RESOURCE_CATEGORIES_DIGEST, now, then)):
        plan = {**VECTOR["plan"], "resource_categories_digest": digest}
        for type_, category in right:
            AssuranceContext.model_validate({**VECTOR, "plan": plan, "change": _change_of(type_, category)})
        for type_, category in wrong:
            with pytest.raises(ValidationError, match="names the category the terraform table gives"):
                AssuranceContext.model_validate({**VECTOR, "plan": plan, "change": _change_of(type_, category)})


def test_a_resource_of_an_input_without_a_plan_has_the_kind_this_release_gives_its_type() -> None:
    evaluation = {**VECTOR["evaluation"], "activity": "iac_runtime_check", "stage": "runtime"}
    document = {**VECTOR, "evaluation": evaluation, "plan": None, "change": None}
    AssuranceContext.model_validate(document)
    resource = {**VECTOR["resource"], "category": NOT_REVIEWED}
    with pytest.raises(ValidationError, match="names the category the terraform table gives"):
        AssuranceContext.model_validate({**document, "resource": resource})


def _change_of(type_: str, category: object) -> dict[str, Any]:
    resource = {"id": "r.x", "action": "update", "module": None, "provider": "aws", "type": type_, "category": category}
    return {**VECTOR["change"], "resources": [resource]}


def test_an_input_names_resource_categories_a_release_shipped() -> None:
    with pytest.raises(ValidationError, match="this release of the contract or an earlier one shipped"):
        AssuranceContext.model_validate(
            {**VECTOR, "plan": {**VECTOR["plan"], "resource_categories_digest": "sha256:" + "1" * 64}}
        )


def test_a_plan_resource_names_the_kind_its_tools_table_gives_its_type() -> None:
    document = copy.deepcopy(VECTOR)
    document["resource"]["category"] = "kms_key"
    with pytest.raises(ValidationError, match="names the category the terraform table gives"):
        AssuranceContext.model_validate(document)


@pytest.mark.parametrize("provider", [None, "registry.terraform.io/hashicorp/aws"], ids=["none", "a source address"])
def test_a_plan_resource_names_its_providers_short_name(provider: str | None) -> None:
    document = copy.deepcopy(VECTOR)
    document["resource"]["provider"] = provider
    with pytest.raises(ValidationError, match="resource.provider"):
        AssuranceContext.model_validate(document)


@pytest.mark.parametrize(
    ("provider", "type_", "category"),
    [("aws", "aws_new_thing", NOT_REVIEWED), ("google", "google_kms_key", None)],
    ids=["a type the table lacks", "a provider with no categories"],
)
def test_a_plan_resource_kind_is_unknown_or_absent_where_the_table_gives_none(
    provider: str, type_: str, category: dict[str, Any] | None
) -> None:
    document = copy.deepcopy(VECTOR)
    document["resource"].update(provider=provider, type=type_, category=category)
    AssuranceContext.model_validate(document)


@pytest.mark.parametrize(
    ("time", "message"),
    [
        ({"source": "timestamp_authority"}, "Input should be 'server' or 'runner_clock'"),
        ({"source": "rekor"}, "Input should be 'server' or 'runner_clock'"),
        ({"trust": "asserted"}, "Extra inputs are not permitted"),
        ({"time_window": None}, "Extra inputs are not permitted"),
    ],
    ids=["a timestamp authority", "a transparency log", "a trust word", "a time window"],
)
def test_a_reference_time_states_its_value_and_source_only(time: dict[str, Any], message: str) -> None:
    document = {**VECTOR, "reference_time": {**VECTOR["reference_time"], **time}}
    with pytest.raises(ValidationError, match=message):
        AssuranceContext.model_validate(document)


def _set(document: dict[str, Any], path: tuple[str | int, ...], value: Any) -> dict[str, Any]:
    node: Any = document
    for key in path[:-1]:
        node = node[key]
    node[path[-1]] = value
    return document


RELATED: dict[str, Any] = {
    "address": "aws_db_parameter_group.payments",
    "type": "aws_db_parameter_group",
    "relation": "configures",
    "via": [],
    "resource": None,
    "tool_data": {"tool": "terraform", "match": "instance"},
}


@pytest.mark.parametrize("name", ["plan_resource.json", "pre_deploy_change.json"], ids=["resource", "change"])
def test_the_change_digest_is_the_digest_of_its_units_plan(name: str) -> None:
    document = json.loads((VECTORS / "contexts" / "iac" / name).read_text(encoding="utf-8"))
    with pytest.raises(
        ValidationError, match="change.digest is the digest of the change type, unit, environment and plan"
    ):
        AssuranceContext.model_validate(_set(document, ("change", "digest"), "sha256:" + "a" * 64))


@pytest.mark.parametrize(
    "path",
    [
        ("change", "digest"),
        ("change", "resources", 0, "type"),
        ("resource", "type"),
        ("resource", "name"),
        ("resource", "tool_data", "provider_source"),
        ("resource", "related", 0, "type"),
    ],
    ids=lambda path: ".".join(map(str, path)),
)
def test_a_value_the_stage_always_knows_is_never_null(path: tuple[str | int, ...]) -> None:
    document = copy.deepcopy(VECTOR)
    document["resource"]["related"] = [copy.deepcopy(RELATED)]
    AssuranceContext.model_validate(document)
    with pytest.raises(ValidationError, match=re.escape(".".join(map(str, path)))):
        AssuranceContext.model_validate(_set(document, path, None))


NOT_REPORTED = {"__unknown": True, "reason": "not_reported_by_tool"}


@pytest.mark.parametrize("flag", ["complete", "applyable", "tool_version"])
def test_a_plan_value_the_tool_did_not_report_is_the_unknown_marker_never_null(flag: str) -> None:
    AssuranceContext.model_validate(_set(copy.deepcopy(VECTOR), ("plan", flag), NOT_REPORTED))
    with pytest.raises(ValidationError, match=f"plan.{flag}"):
        AssuranceContext.model_validate(_set(copy.deepcopy(VECTOR), ("plan", flag), None))


@pytest.mark.parametrize(
    ("path", "reason"),
    [
        (("plan", "complete"), "not_supplied_by_the_server"),
        (("approvals",), "not_reported_by_tool"),
        (("organization_scope", "environment", "production"), "not_reported_by_tool"),
    ],
    ids=["a plan flag", "a server-held part", "production"],
)
def test_an_unknown_marker_carries_only_the_reason_its_field_can_have(path: tuple[str, ...], reason: str) -> None:
    document = json.loads((VECTORS / "contexts" / "iac" / "pre_deploy_change.json").read_text(encoding="utf-8"))
    with pytest.raises(ValidationError, match=re.escape(".".join(path))):
        AssuranceContext.model_validate(_set(document, path, {"__unknown": True, "reason": reason}))


def test_every_marker_reason_is_a_reason_an_unknown_status_can_give() -> None:
    markers = (NotReported, ResourceTypeNotReviewed, ApplyLogIncomplete, StateNotRead, ReferencedResourceNotShown)
    reasons = {get_args(model.model_fields["reason"].annotation)[0] for model in markers}
    assert reasons | set(get_args(UnknownReason)) <= STATUS_REASONS["unknown"]


POST_VERIFY: dict[str, Any] = json.loads(
    (VECTORS / "contexts" / "iac" / "post_verify.json").read_text(encoding="utf-8")
)


def test_a_post_verify_input_carries_its_drift_check() -> None:
    document = copy.deepcopy(POST_VERIFY)
    assert AssuranceContext.model_validate(document).drift_check is not None
    document["drift_check"] = None
    with pytest.raises(ValidationError, match="post_verify: missing drift_check"):
        AssuranceContext.model_validate(document)


def test_a_post_verify_input_takes_a_drift_check_read_in_the_second_the_apply_ended() -> None:
    document = copy.deepcopy(POST_VERIFY)
    document["deployment"]["apply"]["timing"]["ended_at"] = "2026-09-16T18:40:30.285Z"
    assert AssuranceContext.model_validate(document).drift_check is not None


def test_a_post_verify_input_refuses_a_drift_check_read_before_the_apply_ended() -> None:
    document = copy.deepcopy(POST_VERIFY)
    document["drift_check"].update(first_reading_at="2026-09-16T18:38:30Z", second_reading_at="2026-09-16T18:39:30Z")
    with pytest.raises(ValidationError, match="first reading was taken no earlier than the second the apply ended in"):
        AssuranceContext.model_validate(document)


BUILD: dict[str, Any] = json.loads((VECTORS / "contexts" / "image" / "plan_artifact.json").read_text(encoding="utf-8"))


def test_a_build_input_carries_its_image_its_reports_and_the_verified_commit() -> None:
    context = AssuranceContext.model_validate(BUILD)
    assert context.evaluation.activity == "image_build" and context.subject is not None
    assert context.subject.kind == "artifact" and context.artifact is not None
    named = {name for name, part in BUILD.items() if part is not None}
    assert named - {"apiVersion", "kind", "evaluation", "organization_scope", "reference_time"} == {
        "source",
        "subject",
        "artifact",
        "tests",
        "vulnerability_findings",
        "verified_source",
        "attestation_outcome",
    }


@pytest.mark.parametrize(
    "name", ["artifact", "tests", "vulnerability_findings", "verified_source", "attestation_outcome"]
)
def test_a_build_input_missing_a_part_is_refused_by_name(name: str) -> None:
    with pytest.raises(ValidationError, match=f"plan_artifact: missing {name}"):
        AssuranceContext.model_validate({**BUILD, name: None})


def test_a_build_input_may_have_no_reports_but_says_so() -> None:
    assert AssuranceContext.model_validate({**BUILD, "tests": []}).tests == []


def test_a_build_input_holds_the_marker_where_no_server_verified_the_commit() -> None:
    marker = {"__unknown": True, "reason": "not_supplied_by_the_server"}
    assert AssuranceContext.model_validate({**BUILD, "verified_source": marker}).verified_source is not None
    assert AssuranceContext.model_validate({**BUILD, "attestation_outcome": marker}).attestation_outcome is not None


def test_a_build_input_says_whether_an_attestation_was_verified_refused_or_not_sent() -> None:
    checked = BUILD["attestation_outcome"]
    refused = {
        "outcome": "refused",
        "attestation_digest": checked["attestation_digest"],
        "trust_root": checked["trust_root"],
        "verifier": checked["verifier"],
        "verified_at": checked["verified_at"],
        "reason": "signature_invalid",
    }
    assert AssuranceContext.model_validate({**BUILD, "attestation_outcome": refused}).attestation_outcome is not None
    not_sent = {"outcome": "not_sent"}
    assert AssuranceContext.model_validate({**BUILD, "attestation_outcome": not_sent}).attestation_outcome is not None
    with pytest.raises(ValidationError):
        AssuranceContext.model_validate({**BUILD, "attestation_outcome": {**refused, "reason": "expired"}})


def test_a_build_inputs_commit_is_the_builds_own_and_may_differ_from_the_checkout() -> None:
    artifact = {**BUILD["artifact"], "build_commit": "d" * 40}
    assert AssuranceContext.model_validate({**BUILD, "artifact": artifact}).artifact is not None
    unknown = {**BUILD["artifact"], "build_commit": {"__unknown": True, "reason": "not_reported_by_tool"}}
    AssuranceContext.model_validate({**BUILD, "artifact": unknown})


def test_an_input_is_checked_against_the_profile_of_its_own_activity() -> None:
    evaluation = {**BUILD["evaluation"], "activity": "iac_change"}
    with pytest.raises(ValidationError, match="not valid for target kind 'artifact' in an iac_change input"):
        AssuranceContext.model_validate({**BUILD, "evaluation": evaluation})
    evaluation = {**VECTOR["evaluation"], "activity": "image_build"}
    with pytest.raises(ValidationError, match="not valid for target kind 'resource' in an image_build input"):
        AssuranceContext.model_validate({**VECTOR, "evaluation": evaluation})


def test_a_build_input_names_no_environment() -> None:
    scope = {**BUILD["organization_scope"], "environment": _environment("production", True)}
    with pytest.raises(ValidationError, match="a build's input names no environment"):
        AssuranceContext.model_validate({**BUILD, "organization_scope": scope})


DEPLOY: dict[str, Any] = json.loads((VECTORS / "contexts" / "image" / "post_verify.json").read_text(encoding="utf-8"))


def test_a_deploy_input_reads_its_parts_in_the_deploys_shapes() -> None:
    context = AssuranceContext.model_validate(DEPLOY)
    assert context.evaluation.activity == "image_deploy"
    assert type(context.change).__name__ == "ImageChange" and type(context.drift_check).__name__ == "ImageDriftCheck"
    evaluation = {**DEPLOY["evaluation"], "activity": "iac_change"}
    with pytest.raises(ValidationError, match="change.resources"):
        AssuranceContext.model_validate({**DEPLOY, "evaluation": evaluation})


def test_a_deploy_inputs_change_digest_is_of_its_image_in_its_unit_and_environment() -> None:
    scope = {**DEPLOY["organization_scope"], "environment": _environment("staging", False)}
    with pytest.raises(
        ValidationError, match="change.digest is the digest of the change type, unit, environment and image"
    ):
        AssuranceContext.model_validate({**DEPLOY, "organization_scope": scope})


def test_a_deploy_input_names_its_environment() -> None:
    scope = {**DEPLOY["organization_scope"], "environment": None}
    with pytest.raises(ValidationError, match="a deploy's input names its environment"):
        AssuranceContext.model_validate({**DEPLOY, "organization_scope": scope})


def test_a_deploy_input_holds_the_unknown_marker_for_its_build_exactly_in_a_run_no_server_opened() -> None:
    marker = {"__unknown": True, "reason": "not_supplied_by_the_server"}
    assert DEPLOY["change"]["build"] == marker == DEPLOY["change"]["accepted_external_image"]
    scope = {**DEPLOY["organization_scope"], "environment": _environment("production", True)}
    message = "change.build holds the unknown marker exactly when the environment's production flag does"
    with pytest.raises(ValidationError, match=message):
        AssuranceContext.model_validate({**DEPLOY, "organization_scope": scope})
    with pytest.raises(ValidationError, match=message):
        AssuranceContext.model_validate(
            {
                **DEPLOY,
                "change": {
                    **DEPLOY["change"],
                    "build": None,
                    "accepted_external_image": None,
                    "platform_digests": None,
                },
            }
        )
    served_none = {**DEPLOY["change"], "build": None, "accepted_external_image": None, "platform_digests": None}
    AssuranceContext.model_validate({**DEPLOY, "organization_scope": scope, "change": served_none})


def test_a_deploy_inputs_reading_names_its_change() -> None:
    check = {**DEPLOY["drift_check"], "change_digest": "sha256:" + "7" * 64}
    with pytest.raises(ValidationError, match="drift_check.change_digest is change.digest"):
        AssuranceContext.model_validate({**DEPLOY, "drift_check": check})


def test_an_input_that_reads_its_runners_clock_uses_the_time_of_its_evaluation() -> None:
    later = {**VECTOR["reference_time"], "value": "2026-09-16T18:05:01Z"}
    with pytest.raises(ValidationError, match="an input that reads its runner's clock uses the time of its evaluation"):
        AssuranceContext.model_validate({**VECTOR, "reference_time": later})
    same_instant = {**VECTOR["reference_time"], "value": "2026-09-16T18:05:00.000Z"}
    AssuranceContext.model_validate({**VECTOR, "reference_time": same_instant})


POST_VERIFY_CONTEXT: dict[str, Any] = json.loads(
    (VECTORS / "contexts" / "iac" / "post_verify.json").read_text(encoding="utf-8")
)


RECORD_UUID = "6f1c2b3a-4d5e-5f60-8a9b-0c1d2e3f4a5b"
RESULT = {"status": "pass", "stage": "runtime", "observed_at": "2026-09-21T13:00:13.568Z"}
ASSURANCE: dict[str, Any] = {
    "assertion": {"id": "ILT.IAC.RESOURCE.AWS.RDS.STORAGE_ENCRYPTED", "version": "1.0.0"},
    "subject": {"kind": "resource", "key": "sha256:" + "5" * 64},
    "current": {**RESULT, "status": "fail", "observed_at": "2026-09-22T13:00:13.568Z"},
    "previous": RESULT,
    "since_previous": {
        "deployments": [
            {"record": RECORD_UUID, "change_digest": "sha256:" + "6" * 64, "deployed_at": "2026-09-22T12:00:00Z"}
        ],
    },
}


def test_the_assurance_part_names_the_current_result_the_one_before_and_what_happened_between() -> None:
    assert AssuranceContext.model_validate({**POST_VERIFY_CONTEXT, "assurance": ASSURANCE}).assurance is not None
    first = {**ASSURANCE, "previous": None, "since_previous": None}
    AssuranceContext.model_validate({**POST_VERIFY_CONTEXT, "assurance": first})


@pytest.mark.parametrize(("previous", "since"), [(None, ASSURANCE["since_previous"]), (RESULT, None)])
def test_what_happened_since_the_previous_result_is_given_exactly_when_there_is_one(previous: Any, since: Any) -> None:
    with pytest.raises(ValidationError, match="exactly when there is one"):
        AssuranceContext.model_validate(
            {**POST_VERIFY_CONTEXT, "assurance": {**ASSURANCE, "previous": previous, "since_previous": since}}
        )


def test_the_assurance_part_is_no_longer_any_object() -> None:
    with pytest.raises(ValidationError):
        AssuranceContext.model_validate({**POST_VERIFY_CONTEXT, "assurance": {"checked": ["drift"]}})


def test_an_evaluation_input_is_bounded_in_size(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(context_module, "MAX_INPUT_BYTES", 100)
    with pytest.raises(ValidationError, match="an evaluation input is at most 100 bytes"):
        AssuranceContext.model_validate(POST_VERIFY_CONTEXT)


IMAGE_PRE_DEPLOY: dict[str, Any] = json.loads(
    (VECTORS / "contexts" / "image" / "pre_deploy_change.json").read_text(encoding="utf-8")
)
REPOSITORY = {"host": "github", "instance": "github.com", "repository_id": "712400318"}
ACCEPTED_BUILD: dict[str, Any] = {
    "run_id": "6f1c2b3a-4d5e-5f60-8a9b-0c1d2e3f4a5b",
    "record_digest": "sha256:" + "5" * 64,
    "platform_digests": [],
    "platforms": [],
    "verified_commit": "c84e7a1000000000000000000000000000000000",
    "build_commit": "c84e7a1000000000000000000000000000000000",
    "repository": REPOSITORY,
    "vulnerability_scans": None,
    "scanner_pin_digest": None,
}


def _image_review(build: dict[str, Any], review: dict[str, Any]) -> dict[str, Any]:
    """The image pre-deploy vector as Iltero Platform serves it: an accepted build, what its scans found, and a commit
    review."""
    scope = {**IMAGE_PRE_DEPLOY["organization_scope"], "environment": _environment("production", True)}
    served: dict[str, Any] = {part: [] for part in ("evaluations", "approvals")}
    change = {
        **IMAGE_PRE_DEPLOY["change"],
        "build": build,
        "accepted_external_image": None,
        "platform_digests": build["platform_digests"],
    }
    findings = unscanned_image_findings(change["image"]["digest"], AcceptedBuild.model_validate(build))
    assert isinstance(findings, list)
    return {
        **IMAGE_PRE_DEPLOY,
        **served,
        "organization_scope": scope,
        "change": change,
        "commit_review": review,
        "vulnerability_findings": [entry.model_dump(mode="json") for entry in findings],
    }


def _no_starting_point(head: str, repository: dict[str, str]) -> dict[str, Any]:
    reading = {
        key: PRE_DEPLOY["commit_review"][key] for key in ("host_reading_id", "host_reading_digest", "decided_at")
    }
    return {
        **reading,
        "repository": repository,
        "head_commit": head,
        "outcome": "no_review_starting_point",
        "written_by": MARKER,
    }


def test_an_image_deploys_commit_review_is_served_only_with_an_accepted_build() -> None:
    review = _no_starting_point(ACCEPTED_BUILD["verified_commit"], REPOSITORY)
    assert IMAGE_PRE_DEPLOY["commit_review"] == MARKER
    with pytest.raises(ValidationError, match="holds the unknown marker when the deploy has no accepted build"):
        AssuranceContext.model_validate({**IMAGE_PRE_DEPLOY, "commit_review": review})
    AssuranceContext.model_validate(_image_review(ACCEPTED_BUILD, review))


def test_an_image_deploys_commit_review_starts_at_the_accepted_builds_verified_commit_and_repository() -> None:
    message = "commit_review.head_commit and repository are the accepted build's verified_commit and repository"
    with pytest.raises(ValidationError, match=message):
        AssuranceContext.model_validate(_image_review(ACCEPTED_BUILD, _no_starting_point("1" * 40, REPOSITORY)))
    with pytest.raises(ValidationError, match=message):
        AssuranceContext.model_validate(
            _image_review(
                ACCEPTED_BUILD,
                _no_starting_point(ACCEPTED_BUILD["verified_commit"], {**REPOSITORY, "repository_id": "1"}),
            )
        )


@pytest.mark.parametrize("build_commit", [None, "9d0e1f2000000000000000000000000000000000"])
def test_a_build_commit_that_is_not_the_verified_commit_is_said_so(build_commit: str | None) -> None:
    elsewhere = {**ACCEPTED_BUILD, "build_commit": build_commit}
    review = _no_starting_point(ACCEPTED_BUILD["verified_commit"], REPOSITORY)
    message = "commit_review is build_commit_not_verified_commit exactly when"
    with pytest.raises(ValidationError, match=message):
        AssuranceContext.model_validate(_image_review(elsewhere, review))
    said = {**review, "outcome": "build_commit_not_verified_commit"}
    AssuranceContext.model_validate(_image_review(elsewhere, said))
    with pytest.raises(ValidationError, match=message):
        AssuranceContext.model_validate(_image_review(ACCEPTED_BUILD, said))
