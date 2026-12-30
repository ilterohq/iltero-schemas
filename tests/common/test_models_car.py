"""The record contract: every path it names stays inside it, and its own counts must agree."""

from __future__ import annotations

import copy
import json
from typing import Any

import pytest
from pydantic import TypeAdapter, ValidationError

from iltero_schemas.canonical import change_digest, digest_of, record_uuid
from iltero_schemas.change_types import PlanRecord
from iltero_schemas.models.common.assertion import Stage
from iltero_schemas.models.common.car import (
    CAR,
    LOCAL_BUNDLE_WITH_SIGNING_KEYS_FILE,
    PATH_OF_TWO_DIGESTS,
    PATH_OF_TWO_FILES,
    SERVER_BUNDLE_WITHOUT_SIGNING_KEYS_FILE,
    SKIP_INTEGRITY_CHECKS,
    Execution,
    ExecutionBundle,
    StageRecord,
)
from iltero_schemas.models.common.coverage import Coverage, stage_outcome
from iltero_schemas.models.common.fields import MAX_PATH_COMPONENTS, RAW_TEXT_MAX_BYTES, MemberPath
from iltero_schemas.models.common.redaction import MAX_REPORTED_PATHS
from iltero_schemas.models.common.stages import integrity_problems
from iltero_schemas.vectors.vector_signing_keys import vector_signing_keys_file_digest
from tests.conftest import POST_DEPLOY, VECTORS, binding, change, identity_record, removed
from tests.records import (
    PROJECT_CONFIG,
    RECORD,
    SCANNERS,
    add_built_in,
    count_by_digest,
    iac_change,
    keep_events_files,
    keep_the_apply_log,
    keep_the_scanner_files,
    require_its_events,
    set_path,
    top_level,
)
from tests.records import record as _record
from tests.register_order import list_register_in_order
from tests.server_runs import (
    SERVED_REPOSITORY,
    expecting_the_stages_that_need_the_server,
    keep_no_served_exceptions,
    with_keyed_digests,
)


def test_a_record_a_run_wrote_validates() -> None:
    car = CAR.model_validate(RECORD)
    assert car.run.opened_by == "local" and car.all_expected_stages_reported is False
    assert iac_change(car).plan.tool == "terraform"
    assert len(car.events_if_listed) == car.coverage.evaluations == 5
    assert car.evidence_refs and all(not ref.path.startswith("/") for ref in car.evidence_refs)


@pytest.mark.parametrize(
    "path",
    [
        "/etc/hosts",
        "../../etc/hosts",
        "units/../../etc/hosts",
        "./units/root/car.json",
        "C:/windows/system32",
        "//server/share",
        "units/" * (MAX_PATH_COMPONENTS + 1) + "file",
        "units/root/\\evil",
        "units/root/a b",
        "",
    ],
    ids=["absolute", "up", "inner up", "dot", "drive", "unc", "deep", "backslash", "space", "empty"],
)
def test_a_path_that_leaves_the_record_is_refused(path: str) -> None:
    with pytest.raises(ValidationError):
        TypeAdapter(MemberPath).validate_python(path)


def test_a_cited_path_that_leaves_the_record_is_refused_in_the_record() -> None:
    document = _record()
    document["evidence_refs"][0]["path"] = "../../../etc/hosts"
    with pytest.raises(ValidationError, match="relative path of plain names"):
        CAR.model_validate(document)


@pytest.mark.parametrize(
    ("change", "message"),
    [
        ({"coverage.evaluations": 4}, "add up to the number of evaluations"),
        ({"run.opened_by": "tracked"}, "Input should be 'server' or 'local'"),
        ({"change.plan.tool": "pulumi"}, "Input should be 'terraform'"),
        ({"metadata": {"uuid": "not-a-uuid"}}, "String should match pattern"),
        (
            {"all_expected_stages_reported": True},
            "all_expected_stages_reported is true exactly when every expected stage has reported",
        ),
    ],
    ids=lambda value: value if isinstance(value, str) else None,
)
def test_a_record_that_does_not_hold_together_is_refused(change: dict[str, Any], message: str) -> None:
    with pytest.raises(ValidationError, match=message):
        CAR.model_validate(_record(**change))


# What a record once said about itself, which is now the verifier's or the server's to say: its trust level, whether
# it determines compliance, who wrote it and whether that was verified, how it is bound together, and how long it is
# kept; and where each file it cites is stored and until when.
NO_LONGER_IN_A_RECORD = [
    ("trust_level", "self_attested"),
    ("compliance_determination", None),
    ("governance", {"run_opened_by": "local"}),
    ("integrity", {"scheme": "file_digests", "signature": None}),
    ("expires_at", None),
    ("retention_class", None),
    ("retention_reason", "no_server_scope"),
    ("metadata.issuer", {"type": "local", "identity_verified": False}),
    ("evidence_refs.0.storage_uri", None),
    ("evidence_refs.0.retention_until", None),
]


@pytest.mark.parametrize(("field", "value"), NO_LONGER_IN_A_RECORD, ids=[field for field, _ in NO_LONGER_IN_A_RECORD])
def test_a_record_does_not_vouch_for_itself_or_say_where_or_how_long_it_is_kept(field: str, value: object) -> None:
    document = _record()
    set_path(document, field, value)
    with pytest.raises(ValidationError, match="Extra inputs are not permitted"):
        CAR.model_validate(document)


def test_the_status_counts_name_every_status() -> None:
    document = _record()
    del document["coverage"]["status_counts"]["error"]
    with pytest.raises(ValidationError, match="names every status"):
        CAR.model_validate(document)


def test_an_unknown_key_anywhere_is_refused() -> None:
    document = _record()
    document["stages"]["plan"]["extra"] = 1
    with pytest.raises(ValidationError, match="extra"):
        CAR.model_validate(document)


def test_a_stage_the_record_does_not_expect_is_refused() -> None:
    document = _record()
    document["stages"]["runtime"] = copy.deepcopy(document["stages"]["plan"])
    document["stages"]["runtime"]["stage"] = "runtime"
    with pytest.raises(ValidationError, match="not one this record expects"):
        CAR.model_validate(document)


@pytest.mark.parametrize(
    ("change", "message"),
    [
        ({"stages.plan.execution.bundle": None}, "names the bundle it loaded"),
        ({"stages.plan.execution.reason": "why"}, "gives no reason"),
        ({"stages.plan.compiler.install": "source"}, "Input should be"),
        ({"stages.plan.execution.evaluator.limits": {}}, "Extra inputs"),
    ],
    ids=["half a runner", "a reason although it ran", "an install this build never writes", "limits on the stage"],
)
def test_a_stage_that_does_not_describe_a_real_run_is_refused(change: dict[str, Any], message: str) -> None:
    with pytest.raises(ValidationError, match=message):
        CAR.model_validate(_record(**change))


def test_a_stage_that_ran_no_evaluator_says_why_even_when_it_names_a_bundle() -> None:
    with pytest.raises(ValidationError, match="says why"):
        CAR.model_validate(_record(**{"stages.plan.execution.evaluator": None}))


def test_a_stage_that_ran_an_evaluator_gives_no_reason_even_when_it_names_a_bundle() -> None:
    with pytest.raises(ValidationError, match="gives no reason"):
        CAR.model_validate(_record(**{"stages.plan.execution.reason": "no_policy_check_at_the_stage"}))


# The bundle the plan stage of a record of a run the server opened loaded.
SERVED_EXECUTION_BUNDLE: dict[str, Any] = json.loads(
    (VECTORS / "records" / "iac" / "tracked_run.json").read_text(encoding="utf-8")
)["stages"]["plan"]["execution"]["bundle"]


def test_an_execution_may_name_its_bundle_and_no_evaluator_when_it_says_why() -> None:
    execution = Execution.model_validate(
        {
            "evaluator": None,
            "bundle": SERVED_EXECUTION_BUNDLE,
            "reason": "no_policy_check_at_the_stage",
            "detail": None,
        }
    )
    assert execution.evaluator is None and execution.bundle is not None


def test_a_stage_that_loads_its_projects_own_assertions_names_no_signing_keys_file() -> None:
    bundle = CAR.model_validate(RECORD).stages[Stage.PLAN].execution.bundle
    assert bundle is not None and bundle.signing_keys_file_digest is None
    with pytest.raises(ValidationError, match=LOCAL_BUNDLE_WITH_SIGNING_KEYS_FILE):
        CAR.model_validate(_record(**{"stages.plan.execution.bundle.signing_keys_file_digest": "sha256:" + "1" * 64}))


@pytest.mark.parametrize(
    ("signing_keys_file_digest", "message"),
    [(None, SERVER_BUNDLE_WITHOUT_SIGNING_KEYS_FILE), ("sha256:nope", "String should match")],
    ids=["none", "not a digest"],
)
def test_a_stage_that_loads_the_servers_bundle_names_the_signing_keys_file_it_checked_it_against(
    signing_keys_file_digest: str | None, message: str
) -> None:
    bundle = ExecutionBundle.model_validate(SERVED_EXECUTION_BUNDLE)
    assert bundle.signing_keys_file_digest == vector_signing_keys_file_digest()
    with pytest.raises(ValidationError, match=message):
        ExecutionBundle.model_validate(
            {**SERVED_EXECUTION_BUNDLE, "signing_keys_file_digest": signing_keys_file_digest}
        )


@pytest.mark.parametrize(
    ("path", "value", "message"),
    [
        ("timeout_seconds", 0, "greater than 0"),
        ("timeout_seconds", 3601, "less than or equal to 3600"),
        ("timeout_seconds", "30", "valid number"),
        ("memory_limit", {"bytes": "lots", "enforced": True, "kind": "rlimit_as"}, "valid integer"),
        ("capabilities_digest", "sha256:nope", "String should match"),
    ],
    ids=["no time", "too long", "not a number", "not a size", "not a digest"],
)
def test_limits_a_record_names_must_be_limits(path: str, value: Any, message: str) -> None:
    """A record says what its evaluations ran under; a replay applies those limits, so they are bounded here."""
    document = _record()
    document["events"][0]["provenance"]["evaluator"]["limits"][path] = value
    with pytest.raises(ValidationError, match=message):
        CAR.model_validate(document)


def test_the_evidence_register_names_each_file_by_one_digest_and_each_entry_once() -> None:
    document = _record()
    first_name = document["evidence_refs"][0]["ref_id"]
    entry = copy.deepcopy(document["evidence_refs"][0])
    entry.update(ref_id="elsewhere.json", digest="sha256:" + "0" * 64)
    document["evidence_refs"].append(entry)
    list_register_in_order(document)
    with pytest.raises(ValidationError, match=PATH_OF_TWO_DIGESTS):
        CAR.model_validate(document)
    entry["path"] = "units/root/elsewhere.json"
    entry["ref_id"] = first_name
    list_register_in_order(document)
    with pytest.raises(ValidationError, match="share a name"):
        CAR.model_validate(document)


@pytest.mark.parametrize(
    ("field", "value"),
    [("size_bytes", 1), ("media_type", "application/octet-stream"), ("canonicalization", None)],
)
def test_two_entries_naming_one_file_name_it_by_one_size_media_type_and_canonicalization(
    field: str, value: Any
) -> None:
    document = _record()
    entry = copy.deepcopy(document["evidence_refs"][0])
    entry["ref_id"] = "a-second-name.json"
    entry[field] = value if entry[field] != value else "application/json"
    document["evidence_refs"].append(entry)
    list_register_in_order(document)
    with pytest.raises(ValidationError, match=PATH_OF_TWO_FILES):
        CAR.model_validate(document, context={SKIP_INTEGRITY_CHECKS: True})


def test_two_entries_of_one_digest_may_name_one_file_as_a_record_package_keeps_them() -> None:
    document = _record()
    entry = copy.deepcopy(document["evidence_refs"][0])
    entry["ref_id"] = "a-second-name.json"
    document["evidence_refs"].append(entry)
    list_register_in_order(document)
    car = CAR.model_validate(document, context={SKIP_INTEGRITY_CHECKS: True})
    assert [ref.path for ref in car.evidence_refs].count(entry["path"]) == 2


def test_a_stage_given_no_scanner_report_says_so() -> None:
    assert CAR.model_validate(RECORD).stages[Stage.PLAN].scanners is None


def test_a_stage_records_what_each_report_said_and_what_became_of_it() -> None:
    document = _record(**{"stages.plan.scanners": copy.deepcopy(SCANNERS)})
    keep_the_scanner_files(document)
    scanners = CAR.model_validate(document).stages[Stage.PLAN].scanners
    assert scanners is not None
    (report,) = scanners.reports
    assert report.tool == "checkov" and report.results_read == 73
    assert scanners.scanner_check_mappings[0].id == "ACME.SCANNER_CHECKS.PAYMENTS"


def test_a_scanner_block_keeps_a_report_or_names_a_scanner_requirement() -> None:
    with pytest.raises(ValidationError, match="keep a report or name a scanner requirement"):
        CAR.model_validate(_record(**{"stages.plan.scanners": {**copy.deepcopy(SCANNERS), "reports": []}}))


@pytest.mark.parametrize(
    ("groups", "message"),
    [
        ([{"any_of": ["trivy"]}, {"any_of": ["checkov"]}], "the scanner requirements are sorted by their members"),
        ([{"any_of": ["checkov"]}, {"any_of": ["checkov"]}], "name each group once"),
        ([{"any_of": ["trivy", "checkov"]}], "names its scanners sorted, each once"),
        ([{"any_of": ["checkov", "checkov"]}], "names its scanners sorted, each once"),
        ([{"any_of": []}], "at least 1 item"),
    ],
    ids=["groups unsorted", "a group twice", "members unsorted", "member repeated", "empty group"],
)
def test_the_scanner_requirements_are_canonical(groups: list[dict[str, list[str]]], message: str) -> None:
    recorded = [{**group, "source": "project_file"} for group in groups]
    with pytest.raises(ValidationError, match=message):
        CAR.model_validate(
            _record(
                **{
                    "stages.plan.scanners": {
                        **copy.deepcopy(SCANNERS),
                        "scanner_requirements": recorded,
                        "scanner_requirements_declared_in": PROJECT_CONFIG,
                    }
                }
            )
        )


def test_a_report_of_a_scanner_outside_the_list_is_refused() -> None:
    scanners = copy.deepcopy(SCANNERS)
    scanners["reports"][0]["tool"] = "tfsec"
    with pytest.raises(ValidationError, match="Input should be"):
        CAR.model_validate(_record(**{"stages.plan.scanners": scanners}))


def test_one_report_per_tool_per_stage() -> None:
    scanners = copy.deepcopy(SCANNERS)
    scanners["reports"] = [scanners["reports"][0], copy.deepcopy(scanners["reports"][0])]
    with pytest.raises(ValidationError, match="one report per tool"):
        CAR.model_validate(_record(**{"stages.plan.scanners": scanners}))


@pytest.mark.parametrize(
    ("scanner_check_mapping", "message"),
    [
        ({"origin": "shipped"}, "a scanner check mapping read from a file names it"),
        ({"file_path": None}, "a scanner check mapping read from a file names it"),
    ],
)
def test_a_scanner_check_mapping_must_say_where_it_came_from(
    scanner_check_mapping: dict[str, Any], message: str
) -> None:
    """A file cannot claim to be the set the contract package ships."""
    scanners = copy.deepcopy(SCANNERS)
    scanners["scanner_check_mappings"][0] = {**scanners["scanner_check_mappings"][0], **scanner_check_mapping}
    with pytest.raises(ValidationError, match=message):
        CAR.model_validate(_record(**{"stages.plan.scanners": scanners}))


def test_a_scanner_check_mapping_read_from_a_file_names_it() -> None:
    scanners = copy.deepcopy(SCANNERS)
    scanners["scanner_check_mappings"][0] = {
        **scanners["scanner_check_mappings"][0],
        "origin": "file",
        "file_path": "scanner-check-mapping.yaml",
    }
    document = _record(**{"stages.plan.scanners": scanners})
    keep_the_scanner_files(document)
    assert CAR.model_validate(document).stages[Stage.PLAN].scanners is not None


def test_a_results_file_outside_the_record_is_refused() -> None:
    scanners = copy.deepcopy(SCANNERS)
    scanners["reports"][0]["observations"] = "../checkov.observations.json"
    with pytest.raises(ValidationError, match="String should match|relative|component"):
        CAR.model_validate(_record(**{"stages.plan.scanners": scanners}))


def _deployed(**changes: Any) -> dict[str, Any]:
    """The plan record after a post-deploy stage reported, with ``changes`` applied."""
    document = _record(
        **{"change.deployment": copy.deepcopy(POST_DEPLOY["deployment"]), "change.identity": identity_record()}
    )
    document["change"]["deployment"]["plan"]["digest"] = document["change"]["plan"]["digest"]
    # The apply ran after the plan the record evaluated.
    document["change"]["deployment"]["apply"]["timing"].update(
        started_at="2026-09-22T14:00:00Z", ended_at="2026-09-22T14:01:00Z"
    )
    document["change"]["identity"]["sources"]["plan"]["digest"] = document["change"]["plan"]["digest"]
    document["change"]["identity"]["sources"]["state"] = dict(document["change"]["deployment"]["apply"]["state"])
    document["stages"]["post_deploy"] = _post_deploy_stage(document["stages"]["plan"])
    keep_the_apply_log(document)
    add_built_in(document, "post_deploy")
    for dotted, value in changes.items():
        set_path(document, dotted, value)
    return _combined(document)


def _post_deploy_stage(plan_stage: dict[str, Any]) -> dict[str, Any]:
    """A post-deploy stage record that ran no check: one deployment in scope, nothing evaluated."""
    stage = copy.deepcopy(plan_stage)
    stage["stage"] = "post_deploy"
    stage["values_known_after_deployment"] = None
    stage["checks_enforced_in_advisory_mode"] = None
    stage["observed_at"] = "2026-09-22T14:02:00Z"
    stage["reference_time"] = {**plan_stage["reference_time"], "value": stage["observed_at"]}
    # The plan stage's events file stays named: it is an entry of the record's register.
    stage["events"] = {**plan_stage["events"], "count": 0}
    # The record keeps the deployment as it is: the stage redacts nothing.
    redacted = {**plan_stage["redaction"]["input"], "kind": "deployment"}
    stage["redaction"] = {**plan_stage["redaction"], "input": redacted, "redacted": [], "unknown": [], "exempted": []}
    stage["coverage"] = {
        **plan_stage["coverage"],
        "subjects_in_scope": {
            **plan_stage["coverage"]["subjects_in_scope"],
            "value": 1,
            "counted_from": "deployment_unit",
        },
        "subjects_evaluated": 1,
        "assertions_required": dict(plan_stage["coverage"]["assertions_required"]),
        "assertions_evaluated": 0,
        "subjects_per_assertion": {},
        "status_counts": dict.fromkeys(plan_stage["coverage"]["status_counts"], 0),
        "evaluations": 0,
    }
    require_its_events({"events": [], "stages": {"post_deploy": stage}}, "post_deploy")
    outcome = stage_outcome(Coverage.model_validate(stage["coverage"])).model_dump(mode="json")
    return {**stage, "verdict": outcome["verdict"], "evidence_status": outcome["evidence_status"]}


def _combined(document: dict[str, Any]) -> dict[str, Any]:
    """The record with its post-deploy scope naming its deployment, and its top level set from its stages."""
    if "post_deploy" in document["stages"] and document["change"]["deployment"] is not None:
        count_by_digest(document["stages"]["post_deploy"], digest_of(document["change"]["deployment"]))
    keep_events_files(document)
    return {**document, **top_level(document)}


def test_a_record_describes_the_deployment_and_its_identities_exactly_when_post_deploy_reported() -> None:
    assert iac_change(CAR.model_validate(_deployed())).deployment is not None
    document = _deployed()
    del document["stages"]["post_deploy"]
    document["events"] = [e for e in document["events"] if e["evaluation"]["stage"] != "post_deploy"]
    with pytest.raises(ValidationError, match="the deployment exactly when its post-deploy stage has reported"):
        CAR.model_validate(document)
    document = _deployed(**{"change.identity": None})
    with pytest.raises(ValidationError, match="its identities exactly when its post-deploy stage has reported"):
        CAR.model_validate(document)
    with pytest.raises(ValidationError, match="its identities exactly when"):
        CAR.model_validate(_record(**{"change.identity": identity_record()}))


def test_a_record_carries_the_identities_of_its_own_unit() -> None:
    bindings = [binding("aws_db_instance.payments"), binding("aws_s3_bucket.logs", "s3_bucket")]
    unresolved = [{"address": "aws_lambda_function.worker", "reason": "identifier_invalid"}]
    document = _deployed()
    document["change"]["identity"].update(resolved=bindings, unresolved=unresolved)
    identity = iac_change(CAR.model_validate(document)).identity
    assert identity is not None and len(identity.resolved) == 2
    document["change"]["identity"].update(resolved=[binding("aws_db_instance.x", unit="network")], unresolved=[])
    with pytest.raises(ValidationError, match="belongs to the unit"):
        CAR.model_validate(document)


def test_the_identities_are_read_from_the_applied_plan_the_deployment_names() -> None:
    document = _deployed()
    document["change"]["identity"]["sources"]["plan"]["digest"] = "sha256:" + "c" * 64
    with pytest.raises(ValidationError, match="read from the applied plan the deployment names"):
        CAR.model_validate(document)
    # Another version is refused before the two plans are compared: no rule but the tool's has a digest.
    document["change"]["identity"]["sources"]["plan"] = {
        "digest": document["change"]["plan"]["digest"],
        "digest_version": "2",
    }
    with pytest.raises(
        ValidationError,
        match="a plan digest that is not keyed names the version of the terraform redacted plan digest rule",
    ):
        CAR.model_validate(document)
    document["change"]["identity"]["sources"]["plan"] = None
    document["change"]["identity"].update(removed=None, removed_unresolved=None)
    document["change"]["identity"]["tool_data"]["deposed_deleted"] = None
    with pytest.raises(ValidationError, match="read from the applied plan the deployment names"):
        CAR.model_validate(document)


def _with_changes(*changes: dict[str, Any], **identity: Any) -> dict[str, Any]:
    document = _deployed()
    apply = document["change"]["deployment"]["apply"]
    apply["changes"] = list(changes)
    apply["tool_data"].update(summary=None, errors_reported=1)
    document["change"]["identity"].update(identity)
    return _combined(document)


def test_what_the_identities_list_as_removed_is_exactly_what_left_the_state() -> None:
    deleted = change("aws_db_instance.old", "delete", ["delete"], "applied")
    forgotten = change("aws_s3_bucket.kept", "forget", [], "no_operation")
    good = _with_changes(
        deleted,
        forgotten,
        removed=[removed("aws_db_instance.old")],
        removed_unresolved=[{"address": "aws_s3_bucket.kept", "reason": "no_resolver", "removal": "forgotten"}],
    )
    assert iac_change(CAR.model_validate(good)).identity is not None


@pytest.mark.parametrize(
    ("changes", "listed", "removal"),
    [
        ([change("aws_db_instance.old", "delete", ["delete"], "applied")], [], "deleted"),
        ([change("aws_db_instance.old", "delete", ["delete"], "errored")], ["aws_db_instance.old"], "deleted"),
        ([change("aws_db_instance.old", "update", ["update"], "applied")], ["aws_db_instance.old"], "deleted"),
        ([change("aws_db_instance.old", "replace", ["create"], "applied")], ["aws_db_instance.old"], "deleted"),
        ([change("aws_db_instance.old", "delete", ["delete"], "applied")], ["aws_db_instance.old"], "forgotten"),
    ],
    ids=[
        "a deletion left out",
        "a delete that failed listed as removed",
        "an update listed as removed",
        "a forgotten old object listed as deleted",
        "a deletion listed as forgotten",
    ],
)
def test_a_record_that_misstates_what_left_the_state_is_refused(
    changes: list[dict[str, Any]], listed: list[str], removal: str
) -> None:
    document = _with_changes(*changes, removed=[removed(address, removal=removal) for address in listed])
    with pytest.raises(ValidationError, match="exactly what left the state, and how"):
        CAR.model_validate(document)


def test_a_record_refuses_a_replan_that_is_the_evaluated_plan() -> None:
    document = _deployed()
    document["change"]["deployment"]["superseded_by"] = {"reason": "dependency_replanned"}
    document = _combined(document)
    with pytest.raises(ValidationError, match="a re-plan is a plan other than the evaluated one"):
        CAR.model_validate(document)


def test_a_record_refuses_a_saved_plan_without_its_artifact_digest() -> None:
    with pytest.raises(ValidationError, match="present exactly when artifact_digest_source is saved_plan"):
        CAR.model_validate(_record(**{"change.plan.artifact_digest_source": "saved_plan"}))


def test_a_plan_stage_observed_after_the_apply_started_is_refused() -> None:
    document = _deployed()
    document["change"]["deployment"]["apply"]["timing"]["started_at"] = "2026-09-22T13:00:13Z"
    with pytest.raises(ValidationError, match="the plan stage was observed no later than the apply started"):
        CAR.model_validate(document)


def test_the_post_deploy_stage_counts_the_deployment_the_record_describes() -> None:
    document = _deployed()
    assert iac_change(CAR.model_validate(document)).deployment is not None
    count_by_digest(document["stages"]["post_deploy"], document["change"]["plan"]["digest"])
    with pytest.raises(ValidationError, match="must count the one deployment the record describes"):
        CAR.model_validate(document)


def test_the_identities_of_a_record_are_read_from_the_state_file() -> None:
    document = _deployed()
    document["change"]["identity"]["sources"].update(read_from="refresh_plan", plan=None)
    document["change"]["identity"].update(removed=None, removed_unresolved=None)
    document["change"]["identity"]["tool_data"]["deposed_deleted"] = None
    with pytest.raises(ValidationError, match="read from the state file the deployment left"):
        CAR.model_validate(document)


def test_the_identities_are_read_from_the_state_the_deployment_was_held_to() -> None:
    document = _deployed()
    document["change"]["identity"]["sources"]["state"]["digest"] = "sha256:" + "9" * 64
    with pytest.raises(ValidationError, match="read from the state the deployment was held to"):
        CAR.model_validate(document)


def test_every_event_names_the_content_the_records_change_checked() -> None:
    document = _record()
    document["events"][0]["provenance"]["checked_content"]["digest"] = "sha256:" + "a" * 64
    with pytest.raises(ValidationError, match="every event names the content the record's change checked"):
        CAR.model_validate(document)


@pytest.mark.parametrize(
    ("flag", "message"),
    [("complete", "valid boolean"), ("applyable", "valid boolean"), ("tool_version", "valid string")],
)
def test_a_plan_flag_the_tool_did_not_report_is_its_marker_never_null(flag: str, message: str) -> None:
    with pytest.raises(ValidationError, match=message):
        PlanRecord.model_validate({**RECORD["change"]["plan"], flag: None})
    PlanRecord.model_validate({**RECORD["change"]["plan"], flag: {"__unknown": True, "reason": "not_reported_by_tool"}})


OTHER_PLAN = "sha256:" + "e" * 64


def _checked(plan_digest: str) -> dict[str, str]:
    """The record's plan, as checked content, with ``plan_digest`` for its digest."""
    plan = RECORD["change"]["plan"]
    return {"kind": "plan", "digest": plan_digest, "digest_version": plan["digest_version"], "tool": plan["tool"]}


def test_a_change_digest_is_the_digest_of_its_unit() -> None:
    document = _record(**{"change.digest": change_digest("iac_change", "root", "production", _checked(OTHER_PLAN))})
    with pytest.raises(
        ValidationError, match="change.digest is not the digest of the change type, unit, environment and plan"
    ):
        CAR.model_validate(document)
    car = CAR.model_validate(document, context={SKIP_INTEGRITY_CHECKS: True})
    assert integrity_problems(car) == [
        ("change.digest", "is not the digest of the change type, unit, environment and plan")
    ]


def test_a_record_of_a_run_the_server_opened_names_its_environment() -> None:
    document = expecting_the_stages_that_need_the_server(
        with_keyed_digests(
            _record(
                **{
                    "run.opened_by": "server",
                    "subject.environment": None,
                    "subject.source.repository": SERVED_REPOSITORY,
                }
            )
        )
    )
    for coverage in (document["coverage"], document["stages"]["plan"]["coverage"]):
        coverage["assertions_required"]["origin"] = "server_pinned"
    keep_no_served_exceptions(document)
    with pytest.raises(ValidationError, match="a record of a run the server opened names the environment"):
        CAR.model_validate(document, context={SKIP_INTEGRITY_CHECKS: True})


def test_a_change_digest_names_the_records_environment() -> None:
    plan = _checked(RECORD["change"]["plan"]["digest"])
    document = _record(**{"subject.environment.name": "staging"})
    with pytest.raises(
        ValidationError, match="change.digest is not the digest of the change type, unit, environment and plan"
    ):
        CAR.model_validate(document)
    document["change"]["digest"] = change_digest("iac_change", "root", "staging", plan)
    assert iac_change(CAR.model_validate(document)).digest == change_digest("iac_change", "root", "staging", plan)


def test_a_records_id_is_the_one_its_run_and_unit_give() -> None:
    document = _record(**{"metadata.uuid": record_uuid(RECORD["run"]["id"], "another-unit")})
    with pytest.raises(ValidationError, match="metadata.uuid is not the id of the record's run and unit"):
        CAR.model_validate(document)
    car = CAR.model_validate(document, context={SKIP_INTEGRITY_CHECKS: True})
    assert ("metadata.uuid", "is not the id of the record's run and unit") in integrity_problems(car)


@pytest.mark.parametrize("value", [1, "true", "no", [True]])
def test_only_true_skips_the_integrity_checks(value: object) -> None:
    document = _record(**{"stages.plan.verdict.value": "met", "stages.plan.verdict.reason": None})
    CAR.model_validate(document, context={SKIP_INTEGRITY_CHECKS: True})
    with pytest.raises(ValidationError, match="is not the verdict the stage's counts give"):
        CAR.model_validate(document, context={SKIP_INTEGRITY_CHECKS: value})


def test_a_stage_compiled_from_a_wheel_names_the_wheel() -> None:
    stage = copy.deepcopy(RECORD["stages"]["plan"])
    stage["compiler"] = {**stage["compiler"], "install": "wheel", "contract_digest": None}
    with pytest.raises(ValidationError, match="an installed contract package has a digest"):
        StageRecord.model_validate(stage)


def test_the_identities_count_exactly_the_deposed_objects_the_apply_destroyed() -> None:
    deposed = [
        {"address": "aws_db_instance.db", "key": "bb9fd791", "outcome": "applied"},
        {"address": "aws_db_instance.db", "key": "cc0a1b2d", "outcome": "errored"},
    ]
    for counted, valid in ((1, True), (0, False), (2, False)):
        document = _deployed()
        document["change"]["deployment"]["apply"]["tool_data"].update(summary=None, errors_reported=1, deposed=deposed)
        document["change"]["identity"]["tool_data"]["deposed_deleted"] = counted
        scope = document["stages"]["plan"]["coverage"]["subjects_in_scope"]
        last = max((entry["plan_index"] for entry in scope["excluded"]), default=-1)
        scope["excluded"] = [
            *scope["excluded"],
            *({"plan_index": last + i, "id": "aws_db_instance.db", "reason": "deposed"} for i in (1, 2)),
        ]
        document = _combined(document)
        if valid:
            assert iac_change(CAR.model_validate(document)).identity is not None
            continue
        with pytest.raises(ValidationError, match="count exactly the deposed objects the apply destroyed"):
            CAR.model_validate(document)


@pytest.mark.parametrize(
    ("path", "value"),
    [
        ("stages.plan.reference_time", {"value": "2026-09-22T13:00:13.568Z", "trust": "attested"}),
        ("stages.plan.reference_time.anything", [1, 2]),
        ("stages.plan.redaction", {}),
        ("stages.plan.redaction.input.kind", "artifact"),
        ("stages.plan.redaction.redacted", [{"path": ["resources", 0, "after", "password"], "reason": "Not A Token"}]),
        ("stages.plan.redaction.redacted", [{"path": ["resources", 0], "reason": "matched_pattern"}]),
        ("subject.source", {"x": 1}),
        ("subject.source.vcs", "svn"),
    ],
    ids=[
        "time-no-source",
        "time-extra",
        "redaction-empty",
        "redaction-kind",
        "redaction-reason",
        "redaction-reason-unlisted",
        "source",
        "vcs",
    ],
)
def test_the_reference_time_redaction_report_and_source_have_their_shape(path: str, value: Any) -> None:
    with pytest.raises(ValidationError):
        CAR.model_validate(_record(**{path: value}))


def test_a_redaction_report_keeps_each_key_of_a_path_as_written() -> None:
    odd = ["resources", 0, "after", "tags", "a key\nwith a line." + "x" * 3000, ""]
    document = _record(
        **{
            "stages.plan.redaction.unknown": [odd],
            "stages.plan.redaction.exempted": [{"path": odd, "reason": "Public by design"}],
        }
    )
    assert CAR.model_validate(document).stages[Stage.PLAN].redaction.unknown == [odd]


@pytest.mark.parametrize(
    ("path", "value"),
    [
        ("stages.plan.redaction.unknown", [["x" * (RAW_TEXT_MAX_BYTES + 1)]]),
        ("stages.plan.redaction.unknown", [["p"] * 65]),
        ("stages.plan.redaction.unknown", [[-1]]),
        ("stages.plan.redaction.unknown", [[True]]),
        ("stages.plan.redaction.unknown", ["p"]),
        ("stages.plan.redaction.unknown", [[f"p{i}"] for i in range(MAX_REPORTED_PATHS + 1)]),
        ("stages.plan.redaction.exempted", [{"path": ["p"], "reason": "line\nbreak"}]),
        ("stages.plan.redaction.exempted", [{"path": ["p"], "reason": ""}]),
    ],
    ids=[
        "key-too-long",
        "path-too-deep",
        "negative-index",
        "boolean-segment",
        "dotted-text",
        "too-many-paths",
        "reason-control",
        "reason-empty",
    ],
)
def test_a_redaction_report_is_bounded_and_its_exemption_reasons_are_plain_text(path: str, value: Any) -> None:
    with pytest.raises(ValidationError):
        CAR.model_validate(_record(**{path: value}))


def test_raw_text_is_bounded_in_utf8_bytes() -> None:
    at_limit = "\u00e9" * (RAW_TEXT_MAX_BYTES // 2)
    accepted = CAR.model_validate(_record(**{"stages.plan.redaction.unknown": [[at_limit]]}))
    assert accepted.stages[Stage.PLAN].redaction.unknown == [[at_limit]]
    with pytest.raises(ValidationError, match=f"at most {RAW_TEXT_MAX_BYTES} bytes"):
        CAR.model_validate(_record(**{"stages.plan.redaction.unknown": [[at_limit + "\u00e9"]]}))


@pytest.mark.parametrize(
    ("time", "message"),
    [
        ({"value": "2026-09-22T13:00:14Z"}, "uses the time it observed"),
        ({"source": "server"}, "no time from the server"),
        ({"trust": "asserted"}, "Extra inputs are not permitted"),
        ({"source": "timestamp_authority"}, "Input should be 'server' or 'runner_clock'"),
    ],
    ids=["clock-not-observed", "local-server-time", "a trust word", "a timestamp authority"],
)
def test_a_stage_reference_time_claims_no_more_than_its_source(time: dict[str, Any], message: str) -> None:
    reference_time = {**RECORD["stages"]["plan"]["reference_time"], **time}
    with pytest.raises(ValidationError, match=message):
        CAR.model_validate(_record(**{"stages.plan.reference_time": reference_time}))


def test_a_clock_time_written_another_way_is_the_same_instant() -> None:
    observed = RECORD["stages"]["plan"]["observed_at"]
    written = observed.replace("Z", "000Z") if "." in observed else observed.replace("Z", ".000Z")
    reference_time = {**RECORD["stages"]["plan"]["reference_time"], "value": written}
    CAR.model_validate(_record(**{"stages.plan.reference_time": reference_time}))


def test_a_stage_names_a_local_bundles_content_digest_and_key_as_null() -> None:
    document = _record()
    document["stages"]["plan"]["execution"]["bundle"]["key_id"] = "iltero-signing-test"
    with pytest.raises(ValidationError, match="exactly when its kind is server"):
        CAR.model_validate(document)


def test_a_scanner_check_mapping_file_is_named_by_its_path_in_the_project() -> None:
    scanners = copy.deepcopy(SCANNERS)
    scanners["scanner_check_mappings"][0] = {
        **scanners["scanner_check_mappings"][0],
        "origin": "file",
        "file_path": "config/scanner-check-mapping.yaml",
    }
    document = _record(**{"stages.plan.scanners": scanners})
    keep_the_scanner_files(document)
    assert CAR.model_validate(document).stages[Stage.PLAN].scanners is not None


@pytest.mark.parametrize("path", ["../scanner-check-mapping.yaml", "/scanner-check-mapping.yaml", "./a.yaml"])
def test_a_scanner_check_mapping_file_outside_the_project_or_not_in_its_plain_form_is_refused(path: str) -> None:
    scanners = copy.deepcopy(SCANNERS)
    scanners["scanner_check_mappings"][0] = {**scanners["scanner_check_mappings"][0], "file_path": path}
    with pytest.raises(ValidationError, match="must be a relative path inside the project"):
        CAR.model_validate(_record(**{"stages.plan.scanners": scanners}))
