"""Who opened a record's run, said the same way everywhere; a record of a run the tool opened claims no more."""

from __future__ import annotations

import copy
import json
from typing import Any

import pytest
from pydantic import BaseModel, ValidationError

from iltero_schemas.change_types.common.registry import ACTIVITIES
from iltero_schemas.models.common.assertion import Stage
from iltero_schemas.models.common.car import CAR, SKIP_INTEGRITY_CHECKS
from iltero_schemas.models.common.change_type import (
    EXTERNAL_IMAGE_SCAN_ACTIVITY,
    IAC_CHANGE_ACTIVITY,
    IAC_RUNTIME_CHECK_ACTIVITY,
    IMAGE_BUILD_ACTIVITY,
    IMAGE_DEPLOY_ACTIVITY,
)
from iltero_schemas.models.common.provenance import (
    SERVER_RUN_SOURCE_REPOSITORY,
    SERVER_RUN_STAGE_OF_ANOTHER_BUNDLE,
    recorded_requirement_places,
)
from iltero_schemas.models.common.scanners import RecordedScannerRequirement
from iltero_schemas.models.common.unknown_markers import NotSuppliedByTheServer
from iltero_schemas.vectors.vector_signing_keys import vector_signing_keys_file_digest
from tests.conftest import VECTORS, documents
from tests.records import (
    PROJECT_CONFIG,
    SCANNERS,
    THROUGH_PRE_DEPLOY,
    UNKNOWN,
    keep_events_files,
    keep_the_scanner_files,
    ran_by_the_cli,
    record,
    set_path,
    valid_case_record,
    with_commit_review_check,
)
from tests.server_runs import (
    SERVED_ALLOWED_PIPELINE_DEFINITIONS,
    SERVED_MAPPING_USED,
    SERVED_PRODUCTION,
    SERVED_REPOSITORY,
    expecting_the_stages_that_need_the_server,
    from_the_servers_bundle,
    keep_no_served_exceptions,
    leaving_out_the_stages_that_need_the_server,
    served,
    with_keyed_digests,
    with_the_servers_production,
)

_READER = {SKIP_INTEGRITY_CHECKS: True}
# A record of an image deploy in a run the tool opened, whose pre-deploy stage reads no values from the server.
IMAGE_DEPLOYED: dict[str, Any] = json.loads(
    (VECTORS / "records" / "image" / "local_run_deploy_rolled_out.json").read_text(encoding="utf-8")
)
SERVER_BUNDLE = {
    "kind": "server",
    "tarball_digest": "sha256:" + "5" * 64,
    "content_digest": "sha256:" + "6" * 64,
    "key_id": "iltero-signing-test",
}


def _opened_by_the_server() -> dict[str, Any]:
    document = record(
        **{
            "run.opened_by": "server",
            "subject.source.repository": SERVED_REPOSITORY,
            "stages.plan.coverage.assertions_required.origin": "server_pinned",
            "coverage.assertions_required.origin": "server_pinned",
        }
    )
    with_the_servers_production(document, production=SERVED_PRODUCTION)
    keep_no_served_exceptions(document)
    with_keyed_digests(document)
    from_the_servers_bundle(document)
    keep_events_files(document)
    return expecting_the_stages_that_need_the_server(document)


@pytest.mark.parametrize(
    ("field", "value", "message"),
    [
        ("run.opened_by", "local", "server_pinned exactly when"),
        ("stages.plan.coverage.assertions_required.origin", "project_files", "server_pinned exactly when"),
    ],
    ids=["opened locally", "checks counted from the project's files"],
)
def test_who_opened_the_run_is_said_the_same_way_everywhere(field: str, value: str, message: str) -> None:
    document = _opened_by_the_server()
    set_path(document, field, value)
    if document["run"]["opened_by"] == "local":
        leaving_out_the_stages_that_need_the_server(document)
        with_keyed_digests(document, keyed=False)
        keep_events_files(document)
    with pytest.raises(ValidationError, match=message):
        CAR.model_validate(document, context=_READER)


@pytest.mark.parametrize("where", ["event", "stage"])
def test_a_record_of_a_run_the_tool_opened_names_no_server_bundle(where: str) -> None:
    document = record()
    if where == "event":
        document["events"][0]["provenance"]["bundle"] = SERVER_BUNDLE
    else:
        document["stages"]["plan"]["execution"]["bundle"] = {
            **document["stages"]["plan"]["execution"]["bundle"],
            **SERVER_BUNDLE,
            "signing_keys_file_digest": vector_signing_keys_file_digest(),
        }
    with pytest.raises(ValidationError, match="names no server bundle"):
        CAR.model_validate(document)


def test_a_stage_of_a_run_the_server_opened_that_names_a_bundle_names_the_servers_bundle() -> None:
    """A stage of a run the server opened loads only the server's bundle, whatever its events name, so even a stage
    that evaluated nothing cannot name the project's own assertions in its place."""
    document = _opened_by_the_server()
    CAR.model_validate(document, context=_READER)
    document["stages"]["plan"]["execution"]["bundle"].update(
        kind="local_bundle", content_digest=None, key_id=None, signing_keys_file_digest=None
    )
    with pytest.raises(ValidationError, match=SERVER_RUN_STAGE_OF_ANOTHER_BUNDLE):
        CAR.model_validate(document, context=_READER)


def test_a_record_of_a_run_the_server_opened_names_the_repository_its_source_comes_from() -> None:
    document = _opened_by_the_server()
    CAR.model_validate(document, context=_READER)
    document["subject"]["source"]["repository"] = None
    with pytest.raises(ValidationError, match=SERVER_RUN_SOURCE_REPOSITORY):
        CAR.model_validate(document, context=_READER)


def test_a_record_of_a_run_the_tool_opened_may_name_no_repository() -> None:
    document = record()
    assert document["subject"]["source"]["repository"] is None
    CAR.model_validate(document, context=_READER)


def test_a_record_of_a_run_the_tool_opened_has_no_evaluations_from_a_server_bundle() -> None:
    document = copy.deepcopy(record())
    # An evaluation that ran no evaluator names no bundle, so only the record can refuse its source.
    event = document["events"][0]
    event["provenance"].update({"assertion_source": "server_bundle", "bundle": None, "evaluator": None})
    event["evaluation"].update({"status": "not_evaluated", "status_reason": "evaluator_unavailable"})
    with pytest.raises(ValidationError, match="has no evaluations from a server bundle"):
        CAR.model_validate(document, context=_READER)


def test_a_record_of_a_run_the_tool_opened_counts_its_checks_from_the_projects_files() -> None:
    document = record(**{"stages.plan.coverage.assertions_required.origin": "server_pinned"})
    with pytest.raises(ValidationError, match="server_pinned exactly when"):
        CAR.model_validate(document, context=_READER)


def test_a_record_of_a_run_the_tool_opened_has_no_values_from_the_server() -> None:
    document = copy.deepcopy(IMAGE_DEPLOYED)
    event = next(e for e in document["events"] if e["evaluation"]["stage"] == "pre_deploy")
    event["provenance"]["served_by"] = "server"
    with pytest.raises(ValidationError, match="has no values from the server"):
        CAR.model_validate(document, context=_READER)


@pytest.mark.parametrize(
    ("status", "reason"),
    [("pass", None), ("fail", None), ("not_applicable", "when_guard_excluded"), ("unknown", "path_missing")],
)
def test_a_run_the_tool_opened_never_decides_its_commit_review(status: str, reason: str | None) -> None:
    with pytest.raises(ValidationError, match="never pass, fail or not_applicable, on a run the tool opened"):
        CAR.model_validate(with_commit_review_check(IMAGE_DEPLOYED, status, reason), context=_READER)


@pytest.mark.parametrize(
    ("status", "reason"),
    [
        ("unknown", "not_supplied_by_the_server"),
        ("not_evaluated", "evaluator_unavailable"),
        ("error", "adapter_parse_failure"),
    ],
)
def test_a_run_the_tool_opened_may_leave_its_commit_review_undecided(status: str, reason: str) -> None:
    CAR.model_validate(with_commit_review_check(IMAGE_DEPLOYED, status, reason), context=_READER)


@pytest.mark.parametrize("status", ["pass", "fail"])
def test_a_commit_review_check_passes_or_fails_only_on_values_read_from_the_server(status: str) -> None:
    document = served(with_commit_review_check(THROUGH_PRE_DEPLOY, status, None))
    for event in document["events"]:
        if event["evaluation"]["stage"] == "pre_deploy":
            event["provenance"]["served_by"] = "none"
    with pytest.raises(ValidationError, match="passes or fails only on values read from the server"):
        CAR.model_validate(document, context=_READER)


def test_a_run_the_server_opened_names_the_served_exceptions_only_at_the_stage_its_activity_applies_them_at() -> None:
    document = served(THROUGH_PRE_DEPLOY)
    document["stages"]["pre_deploy"]["served_exceptions"] = copy.deepcopy(
        document["stages"]["plan"]["served_exceptions"]
    )
    with pytest.raises(ValidationError, match="named at the stage its activity applies them at, and only there"):
        CAR.model_validate(document, context=_READER)


def test_a_change_applies_served_exceptions_at_its_plan_stage_and_an_image_deploy_at_its_pre_deploy_stage() -> None:
    assert {activity.name: activity.stage_that_applies_served_exceptions for activity in ACTIVITIES.values()} == {
        IAC_CHANGE_ACTIVITY: Stage.PLAN,
        IAC_RUNTIME_CHECK_ACTIVITY: None,
        IMAGE_BUILD_ACTIVITY: None,
        IMAGE_DEPLOY_ACTIVITY: Stage.PRE_DEPLOY,
        EXTERNAL_IMAGE_SCAN_ACTIVITY: None,
    }


def test_an_activity_works_out_which_failed_results_served_exceptions_cover_exactly_when_it_applies_them() -> None:
    for activity in ACTIVITIES.values():
        assert (activity.served_exception_coverage is None) == (activity.stage_that_applies_served_exceptions is None)


SERVED_CASE = "iac_record_of_a_run_the_server_opened_whose_plan_stage_names_a_failed_result_a_served_exception_covers"


def _named(record: dict[str, Any], status: str, assertion_id: str) -> dict[str, Any]:
    """The assertion of the plan stage's event of ``assertion_id`` whose result is ``status``."""
    return next(
        e["assertion"]
        for e in record["events"]
        if e["evaluation"]["status"] == status and e["assertion"]["id"] == assertion_id
    )


@pytest.mark.parametrize(
    "change",
    ["a passed result", "the failed result's assertion of another digest", "a resource the result is not about"],
)
def test_each_failed_result_a_served_exception_covers_is_a_failed_result_of_the_stage(change: str) -> None:
    record = valid_case_record("iac", SERVED_CASE)
    failure = record["stages"]["plan"]["served_exceptions"]["excepted_failures"][0]
    if change == "a passed result":
        failure["assertion"] = _named(record, "pass", "ILT.IAC.RESOURCE.AWS.RDS.NOT_PUBLIC")
        failure["resource"] = {**failure["resource"], "value": "aws_db_instance.payments"}
    elif change == "a resource the result is not about":
        failure["resource"] = {**failure["resource"], "value": "aws_s3_bucket.website"}
    else:
        failure["assertion"] = {**failure["assertion"], "digest": "sha256:" + "a" * 64}
    with pytest.raises(ValidationError, match="is a failed result of the stage, by its assertion, resource and engine"):
        CAR.model_validate(record, context=_READER)


def _vector(name: str) -> dict[str, Any]:
    document: dict[str, Any] = json.loads((VECTORS / "records" / "iac" / f"{name}.json").read_text(encoding="utf-8"))
    return document


@pytest.mark.parametrize("source", ["custom_rego", "local", "contract_starter"])
def test_a_record_of_a_run_the_server_opened_evaluates_only_assertions_from_the_servers_bundle(source: str) -> None:
    document = served(_vector("local_run_scanned_project"))
    ran_by_the_cli(document)
    event = next(
        e
        for e in document["events"]
        if e["assertion"]["id"].startswith("ILT" if source == "contract_starter" else "ACME")
        and (e["provenance"]["evaluator"] or {}).get("engine") == "opa"
    )
    event["provenance"]["assertion_source"] = source
    keep_events_files(document)
    with pytest.raises(ValidationError, match="evaluates only assertions from the server's bundle"):
        CAR.model_validate(document, context=_READER)


def test_a_record_of_a_run_the_server_opened_postpones_no_check() -> None:
    with pytest.raises(ValidationError, match="postpones no check until after the deployment"):
        CAR.model_validate(served(_vector("local_run_postponed")), context=_READER)


@pytest.mark.parametrize("origins", [["shipped"], ["file", "shipped"]], ids=["shipped", "project_and_shipped"])
def test_a_record_of_a_run_the_server_opened_applies_only_the_scanner_check_mapping_it_served(
    origins: list[str],
) -> None:
    # The stage reads a report that decided nothing, so the scanner verdicts' own rules have nothing to refuse.
    document = _opened_by_the_server()
    scanners = copy.deepcopy(SCANNERS)
    scanners["scanner_check_mappings"] = [m for m in scanners["scanner_check_mappings"] if m["origin"] in origins]
    document["stages"]["plan"]["scanners"] = scanners
    ran_by_the_cli(document)
    keep_the_scanner_files(document)
    with pytest.raises(ValidationError, match="applies only the scanner check mapping it served"):
        CAR.model_validate(document, context=_READER)


def test_a_record_of_a_run_the_tool_opened_applies_no_scanner_check_mapping_the_server_served() -> None:
    document = record()
    scanners = copy.deepcopy(SCANNERS)
    scanners["scanner_check_mappings"] = [dict(SERVED_MAPPING_USED)]
    document["stages"]["plan"]["scanners"] = scanners
    keep_the_scanner_files(document)
    with pytest.raises(ValidationError, match="applies no scanner check mapping the server served"):
        CAR.model_validate(document, context=_READER)


PRODUCTION_RULE = "names whether its environment is production exactly when the server opened its run"


def test_a_record_of_a_run_the_tool_opened_keeps_the_unknown_marker_for_whether_its_environment_is_production() -> None:
    document = record()
    environment = CAR.model_validate(document, context=_READER).subject.environment
    assert environment is not None and isinstance(environment.production, NotSuppliedByTheServer)
    document["subject"]["environment"].update(
        production=True, allowed_pipeline_definitions=SERVED_ALLOWED_PIPELINE_DEFINITIONS
    )
    with pytest.raises(ValidationError, match=PRODUCTION_RULE):
        CAR.model_validate(document, context=_READER)


def test_a_record_of_a_run_the_server_opened_names_whether_its_environment_is_production() -> None:
    document = _opened_by_the_server()
    environment = CAR.model_validate(document, context=_READER).subject.environment
    assert environment is not None and environment.production is SERVED_PRODUCTION
    document["subject"]["environment"].update(production=dict(UNKNOWN), allowed_pipeline_definitions=dict(UNKNOWN))
    with pytest.raises(ValidationError, match=PRODUCTION_RULE):
        CAR.model_validate(document, context=_READER)


def test_a_served_scanner_check_mapping_is_signed_by_the_key_that_signed_its_stages_bundle() -> None:
    document = json.loads(
        (VECTORS / "records" / "iac" / "tracked_run_scanned_with_the_served_mapping.json").read_text(encoding="utf-8")
    )
    CAR.model_validate(document, context={SKIP_INTEGRITY_CHECKS: True})
    document["stages"]["plan"]["execution"]["bundle"]["key_id"] = "dev-scanner-check-mapping-vectors"
    with pytest.raises(
        ValidationError, match="a served scanner check mapping is signed by the key that signed its stage"
    ):
        CAR.model_validate(document, context={SKIP_INTEGRITY_CHECKS: True})


@pytest.mark.parametrize(
    ("name", "stage"),
    [
        ("iac/tracked_run_deployed.json", "post_deploy"),
        ("image/tracked_run_deploy_rolled_out.json", "post_deploy"),
        ("image/tracked_run_deploy_rolled_out.json", "post_verify"),
    ],
)
def test_a_stage_takes_its_reference_time_from_the_server_only_where_its_activity_binds_a_signed_time(
    name: str, stage: str
) -> None:
    document = json.loads((VECTORS / "records" / name).read_text(encoding="utf-8"))
    document["stages"][stage]["reference_time"]["source"] = "server"
    activity = document["change"]["activity"]
    with pytest.raises(ValidationError, match=f"the {stage} stage of an {activity} record never takes its reference"):
        CAR.model_validate(document, context=_READER)


def _tracked_run_with_limits(**changes: Any) -> dict[str, Any]:
    """The tracked run's record, its OPA evaluations' limits changed by ``changes``: a dotted path into the limits."""
    document: dict[str, Any] = json.loads(
        (VECTORS / "records" / "iac" / "tracked_run.json").read_text(encoding="utf-8")
    )
    for event in document["events"]:
        evaluator = event["provenance"]["evaluator"]
        if evaluator is not None and evaluator["engine"] == "opa":
            for path, value in changes.items():
                target = evaluator["limits"]
                *parents, last = path.split(".")
                for name in parents:
                    target = target[name]
                target[last] = value
    return document


@pytest.mark.parametrize(
    ("path", "value"),
    [
        ("timeout_seconds", 30.0),
        ("max_output_bytes", 1_000_000),
        ("evaluations_per_process", 32),
        ("input_bytes_per_process", 8 * 1024 * 1024),
        ("memory_limit.bytes", 256 * 1024 * 1024),
        ("memory_limit.bytes", 1024 * 1024 * 1024),
        ("memory_limit.enforced", True),
        ("memory_limit.kind", "rlimit_data"),
    ],
)
def test_a_server_run_evaluates_under_the_contract_limits(path: str, value: Any) -> None:
    CAR.model_validate(_tracked_run_with_limits(), context=_READER)
    with pytest.raises(ValidationError, match="evaluates under the contract's evaluation limits"):
        CAR.model_validate(_tracked_run_with_limits(**{path: value}), context=_READER)


def test_a_server_run_may_name_no_memory_cap_where_the_platform_enforces_none() -> None:
    held = _tracked_run_with_limits(**{"memory_limit.enforced": False, "memory_limit.kind": "none"})
    CAR.model_validate(held, context=_READER)
    enforced = _tracked_run_with_limits(**{"memory_limit.enforced": True, "memory_limit.kind": "rlimit_as"})
    CAR.model_validate(enforced, context=_READER)


def test_a_local_run_may_name_other_limits() -> None:
    document = record()
    for event in document["events"]:
        evaluator = event["provenance"]["evaluator"]
        if evaluator is not None and evaluator["engine"] == "opa":
            evaluator["limits"].update(
                timeout_seconds=7.5, evaluations_per_process=3, input_bytes_per_process=9, max_output_bytes=5
            )
    CAR.model_validate(document, context=_READER)


def _tracked_run_with_first_evaluation(**changes: Any) -> dict[str, Any]:
    """The tracked run's record, its first pre-deploy evaluation (the policy engine's, over an input) changed by
    ``changes`` in its ``evaluation`` or ``provenance``."""
    document: dict[str, Any] = json.loads(
        (VECTORS / "records" / "iac" / "tracked_run.json").read_text(encoding="utf-8")
    )
    event = next(each for each in document["events"] if each["provenance"]["input_digest"] is not None)
    event["evaluation"].update(changes.pop("evaluation", {}))
    event["provenance"].update(changes)
    return document


_NO_WORDS = {"policy_reason": None, "observations": None}


def test_an_evaluation_the_engine_ran_in_a_server_run_names_its_input_but_one_with_no_subject() -> None:
    errored = {"status": "error", "status_reason": "evaluator_crash", **_NO_WORDS}
    document = _tracked_run_with_first_evaluation(evaluation=errored, input_digest=None)
    with pytest.raises(ValidationError, match="names its input, unless no subject was in scope"):
        CAR.model_validate(document, context=_READER)


def test_an_evaluation_with_no_evaluator_may_name_an_input_in_a_server_run() -> None:
    unavailable = {"status": "not_evaluated", "status_reason": "evaluator_unavailable", **_NO_WORDS}
    document = _tracked_run_with_first_evaluation(
        evaluation=unavailable, evaluator=None, bundle=None, compiled_digest=None, compiler=None
    )
    CAR.model_validate(document, context=_READER)


@pytest.mark.parametrize(
    ("status", "reason"),
    [("not_evaluated", "timeout"), ("error", "compile_failure"), ("error", "bundle_verification_failed")],
)
def test_an_evaluation_the_engine_ran_in_a_server_run_states_what_the_engine_gives(status: str, reason: str) -> None:
    document = _tracked_run_with_first_evaluation(evaluation={"status": status, "status_reason": reason, **_NO_WORDS})
    with pytest.raises(ValidationError, match="states a status a policy gives, or an error"):
        CAR.model_validate(document, context=_READER)


def test_an_evaluation_run_under_no_memory_limit_does_not_state_that_it_ran_out_of_memory() -> None:
    lacking = {"status": "error", "status_reason": "evaluator_memory_limit", **_NO_WORDS}
    document = _tracked_run_with_first_evaluation(evaluation=lacking)
    with pytest.raises(ValidationError, match="does not state that it ran out of memory"):
        CAR.model_validate(document, context=_READER)


def test_an_enforced_memory_limit_is_between_the_minimum_and_the_contracts_and_names_a_kind() -> None:
    enforced = {"memory_limit.enforced": True, "memory_limit.kind": "rlimit_data"}
    for bytes_named in (128 * 1024 * 1024, 256 * 1024 * 1024, 512 * 1024 * 1024):
        CAR.model_validate(_tracked_run_with_limits(**enforced, **{"memory_limit.bytes": bytes_named}), context=_READER)
    with pytest.raises(ValidationError, match="evaluates under the contract's evaluation limits"):
        CAR.model_validate(
            _tracked_run_with_limits(**enforced, **{"memory_limit.bytes": 512 * 1024 * 1024 + 1}), context=_READER
        )


@pytest.mark.parametrize("bytes_named", [0, 1, 64 * 1024 * 1024, 128 * 1024 * 1024 - 1])
def test_a_server_run_names_no_enforced_memory_limit_below_the_least_a_program_may_ask_for(bytes_named: int) -> None:
    enforced = {"memory_limit.enforced": True, "memory_limit.kind": "rlimit_data", "memory_limit.bytes": bytes_named}
    with pytest.raises(ValidationError, match="names an enforced memory limit of at least 128 MiB"):
        CAR.model_validate(_tracked_run_with_limits(**enforced), context=_READER)


TRACKED_SCANNED = "iac/tracked_run_scanned_with_the_served_mapping.json"


def _scanned(name: str, edits: dict[str, Any] | None = None) -> dict[str, Any]:
    document: dict[str, Any] = json.loads((VECTORS / "records" / name).read_text(encoding="utf-8"))
    for path, value in (edits or {}).items():
        set_path(document, path, value)
    return document


def test_a_record_of_a_run_the_server_opened_says_its_scanner_requirements_came_from_the_server() -> None:
    for edits in (
        {"stages.plan.scanners.scanner_requirements.0.source": "command_line"},
        {
            "stages.plan.scanners.scanner_requirements.0.source": "project_file",
            "stages.plan.scanners.scanner_requirements_declared_in": PROJECT_CONFIG,
        },
        {"stages.plan.scanners.scanner_requirements_declared_in": PROJECT_CONFIG},
    ):
        with pytest.raises(ValidationError, match="came from the server and names no project file for them"):
            CAR.model_validate(_scanned(TRACKED_SCANNED, edits))


def test_a_record_of_a_run_the_tool_opened_has_no_scanner_requirement_from_the_server() -> None:
    document = _scanned(
        "iac/local_run_scanned_project_required.json", {"stages.plan.scanners.scanner_requirements.0.source": "server"}
    )
    with pytest.raises(ValidationError, match="has no scanner requirement from the server"):
        CAR.model_validate(document)


def _scanner_requirement_lists(value: Any) -> list[int]:
    """The identity of every list of ``RecordedScannerRequirement`` that a model and the models under it hold."""
    if isinstance(value, BaseModel):
        found = []
        for name in type(value).model_fields:
            held = getattr(value, name)
            if isinstance(held, list) and held and all(isinstance(each, RecordedScannerRequirement) for each in held):
                found.append(id(held))
            found += _scanner_requirement_lists(held)
        return found
    if isinstance(value, list | tuple):
        return [identity for each in value for identity in _scanner_requirement_lists(each)]
    if isinstance(value, dict):
        return [identity for each in value.values() for identity in _scanner_requirement_lists(each)]
    return []


def test_every_list_of_scanner_requirements_a_record_holds_is_one_the_source_check_reads() -> None:
    """A list of scanner requirements that no stage's scanners and no activity's ``requirement_places`` reach would
    escape the check of where requirements came from."""
    paths = documents("records")
    assert paths
    held_somewhere = 0
    for path in paths:
        car = CAR.model_validate(json.loads(path.read_text(encoding="utf-8")), context={SKIP_INTEGRITY_CHECKS: True})
        held = _scanner_requirement_lists(car)
        read = {id(place.groups) for place in recorded_requirement_places(car)}
        assert set(held) <= read, path.name
        held_somewhere += len(held)
    assert held_somewhere
