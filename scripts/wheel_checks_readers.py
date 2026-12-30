"""The checks of ``check_wheel_verifies.py`` over the smaller readers a verifier relies on: how a result is worked out
again, how a cloud identity is resolved, how a document, a manifest or an attestation is read, and whose an assertion
is."""

from __future__ import annotations

import copy
import json
from dataclasses import asdict
from functools import partial
from typing import Any

from pydantic import TypeAdapter
from wheel_check_support import NotReproducedError, cases, read_vector, refused_with, require

from iltero_schemas.assertions.built_in import SHIPPED_ASSERTIONS
from iltero_schemas.assertions.paths import SHIPPED_DOCUMENTS
from iltero_schemas.ast import parse
from iltero_schemas.canonical import canonical_bytes, digest
from iltero_schemas.categories.common.shipped import SHIPPED_CATEGORY_TABLE
from iltero_schemas.change_types import ACTIVITIES, evaluates_assertion, evaluates_assertion_at
from iltero_schemas.models.common.assertion import Stage
from iltero_schemas.models.common.assertion_origin import assertion_origin
from iltero_schemas.models.common.base import API_VERSION
from iltero_schemas.models.common.car import CAR, SKIP_INTEGRITY_CHECKS
from iltero_schemas.models.common.checks_only_a_server_decides import value_only_a_server_supplies
from iltero_schemas.models.common.context import AssuranceContext
from iltero_schemas.models.common.evaluation_batches import (
    all_evaluation_batches,
    decided_again_order,
    evaluation_batches,
)
from iltero_schemas.models.common.evaluation_fields import evaluation_fields
from iltero_schemas.models.common.event import AssuranceEvent
from iltero_schemas.models.common.evidence_status import value_only_a_server_supplies_detail
from iltero_schemas.models.common.fields import Identity
from iltero_schemas.models.common.input_event_ties import input_event_problem
from iltero_schemas.models.common.kept_input_reader import read_kept_input
from iltero_schemas.models.common.policy_result_differences import group_result_differences, policy_result_differences
from iltero_schemas.models.common.sent_documents import SentDocumentError, SentDocumentLimits, read_sent_document
from iltero_schemas.models.common.served_input_parts import served_input_part_problems
from iltero_schemas.models.common.server_held_parts import Approval
from iltero_schemas.models.common.stage_sent_limits import StageSentLimits, split_by_limits
from iltero_schemas.models.common.subjects import subject_key
from iltero_schemas.models.common.unknown_markers import NotSuppliedByTheServer
from iltero_schemas.models.common.verdicts import Evaluated
from iltero_schemas.models.iac.applied_identities import AppliedIdentities
from iltero_schemas.models.iac.apply_job_details import ApplyJobDetails, apply_job_timing
from iltero_schemas.models.iac.identity_resolution import (
    AppliedDocument,
    identity_key,
    resolve_cloud_identity,
)
from iltero_schemas.models.iac.resource_identities import KIND, ResourceIdentities
from iltero_schemas.models.iac.scanner_check_mapping import ScannerChecks
from iltero_schemas.models.iac.scanner_observations import ScannerObservations
from iltero_schemas.models.iac.scanner_results_not_required import scanner_result_not_required
from iltero_schemas.models.iac.scanner_verdicts import deployed_resource_verdicts, scanner_verdicts
from iltero_schemas.models.iac.tools.terraform_argument_references import (
    ConfiguredReferences,
    arguments_that_refer_to_a_resource,
)
from iltero_schemas.models.iac.tools.terraform_arguments import arguments_left_out, configured_arguments
from iltero_schemas.models.image.attestation import attestation_statement_of
from iltero_schemas.models.image.buildx import build_metadata_of
from iltero_schemas.models.image.cited_scans import PlatformImageScans
from iltero_schemas.models.image.database_age import scan_age_days
from iltero_schemas.models.image.external_images import AcceptedExternalImage, scan_run_ids_digest
from iltero_schemas.models.image.external_scan_facts import external_image_scan_facts
from iltero_schemas.models.image.scan_completeness import read_every_platform_image_decided
from iltero_schemas.models.providers.aws import AwsReadIdentity
from iltero_schemas.opa.output import EvaluatorFailure, PolicyAnswer, answers_from_output
from iltero_schemas.vectors.kept_files import kept_files_by_digest
from iltero_schemas.vectors.paths import VECTORS
from iltero_schemas.vectors.plans import set_pointer
from iltero_schemas.vectors.policy_result_cases import repeat_event
from iltero_schemas.vectors.scan_document_cases import REFUSAL_KEYS, refusal_of

# The documentation account AWS reserves and the stand-in identifiers of the resource identity vectors, built from
# parts so that no line holds a cloud identifier.
ACCOUNT = "1111" + "2222" + "3333"
REGION = "eu-west-1"
ARNS = {
    "s3_bucket": ":".join(("arn", "aws", "s3", "", "", "logs-bucket")),
    "rds_instance": ":".join(("arn", "aws", "rds", REGION, ACCOUNT, "db:payments")),
    "security_group": ":".join(("arn", "aws", "ec2", REGION, ACCOUNT, "security-group/sg-0123456789abcdef0")),
    "iam_role": ":".join(("arn", "aws", "iam", "", ACCOUNT, "role/service/deployer")),
    "kms_key": ":".join(("arn", "aws", "kms", REGION, ACCOUNT, "key/1234abcd-12ab-34cd-56ef-1234567890ab")),
}
STATE_DIGEST = "sha256:" + "5" * 64
PLAN_DIGEST = "sha256:" + "6" * 64


def _read(written: dict[str, Any]) -> PolicyAnswer | EvaluatorFailure:
    if "failure" in written:
        return EvaluatorFailure(written["failure"]["reason"], None)
    answer = written["answer"]
    return PolicyAnswer(answer["subject"], answer["status"], answer["policy_reason"], answer["observations"])


def _written(outcome: PolicyAnswer | EvaluatorFailure) -> dict[str, Any]:
    if isinstance(outcome, EvaluatorFailure):
        return {"failure": {"reason": outcome.reason}}
    fields_ = {"subject": outcome.subject, "status": outcome.status, "policy_reason": outcome.policy_reason}
    return {"answer": {**fields_, "observations": outcome.observations}}


def _policy_cases(folder: str) -> Any:
    return cases(folder, key="cases")


def _record_of(case: dict[str, Any]) -> CAR:
    document = json.loads((VECTORS / "records" / case["vector"]).read_bytes())
    for pointer, value in case.get("record_set", {}).items():
        set_pointer(document, pointer, copy.deepcopy(value))
    if "repeat_event" in case:
        repeat_event(document, case["repeat_event"]["event"], case["repeat_event"]["times"])
    return CAR.model_validate(document, context={SKIP_INTEGRITY_CHECKS: True})


def change_of_context(context: object, path: str) -> AssuranceContext:
    if not isinstance(context, AssuranceContext):
        raise NotReproducedError(f"the installed wheel does not reproduce {path}")
    return context


def _input_and_event(named: dict[str, Any]) -> tuple[AssuranceContext, Any]:
    car = CAR.model_validate(json.loads((VECTORS / "records" / named["vector"]).read_bytes()))
    event = car.listed_events[named["event"]]
    input_digest = event.provenance.input_digest
    kept = kept_files_by_digest(named["vector"].removesuffix(".json"))[str(input_digest)]
    context = read_kept_input(kept, str(input_digest))
    return change_of_context(context, named["vector"]), event


def check_policy_results() -> None:
    """The evaluator's output, the four values of an evaluation, the comparison of policy results, the ties of an input
    to its evaluation and the check of the parts the server served."""
    for path, case in _policy_cases("opa_output"):
        found = answers_from_output(json.dumps(case["printed"]).encode("utf-8"), case["input_count"])
        require([_written(each) for each in found] == case["answers"], path)
    for path, case in _policy_cases("evaluation_fields"):
        found_fields = evaluation_fields(_read(case["outcome"]), case["subject"]["kind"], case["subject"]["key"])
        shown = {
            "status": found_fields.status,
            "status_reason": found_fields.status_reason,
            "policy_reason": found_fields.policy_reason,
            "observations": found_fields.observations,
        }
        require(shown == case["fields"], path)
    for path, case in _policy_cases("policy_result_differences"):
        car = _record_of(case)
        stage = Stage(case["stage"]) if "stage" in case else None
        if "group" in case:
            require(case["groups"] == [case["group"]], path)
        elif stage is None:
            require(decided_again_order(car) == case["decided_again"], path)
            require(all_evaluation_batches(car, case["input_sizes"]) == case["groups"], path)
        else:
            require(evaluation_batches(car, stage, case["input_sizes"]) == case["groups"], path)
            require([index for group in case["groups"] for index in group] == case["decided_again"], path)
        outcomes = [_read(each) for each in case["outcomes"]]
        compare = (
            partial(group_result_differences, car, case["group"])
            if "group" in case
            else partial(policy_result_differences, car, stage=stage)
        )
        if "message" in case:
            refused_with(path, case["message"], compare, outcomes)
            continue
        found_differences = [{"event_index": each.event_index, "field": each.field} for each in compare(outcomes)]
        require(found_differences == case["differences"], path)
    for path, case in _policy_cases("input_event_ties"):
        context, _ = _input_and_event(case["input_of"])
        _, event = _input_and_event(case["evaluation"])
        require(input_event_problem(context, event) == case["problem"], path)
    for path, case in _policy_cases("served_input_parts"):
        context, _ = _input_and_event(case)
        served: dict[str, Any] | None = None
        if case["served"] == "carried":
            carried = context.model_dump(mode="json", by_alias=True)
            parts = (
                "approvals",
                "commit_review",
                "evaluations",
                "verified_source",
                "attestation_outcome",
                "apply_job_details",
            )
            served = {part: carried[part] for part in parts if carried.get(part) is not None}
            served.update(case.get("set", {}))
            for part in case.get("leave_out", []):
                del served[part]
        require(served_input_part_problems(context, served) == case["problems"], path)


def _bound(entry: dict[str, Any], unit: str) -> dict[str, Any]:
    """The identity binding of a resolved or removed resource of a case, at the ARN its parts name."""
    return {
        "iac": {"tool": "terraform", "unit": unit, "address": entry["address"]},
        "cloud": {
            "provider": "aws",
            "resource_type": entry["resource_type"],
            "identifier": {"scheme": "aws_arn", "value": _arn_of(entry["identifier_parts"])},
        },
        "resolution": "resolved",
    }


def _arn_of(parts: list[str]) -> str:
    return ":".join(ACCOUNT if part == "$account" else part for part in parts)


def _applied_documents(applied: list[dict[str, Any]]) -> list[AppliedDocument]:
    """Each applied identities document of a case, with the entry the server signs for it, sorted by unit."""
    found = []
    for case in sorted(applied, key=lambda each: each["unit"]):
        unit = case.get("content_unit", case["unit"])
        sources = {
            "state": {
                "digest": STATE_DIGEST,
                "digest_version": "redacted-1",
                "tool": "terraform",
                "tool_version": "1.14.0",
            },
            "read_from": "state_file",
            "plan": {"digest": PLAN_DIGEST, "digest_version": "redacted-1"},
        }
        document = {
            "apiVersion": API_VERSION,
            "kind": KIND,
            "metadata": {"generator": {"name": "iltero", "version": "0.1.0"}},
            "unit": unit,
            "sources": sources,
            "resolvers": [{"provider": "aws", "version": "1.0.0", "supported_resource_types": sorted(ARNS)}],
            "resolved": [_bound(entry, unit) for entry in sorted(case["resolved"], key=lambda each: each["address"])],
            "unresolved": sorted(case["unresolved"], key=lambda each: each["address"]),
            "removed": [
                {**_bound(entry, unit), "removal": entry["removal"]}
                for entry in sorted(case["removed"], key=lambda each: each["address"])
            ],
            "removed_unresolved": [],
            "tool_data": {"tool": "terraform", "deposed_deleted": 0, "deposed_remaining": 0},
        }
        entry = AppliedIdentities(
            unit=case["unit"],
            digest=digest(canonical_bytes(document)),
            bound_by_run=case["bound_by_run"],
            bound_at=case["bound_at"],
            withheld_addresses=sorted(case["withheld_addresses"]),
            later_apply_without_a_document=None,
        )
        found.append(AppliedDocument(entry, ResourceIdentities.model_validate(document)))
    return found


def check_identity_resolution() -> None:
    for path, case in cases("identity_resolution", key="cases"):
        identity = AwsReadIdentity.model_validate(
            {"provider": "aws", "scheme": "aws_arn", "value": _arn_of(case["identity_parts"])}
        )
        found = resolve_cloud_identity(
            identity, _applied_documents(case["applied"]), case["read_at"], SHIPPED_CATEGORY_TABLE
        )
        require(found.model_dump(mode="json") == case["expected"], path)


def check_external_scans() -> None:
    folder = "external_scans/cases.json"
    vectors = read_vector("external_scans", "cases.json")
    for case in vectors["completeness_cases"]:
        images = [PlatformImageScans.model_validate(each) for each in case["platform_images"]]
        decided = read_every_platform_image_decided(images)
        require(decided is case["read_every_platform_image_decided"], f"{folder} ({case['name']})")
    for case in vectors["scan_run_ids_digest_cases"]:
        require(scan_run_ids_digest(case["run_ids"]) == case["digest"], f"{folder} ({case['name']})")
    for case in vectors["scan_age_cases"]:
        require(
            scan_age_days(case["scanned_at"], case["reference_time"]) == case["age_days"], f"{folder} ({case['name']})"
        )
    for case in vectors["external_image_scan_facts_cases"]:
        record = json.loads((VECTORS / "records" / case["record"]).read_text(encoding="utf-8"))
        accepted = AcceptedExternalImage.model_validate(record["change"]["accepted_external_image"])
        facts = external_image_scan_facts(accepted, case["reference_time"])
        shown = None if facts is None else json.loads(json.dumps(asdict(facts)))
        require(shown == case["facts"], f"{folder} ({case['name']})")


def check_attestations_and_build_metadata() -> None:
    for path, case in cases("attestations", key="cases"):
        data = (VECTORS / "attestations" / case["file"]).read_bytes()
        if "message" in case:
            refused_with(path, case["message"], attestation_statement_of, data)
        else:
            statement = attestation_statement_of(data)
            require(list(statement.subject_digests) == case["subject_digests"], path)
            require(statement.predicate_type == case["predicate_type"], path)
    for path, case in cases("buildx", key="cases"):
        data = (VECTORS / "buildx" / case["file"]).read_bytes()
        if "message" in case:
            refused_with(path, case["message"], build_metadata_of, data)
        else:
            metadata = build_metadata_of(data)
            require((metadata.image_digest, metadata.commit) == (case["image_digest"], case["commit"]), path)


def _read_sent(case: dict[str, Any]) -> Any:
    data = case["text"].encode("utf-8")
    return read_sent_document(
        data,
        size_bytes=case.get("size_bytes", len(data)),
        named_digest=case.get("named_digest", digest(data)),
        limits=SentDocumentLimits(**case["limits"]),
    )


def _reason_of_refusal(case: dict[str, Any]) -> str | None:
    try:
        _read_sent(case)
    except SentDocumentError as refused:
        return refused.reason
    return None


def check_sent_documents() -> None:
    for path, case in cases("sent_documents_invalid"):
        refused_with(path, case["message"], _read_sent, case)
        require(_reason_of_refusal(case) == case["reason"], path)
    for path, case in cases("sent_documents_valid"):
        require(_read_sent(case) == json.loads(case["text"]), path)


def check_sent_document_splits() -> None:
    for path, case in cases("sent_document_splits"):
        limits = StageSentLimits(
            documents={name: SentDocumentLimits(**each) for name, each in case["limits"]["documents"].items()},
            max_stage_bytes=case["limits"]["max_stage_bytes"],
        )
        files = [(each["kind"], each["key"], each["size_bytes"]) for each in case["files"]]
        require(split_by_limits(limits, files) == (tuple(case["within"]), tuple(case["over"])), path)


def check_scan_documents_invalid() -> None:
    for path, case in cases("scan_documents_invalid", change_types=("image",)):
        require(refusal_of(case) == {key: case[key] for key in REFUSAL_KEYS if key in case}, path)


def _vector_identity(identity: dict[str, Any]) -> Identity:
    data = dict(identity)
    if "value_parts" in data:
        data["value"] = ":".join(data.pop("value_parts"))
    return Identity.model_validate(data)


def check_subject_keys() -> None:
    for path, case in cases("subjects", "keys.json"):
        identities = [_vector_identity(identity) for identity in case["identities"]]
        require(subject_key(case["kind"], identities) == case["key"], path)


def check_arguments_left_out() -> None:
    """The arguments each real plan's code leaves out."""
    for path, case in cases("arguments_left_out", change_types=("iac",)):
        configured = configured_arguments(case["plan"])
        found = {entry["address"]: arguments_left_out(entry, configured) for entry in case["plan"]["resource_changes"]}
        require(found == case["arguments_left_out"], path)


def check_arguments_that_refer_to_a_resource() -> None:
    """The arguments of each real plan that refer to one other resource."""
    for path, case in cases("arguments_that_refer_to_a_resource", change_types=("iac",)):
        references = ConfiguredReferences(case["plan"])
        entries = case["plan"]["resource_changes"]
        found = {entry["address"]: arguments_that_refer_to_a_resource(entry, references) for entry in entries}
        require(found == case["arguments_that_refer_to_a_resource"], path)


def check_apply_job_timing() -> None:
    approvals = TypeAdapter(list[Approval])
    vectors = read_vector("apply_job_timing", "cases.json")
    unknown = {"__unknown": True, "reason": "not_supplied_by_the_server"}
    for case in vectors["cases"]:
        details = copy.deepcopy(vectors["details"])
        for pointer, value in case.get("set", {}).items():
            set_pointer(details, pointer, copy.deepcopy(value))
        details = case.get("details", details)
        read_details = (
            NotSuppliedByTheServer.model_validate(details)
            if details == unknown
            else ApplyJobDetails.model_validate(details)
        )
        read_approvals = (
            NotSuppliedByTheServer.model_validate(case["approvals"])
            if case["approvals"] == unknown
            else approvals.validate_python(case["approvals"])
        )
        timing = apply_job_timing(read_details, read_approvals).model_dump(mode="json", by_alias=True)
        require(timing == case["expected"], f"apply_job_timing/cases.json ({case['name']})")


def _event_document(case: dict[str, Any]) -> dict[str, Any]:
    document: dict[str, Any] = read_vector("events", *case["event"].split("/"))
    for pointer, value in case["set"].items():
        set_pointer(document, pointer, copy.deepcopy(value))
    return document


def check_assertion_origins() -> None:
    for path, case in cases("assertion_origins", key="cases"):
        if "origin" in case:
            event = AssuranceEvent.model_validate(_event_document(case))
            origin = assertion_origin(event)
            require(origin == case["origin"], path)
        else:
            refused_with(path, case["refused"], AssuranceEvent.model_validate, _event_document(case), exact=False)


def check_scanner_verdicts() -> None:
    prowler = ("scanner_reports", "iac", "prowler")
    for path, case in cases("scanner_verdicts", change_types=("iac",)):
        observations = ScannerObservations.model_validate(
            read_vector("scanner_observations", "iac", case["observations"])
        )
        checks = ScannerChecks.model_validate(case["scanner_checks"])
        verdicts = scanner_verdicts(checks, observations, [case["subject"]], case["configures"], case["unknown_paths"])
        verdict = verdicts[case["subject"]]
        require((verdict.status, verdict.status_reason) == (case["status"], case["status_reason"]), path)
    for path, case in cases("scanner_verdicts", "runtime_cases.json", change_types=("iac",)):
        if case["observations"] == "captured":
            raw = read_vector(*prowler, "observations.json")
        else:
            raw = next(each for each in read_vector(*prowler, "cases.json") if each["name"] == case["observations"])[
                "observations"
            ]
        identity = AwsReadIdentity(provider="aws", scheme="aws_arn", value=case["subject"])
        found = deployed_resource_verdicts(
            ScannerChecks.model_validate(case["scanner_checks"]), ScannerObservations.model_validate(raw), [identity]
        )[identity_key(identity)]
        require((found.status, found.status_reason) == (case["status"], case["status_reason"]), path)


def check_scanner_results_not_required() -> None:
    """Whether the run needed a scanner to decide each check no scanner decided."""
    for case in read_vector("scanner_results_not_required", "cases.json")["cases"]:
        found = scanner_result_not_required(
            [Evaluated(**each) for each in case["evaluations"]],
            only_scanners_decide=case["only_scanners_decide"],
            scanner_requirements=tuple(frozenset(each["any_of"]) for each in case["scanner_requirements"]),
            mapped_scanners=case["mapped_scanners"],
            scanners_that_reported=case["scanners_that_reported"],
            scanners_with_a_usable_report=case["scanners_with_a_usable_report"],
        )
        where = f"scanner_results_not_required/cases.json ({case['name']})"
        require(found == case["scanner_result_not_required"], where)


def check_values_only_a_server_supplies() -> None:
    """Whether each check stayed unknown because it needs a value only a server supplies."""
    held = read_vector("values_only_a_server_supplies", "cases.json")
    for each in held["details"]:
        where = "values_only_a_server_supplies/cases.json (details)"
        require(value_only_a_server_supplies_detail(each["count"]) == each["detail"], where)
    for case in held["checks"]:
        found = value_only_a_server_supplies(
            [Evaluated(**each) for each in case["evaluations"]],
            opened_by=case["opened_by"],
            stage=Stage(case["stage"]),
            assertion_id=case["assertion_id"],
            policy_observations=case["policy_observations"],
            assertion_source=case["assertion_source"],
            scanner_requirements=tuple(frozenset(each["any_of"]) for each in case["scanner_requirements"]),
        )
        where = f"values_only_a_server_supplies/cases.json ({case['name']})"
        require(found == case["value_only_a_server_supplies"], where)


def check_assertion_applicability() -> None:
    """Which activities evaluate each starter and vector assertion, and at which stages."""
    found = read_vector("assertion_applicability", "cases.json")["cases"]
    named = (node.name.removesuffix(".yaml") for node in (VECTORS / "assertions").iterdir())
    vector_ids = sorted(name for name in named if name.startswith("VEC.") and name != "VEC.")
    ids = sorted([*SHIPPED_ASSERTIONS, *vector_ids])
    path = "assertion_applicability/cases.json"
    require(
        [(case["assertion"], case["activity"]) for case in found] == [(i, n) for i in ids for n in ACTIVITIES], path
    )
    for case in found:
        document = SHIPPED_DOCUMENTS.get(case["assertion"], VECTORS / "assertions" / f"{case['assertion']}.yaml")
        assertion = parse(document.read_text(encoding="utf-8"))
        applies_at = {stage.value: evaluates_assertion_at(case["activity"], assertion, stage) for stage in Stage}
        where = f"{path} ({case['assertion']}, {case['activity']})"
        require(case["applies"] == evaluates_assertion(case["activity"], assertion), where)
        require(case["applies_at"] == applies_at and case["applies"] == any(applies_at.values()), where)
