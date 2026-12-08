"""A runtime check's resolutions: what a reader works out again from the files its record kept (each tampering case of
``identity_resolution/cases.json`` is refused or reported, and the record that resolves everything is not), and the
evaluations about a resource that a resolution names."""

from __future__ import annotations

import copy
import json
from typing import Any

import pytest
from pydantic import ValidationError

from iltero_schemas.ast.document import load_document
from iltero_schemas.canonical import canonical_bytes, digest
from iltero_schemas.change_types.iac import runtime_check
from iltero_schemas.change_types.iac.runtime_check import IacRuntimeCheck
from iltero_schemas.models.common.assertion import Stage, TechnicalAssertion
from iltero_schemas.models.common.car import CAR, SKIP_INTEGRITY_CHECKS
from iltero_schemas.models.common.coverage_gaps import CountGap
from iltero_schemas.models.common.event import AssuranceEvent
from iltero_schemas.models.common.fields import Identity
from iltero_schemas.models.common.sent_documents import SentDocumentError, SentDocumentLimits, read_sent_document
from iltero_schemas.models.common.subjects import subject_key
from iltero_schemas.models.iac import runtime_resolutions
from iltero_schemas.models.iac.applied_identities import AppliedIdentities
from iltero_schemas.models.iac.identity_resolution import AppliedDocument, index_applied_documents
from iltero_schemas.models.iac.resource_identities import ResourceIdentities
from iltero_schemas.models.iac.runtime_resolutions import (
    READ_DOCUMENT_LIMITS,
    ReadDocument,
    RuntimeResolution,
    UnreadResources,
    check_resolved_subjects,
    named_of_a_selected_type,
    read_kept_document,
    runtime_resolution_problems,
    selects_resource,
    unread_resources,
)
from iltero_schemas.models.iac.scanner_reports.prowler_reading import ProwlerReading
from iltero_schemas.models.iac.unresolved_resources import UnresolvedResources
from iltero_schemas.models.providers.aws import AwsAccountsRead, AwsReadIdentity
from iltero_schemas.vectors.kept_files import kept_files_of
from iltero_schemas.vectors.reader_files import reader_kept_files
from tests.common.test_models_event import _at
from tests.conftest import ACCOUNT, ARNS, STARTER_ASSERTIONS, VECTORS
from tests.iac.identity_resolution import CASES, arn_of, identity_of
from tests.iac.runtime_records import runtime_record

TAMPERING = CASES["tampering"]


@pytest.mark.parametrize("case", TAMPERING, ids=[case["name"] for case in TAMPERING])
def test_a_tampering_case_is_refused_or_reported_as_the_vector_says(case: dict[str, Any]) -> None:
    document, files = runtime_record(case)
    if "message" in case:
        with pytest.raises(ValidationError, match=case["message"]):
            CAR.model_validate(document)
        return
    car = CAR.model_validate(document)
    assert isinstance(car.change, IacRuntimeCheck)
    problems = runtime_resolution_problems(car, car.change, reader_kept_files(document, files))
    assert [[where, what] for where, what in problems] == case["problems"]


def test_every_way_the_vectors_tamper_with_a_resolution_is_of_a_kind_the_check_names() -> None:
    wheres = [where for case in TAMPERING for where, _ in case.get("problems", [])]
    for named in (
        "change.resolutions.",
        "the unresolved resources document, resources.",
        "stages.runtime.coverage.gaps",
        "change.applied_identities.",
        "change.unresolved_resources_digest",
    ):
        assert any(where.startswith(named) for where in wheres), named
    assert any("message" in case for case in TAMPERING)


CLOUD = Identity(scheme="aws_arn", value=ARNS["s3_bucket"])
ADDRESS = Identity(scheme="terraform_address", value="aws_s3_bucket.logs", scope={"unit": "root"})
RESOLUTION = RuntimeResolution.model_validate(
    {
        "identity": {"provider": "aws", "scheme": "aws_arn", "value": CLOUD.value},
        "resolution": {
            "outcome": "matched_by_identifier",
            "tool": "terraform",
            "unit": "root",
            "address": ADDRESS.value,
            "bound_by_run": "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa",
            "bound_at": "2026-11-25T10:00:00.000Z",
        },
    }
)


def _event(identities: list[Identity]) -> AssuranceEvent:
    """A runtime evaluation about a resource, whose subject has the identities (the event model's own checks of the
    subject are not the rule under test, so it is changed after it is read)."""
    event = AssuranceEvent.model_validate(_at("runtime"))
    subject = event.subject.model_copy(update={"identities": identities, "key": subject_key("resource", [ADDRESS])})
    return event.model_copy(update={"subject": subject})


def test_an_evaluation_about_the_address_and_cloud_identity_a_resolution_gives_is_accepted() -> None:
    check_resolved_subjects([_event([ADDRESS, CLOUD])], [RESOLUTION], resolves_nothing=False)
    check_resolved_subjects([], [], resolves_nothing=False)


@pytest.mark.parametrize(
    "identities",
    [
        [CLOUD],
        [ADDRESS],
        [ADDRESS, Identity(scheme="aws_arn", value=ARNS["iam_role"])],
        [Identity(scheme="terraform_address", value="aws_s3_bucket.other", scope={"unit": "root"}), CLOUD],
        [Identity(scheme="terraform_address", value=ADDRESS.value, scope={"unit": "network"}), CLOUD],
    ],
)
def test_an_evaluation_about_a_resource_no_resolution_gives_that_way_is_refused(identities: list[Identity]) -> None:
    with pytest.raises(ValueError, match="about a resource a resolution of the record names"):
        check_resolved_subjects([_event(identities)], [RESOLUTION], resolves_nothing=False)


def _unresolved_event(identities: list[Identity], status: str, reason: str | None) -> AssuranceEvent:
    event = _event(identities)
    evaluation = event.evaluation.model_copy(update={"status": status, "status_reason": reason})
    return event.model_copy(update={"evaluation": evaluation})


def test_an_evaluation_of_a_run_that_resolves_no_resource_is_about_a_resource_only_the_cloud_knows() -> None:
    cloud_only = _unresolved_event([CLOUD], "not_evaluated", "subject_unresolved")
    check_resolved_subjects([cloud_only], [], resolves_nothing=True)
    for refused in (
        _unresolved_event([ADDRESS, CLOUD], "not_evaluated", "subject_unresolved"),
        _unresolved_event([CLOUD], "pass", None),
        _unresolved_event([CLOUD], "not_evaluated", "timeout"),
    ):
        with pytest.raises(
            ValueError, match="of a run that resolves no resource is about a resource only the cloud knows"
        ):
            check_resolved_subjects([refused], [], resolves_nothing=True)


def _identity(entry: dict[str, Any]) -> Identity:
    value = entry["value"] if "value" in entry else arn_of(entry["identity_parts"])
    return Identity(scheme=entry["scheme"], value=value, scope=entry.get("scope"))


@pytest.mark.parametrize(
    "case", CASES["evaluated_subjects"], ids=[case["name"] for case in CASES["evaluated_subjects"]]
)
def test_an_evaluation_is_about_a_resource_a_resolution_names_as_the_vector_says(case: dict[str, Any]) -> None:
    given = case["resolution"]
    resolution = RuntimeResolution.model_validate(
        {
            "identity": identity_of(given["identity_parts"]),
            "resolution": {
                "outcome": "matched_by_identifier",
                "tool": "terraform",
                "unit": given["unit"],
                "address": given["address"],
                "bound_by_run": "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa",
                "bound_at": "2026-11-25T10:00:00.000Z",
            },
        }
    )
    event = AssuranceEvent.model_validate(_at("runtime"))
    subject = event.subject.model_copy(
        update={
            "identities": [_identity(each) for each in case["event_identities"]],
            "key": subject_key(
                "resource",
                [Identity(scheme="terraform_address", value=given["address"], scope={"unit": given["unit"]})],
            ),
        }
    )
    event = event.model_copy(update={"subject": subject})
    if "message" in case:
        with pytest.raises(ValueError, match=case["message"]):
            check_resolved_subjects([event], [resolution], resolves_nothing=False)
    else:
        check_resolved_subjects([event], [resolution], resolves_nothing=False)


@pytest.mark.parametrize("case", CASES["read_identities"], ids=[case["name"] for case in CASES["read_identities"]])
def test_an_identity_read_from_an_aws_account_is_an_arn_as_the_vector_says(case: dict[str, Any]) -> None:
    value = case["value"] if "value" in case else arn_of(case["identity_parts"])
    if case["valid"]:
        assert AwsReadIdentity(provider="aws", scheme="aws_arn", value=value).value == value
    else:
        with pytest.raises(ValidationError, match="an identity read from an AWS account is an ARN"):
            AwsReadIdentity(provider="aws", scheme="aws_arn", value=value)


TRACKED = "iac/tracked_run_runtime_check"
ID = "ILT.IAC.RESOURCE.AWS.RDS.STORAGE_ENCRYPTED"
ASSERTION = TechnicalAssertion.model_validate(
    load_document((STARTER_ASSERTIONS / f"{ID}.yaml").read_text(encoding="utf-8"))
)
TARGET = ASSERTION.spec.target
READ_AT = "2026-12-04T21:06:49.000Z"
GAPS = "stages.runtime.coverage.gaps"
SELECTED = "not_in_the_reading_of_a_selected_type"


def _document(name: str) -> dict[str, Any]:
    document: dict[str, Any] = json.loads((VECTORS / "records" / f"{name}.json").read_text(encoding="utf-8"))
    return document


def _files(name: str, document: dict[str, Any]) -> Any:
    return reader_kept_files(document, dict(kept_files_of(name)))


def _unit_document(unit: str, **changes: Any) -> dict[str, Any]:
    """The applied identities document of ``unit`` the base record kept, with ``changes`` made to it."""
    path = f"units/database/runtime/applied-identities-{unit}.json"
    document: dict[str, Any] = json.loads(kept_files_of(TRACKED)[path])
    return {**document, **changes}


def _served(*documents: tuple[str, dict[str, Any]], bound_at: str = "2026-12-03T10:00:00.000Z") -> Any:
    served = [
        AppliedDocument(
            AppliedIdentities.model_validate(
                {
                    "unit": unit,
                    "digest": digest(canonical_bytes(each)),
                    "bound_by_run": "bc55b5d0-8c51-58c2-95c5-696009fd7d35",
                    "bound_at": bound_at,
                    "withheld_addresses": [],
                }
            ),
            ResourceIdentities.model_validate(each),
        )
        for unit, each in documents
    ]
    return served, index_applied_documents(served)


def _unread(read_at: str | None, named: set[tuple[str, str, str]] | None = None, **changes: Any) -> UnreadResources:
    served, index = _served(
        ("database", _unit_document("database", **changes)), ("left-out", _unit_document("left-out"))
    )
    return unread_resources(served[0], index, named or set(), read_at, [TARGET])


def test_bound_resources_are_split_by_whether_an_assertion_selects_their_type() -> None:
    found = _unread(READ_AT)
    # Two RDS instances are of the selected type; the security group is the twin.
    assert (found.not_named_selected, found.not_named, found.read_before, found.read_before_selected) == (2, 1, 0, 0)


def test_an_entry_without_a_cloud_identifier_matches_by_the_state_tool_and_type() -> None:
    unresolved = [
        *_unit_document("database")["unresolved"],
        {"address": "aws_db_instance.unmanaged", "reason": "no_resolver"},
    ]
    unresolved.sort(key=lambda entry: entry["address"])
    assert _unread(READ_AT, unresolved=unresolved).without_a_cloud_identifier_selected == 1


@pytest.mark.parametrize(
    "reason",
    [
        "no_resolver",
        "provider_untrusted",
        "resolver_unverified",
        "identifier_sensitive",
        "identifier_invalid",
        "identifier_missing",
        "identifier_ambiguous",
    ],
)
def test_an_entry_without_a_cloud_identifier_counts_whatever_its_reason(reason: str) -> None:
    unresolved = [{"address": "aws_db_instance.unmanaged", "reason": reason}]
    assert _unread(READ_AT, unresolved=unresolved).without_a_cloud_identifier_selected == 1


def test_an_entry_of_a_type_no_selector_names_is_not_counted() -> None:
    # The document's own unresolved entries are a subnet group, subnets and a network: no selector names their types.
    assert _unit_document("database")["unresolved"]
    assert _unread(READ_AT).without_a_cloud_identifier_selected == 0


def test_a_provider_is_not_compared_for_an_entry_without_a_cloud_identifier() -> None:
    assert selects_resource(TARGET, "terraform", None, "aws_db_instance.any")
    assert selects_resource(TARGET, "terraform", "aws", "aws_db_instance.any")
    assert not selects_resource(TARGET, "terraform", "azure", "aws_db_instance.any")
    assert not selects_resource(TARGET, "terraform", None, "aws_vpc.network")


def test_a_selected_type_the_kind_table_does_not_hold_takes_every_identifier_of_an_unknown_kind() -> None:
    text = (
        (STARTER_ASSERTIONS / f"{ID}.yaml").read_text(encoding="utf-8").replace("aws_db_instance", "aws_unknown_thing")
    )
    unknown = TechnicalAssertion.model_validate(load_document(text))
    queue = "arn:" + f"aws:sqs:us-east-1:{ACCOUNT}:a-queue"
    database = "arn:" + f"aws:rds:us-east-1:{ACCOUNT}:db:a-database"
    reading = ProwlerReading(
        read_at=READ_AT,
        covers=AwsAccountsRead(provider="aws", accounts=[ACCOUNT], regions=["us-east-1"]),
        resource_arns=[database, queue],
    )
    assert named_of_a_selected_type(unknown, reading) == [queue]
    assert named_of_a_selected_type(ASSERTION, reading) == [database]


def test_an_empty_reading_counts_every_bound_resource_as_not_named() -> None:
    found = _unread(None)
    assert (found.not_named_selected, found.not_named) == (2, 1)


def test_an_empty_reading_counts_none_as_read_before_the_applied_identities() -> None:
    found = _unread(None)
    assert (found.read_before, found.read_before_selected) == (0, 0)


def test_a_bound_instance_named_only_by_a_hidden_identifier_makes_the_stage_incomplete() -> None:
    hidden = {("aws", "aws_arn", "arn:" + f"aws:rds:us-east-1:{ACCOUNT}:db:hidden")}
    found = _unread(READ_AT, hidden)
    assert found.not_named_selected == 2
    assert _document("iac/tracked_run_runtime_check_missed_instance")["verdict"]["value"] == "incomplete"


def test_a_possibly_managed_resource_of_a_selected_type_is_counted_through_the_units_entry() -> None:
    name = "iac/tracked_run_runtime_check_without_a_cloud_identifier"
    document = _document(name)
    car = CAR.model_validate(document)
    assert [(gap.kind, gap.count) for gap in car.stages[Stage.RUNTIME].coverage.gaps if isinstance(gap, CountGap)] == [
        ("not_in_the_reading", 1),
        ("without_a_cloud_identifier_of_a_selected_type", 1),
    ]
    assert car.verdict.value == "incomplete"
    assert runtime_resolution_problems(car, car.change, _files(name, document)) == []  # type: ignore[arg-type]


def test_a_withheld_resource_is_in_no_count() -> None:
    name = "iac/tracked_run_runtime_check_withheld_without_a_cloud_identifier"
    car = CAR.model_validate(_document(name))
    assert "without_a_cloud_identifier_of_a_selected_type" not in [
        gap.kind for gap in car.stages[Stage.RUNTIME].coverage.gaps
    ]
    assert car.verdict.value == "met"


def test_a_count_listed_under_its_twin_is_refused() -> None:
    name = "iac/tracked_run_runtime_check_missed_instance"
    document = _document(name)
    document["stages"]["runtime"]["coverage"]["gaps"][0]["kind"] = "not_in_the_reading"
    car = CAR.model_validate(document, context={SKIP_INTEGRITY_CHECKS: True})
    problems = runtime_resolution_problems(car, car.change, _files(name, document))  # type: ignore[arg-type]
    assert [where for where, _ in problems] == [GAPS, GAPS]
    assert "not_in_the_reading (1)" in problems[0][1] and f"{SELECTED} (0)" in problems[1][1]


def test_counts_are_not_compared_when_an_assertion_document_is_not_given() -> None:
    name = TRACKED
    document = _document(name)
    kept = {path: data for path, data in kept_files_of(name).items() if not path.endswith(f"{ID}@1.0.0.yaml")}
    car = CAR.model_validate(document)
    problems = runtime_resolution_problems(car, car.change, reader_kept_files(document, kept))  # type: ignore[arg-type]
    assert problems == [
        (GAPS, "cannot be recomputed: the assertion document of an evaluation of the stage is not given")
    ]


def test_a_stage_cut_short_for_its_resolutions_lists_none_of_the_counts(monkeypatch: pytest.MonkeyPatch) -> None:
    # The record the vectors keep is far under the limit, so the limit is lowered to the base's own two resolutions.
    monkeypatch.setattr(runtime_check, "MAX_RUNTIME_EVENTS", 2)
    document = copy.deepcopy(_document(TRACKED))
    coverage = document["stages"]["runtime"]["coverage"]
    coverage["truncated"] = {"value": True, "limit": 2, "reason": "evaluations_and_resolutions_over_the_limit"}
    coverage["subjects_in_scope"]["value"] = 3
    car = CAR.model_validate(document, context={SKIP_INTEGRITY_CHECKS: True})
    problems = runtime_resolution_problems(car, car.change, _files(TRACKED, document))  # type: ignore[arg-type]
    assert [where for where, _ in problems] == [GAPS]
    coverage["gaps"] = []
    car = CAR.model_validate(document, context={SKIP_INTEGRITY_CHECKS: True})
    assert runtime_resolution_problems(car, car.change, _files(TRACKED, document)) == []  # type: ignore[arg-type]


def _kept(path: str) -> bytes:
    return kept_files_of(TRACKED)[f"units/database/runtime/{path}"]


# Each document a reader reads with its limits, as the base record kept it.
READ = [
    pytest.param(ResourceIdentities, "resource_identities", "applied-identities-database.json", id="identities"),
    pytest.param(UnresolvedResources, "unresolved_resources", "unresolved-resources.json", id="unresolved"),
]


@pytest.mark.parametrize(("model", "name", "path"), READ)
def test_a_document_within_its_limits_is_read(model: type[Any], name: ReadDocument, path: str) -> None:
    data = _kept(path)
    assert isinstance(read_kept_document({digest(data): data}, digest(data), model, name), model)


@pytest.mark.parametrize(("model", "name", "path"), READ)
def test_the_same_document_over_a_lowered_byte_limit_is_not_read(
    monkeypatch: pytest.MonkeyPatch, model: type[Any], name: ReadDocument, path: str
) -> None:
    data = _kept(path)
    lowered = {**READ_DOCUMENT_LIMITS, name: SentDocumentLimits(max_bytes=len(data) - 1, max_values=1_000_000)}
    monkeypatch.setattr(runtime_resolutions, "READ_DOCUMENT_LIMITS", lowered)
    assert read_kept_document({digest(data): data}, digest(data), model, name) is None


@pytest.mark.parametrize(("model", "name", "path"), READ)
def test_the_same_document_over_a_lowered_value_limit_is_not_read(
    monkeypatch: pytest.MonkeyPatch, model: type[Any], name: ReadDocument, path: str
) -> None:
    data = _kept(path)
    lowered = {**READ_DOCUMENT_LIMITS, name: SentDocumentLimits(max_bytes=len(data), max_values=10)}
    monkeypatch.setattr(runtime_resolutions, "READ_DOCUMENT_LIMITS", lowered)
    assert read_kept_document({digest(data): data}, digest(data), model, name) is None


MODEL_OF: dict[ReadDocument, type[ResourceIdentities | UnresolvedResources]] = {
    "resource_identities": ResourceIdentities,
    "unresolved_resources": UnresolvedResources,
}


def _lowered(monkeypatch: pytest.MonkeyPatch, name: ReadDocument) -> SentDocumentLimits:
    """Lower the limits of the document called ``name`` to a few bytes and values, so a test builds no large file."""
    small = SentDocumentLimits(max_bytes=1000, max_values=100)
    monkeypatch.setattr(runtime_resolutions, "READ_DOCUMENT_LIMITS", {**READ_DOCUMENT_LIMITS, name: small})
    return small


@pytest.mark.parametrize("name", ["resource_identities", "unresolved_resources"])
def test_canonical_json_just_over_the_byte_limit_is_not_read(
    monkeypatch: pytest.MonkeyPatch, name: ReadDocument
) -> None:
    limit = _lowered(monkeypatch, name)
    data = canonical_bytes(["x" * limit.max_bytes])
    assert len(data) > limit.max_bytes
    with pytest.raises(SentDocumentError, match="larger than documents of its kind may be"):
        read_sent_document(data, size_bytes=len(data), named_digest=digest(data), limits=limit)
    assert read_kept_document({digest(data): data}, digest(data), MODEL_OF[name], name) is None


@pytest.mark.parametrize("name", ["resource_identities", "unresolved_resources"])
def test_canonical_json_just_over_the_value_limit_and_under_the_byte_limit_is_not_read(
    monkeypatch: pytest.MonkeyPatch, name: ReadDocument
) -> None:
    limit = _lowered(monkeypatch, name)
    data = canonical_bytes([0] * (limit.max_values + 1))
    assert len(data) < limit.max_bytes
    with pytest.raises(SentDocumentError, match="holds more values than documents of its kind may"):
        read_sent_document(data, size_bytes=len(data), named_digest=digest(data), limits=limit)
    assert read_kept_document({digest(data): data}, digest(data), MODEL_OF[name], name) is None


def test_an_empty_reading_with_its_count_lowered_is_listed() -> None:
    name = "iac/tracked_run_runtime_check_empty_reading"
    document = _document(name)
    gaps = document["stages"]["runtime"]["coverage"]["gaps"]
    next(gap for gap in gaps if gap["kind"] == SELECTED)["count"] = 1
    car = CAR.model_validate(document, context={SKIP_INTEGRITY_CHECKS: True})
    problems = runtime_resolution_problems(car, car.change, _files(name, document))  # type: ignore[arg-type]
    assert [where for where, _ in problems] == [GAPS]
    assert f"{SELECTED} (1)" in problems[0][1] and "(2)" in problems[0][1]
