"""The gaps of a run statement: each rule of their shape refuses a statement that breaks it."""

from __future__ import annotations

import copy
from collections.abc import Callable
from typing import Any

import pytest
from pydantic import ValidationError

from iltero_schemas.change_types import ACTIVITIES
from iltero_schemas.models.common.run_statement import RunStatement
from iltero_schemas.models.common.run_statement_gaps import MAX_REFUSALS, Gaps
from iltero_schemas.vectors.vector_run_statements import tracked_records
from tests.statements import DEPLOYED, IMAGE_DEPLOY, record_of, statement_document, statement_parts

Edit = Callable[[list[dict[str, Any]], dict[str, Any]], None]
OTHER = "sha256:" + "0" * 63 + "1"
REFUSED_WITH_NO_UNIT = {"unit": None, "stage": "plan", "digest": OTHER, "reason": "too_large"}
RECORD_REFUSED_WITH_NO_UNIT = {
    "unit": None,
    "stage": "plan",
    "digest": OTHER,
    "reason": "record_not_accepted",
    "contract_version": "0.1.0",
}
BUDGET_RULE = "no refused record or refused upload names the reason upload_budget_exceeded"
BUDGET_TIME_RULE = (
    "the server received the upload that exceeded the run's upload budget no earlier than the run opened and no later "
    "than it ended"
)


def _read(edit: Edit, name: str = DEPLOYED) -> RunStatement:
    subjects, predicate = copy.deepcopy(statement_parts(name))
    edit(subjects, predicate)
    return RunStatement.model_validate(statement_document(subjects, predicate))


def _refused(edit: Edit, message: str, name: str = DEPLOYED) -> None:
    with pytest.raises(ValidationError, match=message):
        _read(edit, name)


def _document(
    stage: str, document: str, ref: str | None = None, reason: str = "not_received", received: str | None = None
) -> dict[str, Any]:
    return {
        "unit": "root",
        "stage": stage,
        "document": document,
        "evidence_ref": ref,
        "reason": reason,
        "received_digest": received,
    }


def _documents(*entries: dict[str, Any]) -> Edit:
    return lambda _s, p: p["gaps"].update(documents_never_accepted=list(entries))


REPORT = _document("plan", "scanner_report", "sha256-report-a")


def test_a_document_never_accepted_is_read_with_its_reason_and_the_digest_of_a_refused_one() -> None:
    gaps = _read(_documents(_document("post_deploy", "resource_identities"))).predicate.gaps
    assert [
        (gap.document, gap.evidence_ref, gap.reason, gap.received_digest) for gap in gaps.documents_never_accepted
    ] == [("resource_identities", None, "not_received", None)]
    _read(_documents(_document("plan", "redacted_plan", "plan/redacted-plan.json", "refused", OTHER)))


def test_a_document_never_accepted_names_the_digest_of_the_bytes_received_exactly_when_it_was_refused() -> None:
    rule = "names the digest of the bytes received exactly when the server refused it"
    _refused(_documents(_document("post_deploy", "resource_identities", reason="refused")), rule)
    _refused(_documents(_document("post_deploy", "resource_identities", received=OTHER)), rule)


def test_a_document_never_accepted_is_of_a_stage_that_accepted_a_record() -> None:
    rule = "documents_never_accepted names documents of stages that accepted a record only"
    _refused(_documents(_document("post_verify", "resource_identities")), rule)


@pytest.mark.parametrize(
    ("stage", "document", "ref"),
    [
        ("post_deploy", "record", None),
        ("plan", "image_index", "plan/image-index.json"),
        ("pre_deploy", "resource_identities", None),
    ],
)
def test_a_document_never_accepted_is_one_other_than_the_record_the_activity_sends_at_the_stage(
    stage: str, document: str, ref: str | None
) -> None:
    _refused(
        _documents(_document(stage, document, ref)),
        "documents_never_accepted names only documents other than the record",
    )


def test_a_document_never_accepted_names_its_register_entry_exactly_when_it_is_not_a_required_one() -> None:
    rule = "names its evidence register entry exactly when the record names it beside the stage's required documents"
    _refused(_documents(_document("plan", "redacted_plan")), rule)
    _refused(_documents(_document("post_deploy", "resource_identities", "post_deploy/resource-identities.json")), rule)


def test_each_document_never_accepted_is_listed_once_by_its_register_entry_so_two_of_one_name_are_two_entries() -> None:
    other = {**REPORT, "evidence_ref": "sha256-report-b"}
    gaps = _read(_documents(REPORT, other)).predicate.gaps
    assert [gap.evidence_ref for gap in gaps.documents_never_accepted] == ["sha256-report-a", "sha256-report-b"]
    _refused(_documents(other, REPORT), "documents_never_accepted names each entry once, sorted")
    _refused(_documents(REPORT, REPORT), "documents_never_accepted names each entry once, sorted")


def test_the_documents_a_stage_may_send_beside_its_required_ones_are_every_one_its_record_may_name() -> None:
    assert {
        name: {stage.value: sorted(documents) for stage, documents in activity.documents_a_stage_may_send.items()}
        for name, activity in ACTIVITIES.items()
    } == {
        "iac_change": {"plan": ["redacted_plan", "scanner_observations", "scanner_report"]},
        "iac_runtime_check": {"runtime": ["scanner_observations", "scanner_report"]},
        "image_build": {"plan": ["image_index", "image_scanner_report", "package_counts", "platform_manifest"]},
        "image_deploy": {},
        "external_image_scan": {"plan": ["image_index", "image_scanner_report", "package_counts", "platform_manifest"]},
    }


@pytest.mark.parametrize("name", tracked_records())
def test_every_document_a_record_vector_names_is_one_its_activity_says_the_stage_may_send(name: str) -> None:
    car = record_of(name)[0]
    activity = ACTIVITIES[car.change.activity]
    for stage, documents in activity.named_documents(car).items():
        assert set(documents) <= activity.documents_a_stage_may_send.get(stage, frozenset()), (name, stage)


def test_every_stage_that_applies_served_exceptions_is_one_that_takes_a_signed_server_time() -> None:
    for activity in ACTIVITIES.values():
        applying = activity.stage_that_applies_served_exceptions
        assert applying is None or applying in activity.server_reference_times, activity.name


def test_a_refused_upload_whose_token_named_no_unit_names_none_and_sorts_first() -> None:
    named = {"unit": "root", "stage": "plan", "digest": OTHER, "reason": "too_large"}
    gaps = _read(lambda _s, p: p["gaps"].update(refused_uploads=[REFUSED_WITH_NO_UNIT, named])).predicate.gaps
    assert [gap.unit for gap in gaps.refused_uploads] == [None, "root"]
    _refused(
        lambda _s, p: p["gaps"].update(refused_uploads=[named, REFUSED_WITH_NO_UNIT]),
        "refused_uploads names each entry once, sorted by unit",
    )


def test_a_refused_upload_that_names_a_unit_names_one_of_the_run() -> None:
    upload = {**REFUSED_WITH_NO_UNIT, "unit": "network"}
    _refused(lambda _s, p: p["gaps"].update(refused_uploads=[upload]), "gaps name units of the run")


def test_a_refused_record_may_name_no_unit_and_sorts_first() -> None:
    # An image deploy's upload tokens name no unit, so a record it refused may name none.
    no_unit = {**RECORD_REFUSED_WITH_NO_UNIT, "stage": "pre_deploy"}
    named = {**no_unit, "unit": "root"}
    gaps = _read(lambda _s, p: p["gaps"].update(refused_records=[no_unit, named]), IMAGE_DEPLOY).predicate.gaps
    assert [gap.unit for gap in gaps.refused_records] == [None, "root"]
    _refused(
        lambda _s, p: p["gaps"].update(refused_records=[named, no_unit]),
        "refused_records names each entry once, sorted by unit",
        IMAGE_DEPLOY,
    )


def test_a_refused_record_that_names_a_unit_names_one_of_the_run() -> None:
    refused = {**RECORD_REFUSED_WITH_NO_UNIT, "unit": "network"}
    _refused(lambda _s, p: p["gaps"].update(refused_records=[refused]), "gaps name units of the run")


def test_a_refused_record_names_the_contract_version_it_was_refused_under() -> None:
    without = {**RECORD_REFUSED_WITH_NO_UNIT, "unit": "root"}
    without.pop("contract_version")
    _refused(lambda _s, p: p["gaps"].update(refused_records=[without]), "Field required")


def test_an_abandoned_run_with_no_unit_lists_the_uploads_it_refused_whose_token_named_no_unit() -> None:
    def no_unit(subjects: list[dict[str, Any]], predicate: dict[str, Any]) -> None:
        subjects.clear()
        unread = {"state": "not_read", "not_read_because": "ci_system_not_asked", "attempt": None, "read_at": None}
        predicate["run"].update(
            units=[], run_started_by=None, ending="abandoned", ending_reason="idle", latest_attempt_as_read=unread
        )
        predicate["units"] = []
        never = [{"unit": None, "stage": stage} for stage in predicate["settings"]["expected_stages"]]
        predicate["gaps"].update(stages_never_accepted=never, refused_uploads=[REFUSED_WITH_NO_UNIT])

    assert _read(no_unit).predicate.gaps.refused_uploads[0].unit is None


@pytest.mark.parametrize(
    ("refused_list", "entry"),
    [("refused_records", RECORD_REFUSED_WITH_NO_UNIT), ("refused_uploads", REFUSED_WITH_NO_UNIT)],
)
def test_no_refusal_names_the_upload_budget_as_its_reason(refused_list: str, entry: dict[str, Any]) -> None:
    budget = {**entry, "reason": "upload_budget_exceeded"}
    _refused(lambda _s, p: p["gaps"].update({refused_list: [budget]}), BUDGET_RULE)


def _gaps_with_refusals(records: int, uploads: int) -> dict[str, Any]:
    """Gaps that list ``records`` refused records and ``uploads`` refused uploads, each of its own digest, sorted."""

    def digest(number: int) -> str:
        return f"sha256:{number:064x}"

    return {
        "unanswered_results": [],
        "stages_never_accepted": [],
        "documents_never_accepted": [],
        "refused_records": [{**RECORD_REFUSED_WITH_NO_UNIT, "digest": digest(n)} for n in range(records)],
        "refused_uploads": [{**REFUSED_WITH_NO_UNIT, "digest": digest(n)} for n in range(uploads)],
        "upload_budget_exceeded": None,
    }


def test_the_refused_records_and_uploads_together_are_at_most_the_most_a_run_may_refuse() -> None:
    # The most stages any activity has, of every unit, at the upload limit.
    assert MAX_REFUSALS == 64 * 4 * 64
    half = MAX_REFUSALS // 2
    Gaps.model_validate(_gaps_with_refusals(half, MAX_REFUSALS - half))
    with pytest.raises(ValidationError, match=f"lists at most {MAX_REFUSALS} refused records and refused"):
        Gaps.model_validate(_gaps_with_refusals(half + 1, MAX_REFUSALS - half))


def _budget_exceeded(stage: str = "plan", unit: str | None = None, received_at: str | None = None) -> Edit:
    def edit(_subjects: list[dict[str, Any]], predicate: dict[str, Any]) -> None:
        received = received_at or predicate["run"]["ended_at"]
        predicate["gaps"]["upload_budget_exceeded"] = {
            "stage": stage,
            "unit": unit,
            "received_at": received,
            "received_digest": OTHER,
        }

    return edit


def test_the_upload_that_exceeded_the_budget_is_read_with_its_stage_unit_time_and_digest() -> None:
    exceeded = _read(_budget_exceeded(unit="root")).predicate.gaps.upload_budget_exceeded
    assert exceeded is not None
    assert (exceeded.stage, exceeded.unit, exceeded.received_digest) == ("plan", "root", OTHER)
    no_unit = _read(_budget_exceeded()).predicate.gaps.upload_budget_exceeded
    assert no_unit is not None
    assert no_unit.unit is None

    def without_digest(subjects: list[dict[str, Any]], predicate: dict[str, Any]) -> None:
        _budget_exceeded()(subjects, predicate)
        predicate["gaps"]["upload_budget_exceeded"].pop("received_digest")

    _refused(without_digest, "Field required")


def test_the_upload_that_exceeded_the_budget_was_received_while_the_run_was_open() -> None:
    opened = _read(lambda _s, _p: None).predicate.run.opened_at
    _read(_budget_exceeded(received_at=opened))
    _refused(_budget_exceeded(received_at="2026-01-01T00:00:00Z"), BUDGET_TIME_RULE)
    _refused(_budget_exceeded(received_at="2099-01-01T00:00:00Z"), BUDGET_TIME_RULE)


def test_the_upload_that_exceeded_the_budget_is_of_an_expected_stage_and_a_unit_of_the_run() -> None:
    rule = "gaps name units of the run and stages it expects only"
    _refused(_budget_exceeded(unit="network"), rule)
    _refused(_budget_exceeded("plan"), rule, IMAGE_DEPLOY)
    _read(_budget_exceeded("pre_deploy"), IMAGE_DEPLOY)


def test_stages_never_accepted_are_exactly_each_units_expected_stages_that_accepted_no_record() -> None:
    rule = "stages_never_accepted names exactly the expected stages"
    _refused(lambda _s, p: p["gaps"].update(stages_never_accepted=[]), rule)

    def none_accepted_at_plan(_subjects: list[dict[str, Any]], predicate: dict[str, Any]) -> None:
        predicate["units"][0]["stages"][0]["accepted_records"] = []

    _refused(none_accepted_at_plan, rule)


def test_unanswered_results_are_of_stages_that_accepted_a_record_only() -> None:
    def unanswered(stage: str) -> Edit:
        result = {"unit": "root", "stage": stage, "assertion": "ILT.IAC.RESOURCE.AWS.RDS.NOT_PUBLIC"}
        return lambda _s, p: p["gaps"].update(unanswered_results=[result])

    _refused(unanswered("post_verify"), "unanswered_results names results of stages that accepted a record only")
    _read(unanswered("plan"))


def test_a_refused_upload_names_the_unit_and_stage_whose_token_it_came_with() -> None:
    refused = {"digest": OTHER, "reason": "too_large"}
    _refused(lambda _s, p: p["gaps"].update(refused_uploads=[refused]), "Field required")
