"""Comparing a record with its run statement: how the statement lists the record, every difference with its reason
in the order the function documents, the notes, and the served parts not compared; none raises."""

from __future__ import annotations

import dataclasses
import json
from typing import Any

import pytest

from iltero_schemas.canonical import canonical_bytes, digest, digest_of
from iltero_schemas.change_types import ACTIVITIES
from iltero_schemas.models.common.assertion import Stage
from iltero_schemas.models.common.car import CAR, SKIP_INTEGRITY_CHECKS
from iltero_schemas.models.common.kept_files import KeptFiles
from iltero_schemas.models.common.run_statement import CI_JOB_OF_THE_EVALUATION_INPUTS, RunStatement
from iltero_schemas.models.common.run_statement_server_parts import ServedPartDigests
from iltero_schemas.statement import (
    ServedPartDiffers,
    kept_served_parts,
)
from iltero_schemas.statement.served_input_parts import served_input_part_digests
from iltero_schemas.vectors.kept_files import kept_files_by_digest
from iltero_schemas.vectors.vector_accepted_records import CONTRACT_VERSION
from iltero_schemas.vectors.vector_run_statements import (
    OPERATOR_RUN_STATEMENT_KEY_ID,
)
from tests.statements import (
    DEPLOYED,
    IMAGE_DEPLOY,
    KEYS,
    Edit,
    accepted_record,
    compare_with_statement,
    differences_of,
    record_of,
    sets_in_predicate,
    statement_document,
    statement_files,
    statement_parts,
)

OTHER = "sha256:" + "0" * 63 + "1"
PRE_DEPLOY = 1
# A time after every stage's token of the deployed record's statement was issued.
LATER = "2026-11-25T06:50:00Z"
POST_VERIFY = "iac/tracked_run_post_verify.json"
# Assertions the post-verify stage of POST_VERIFY holds no evaluation of, and the one it evaluates.
NOT_EVALUATED = ("ILT.IAC.RESOURCE.AWS.RDS.NOT_PUBLIC", "ILT.IAC.RESOURCE.AWS.RDS.STORAGE_ENCRYPTED")
EVALUATED_AT_POST_VERIFY = "ILT.IAC.DEPLOYMENT.DRIFT.NO_DRIFT"
IMAGE_BUILD_RECORD = "image/tracked_run_build.json"


def _changed(name: str, path: list[str], value: Any) -> CAR:
    document = record_of(name)[0].model_dump(mode="json", by_alias=True)
    target: Any = document
    for part in path[:-1]:
        target = target[part]
    target[path[-1]] = value
    return CAR.model_validate(document, context={SKIP_INTEGRITY_CHECKS: True})


def _final_is(digest: str, *, earlier_copy: bool = False) -> Edit:
    def edit(subjects: list[dict[str, Any]], predicate: dict[str, Any]) -> None:
        last = predicate["units"][0]["stages"][-1]["accepted_records"]
        last[:] = [{**last[0], "counts": False}] if earlier_copy else []
        last.append(accepted_record(digest, counts=True))
        subjects[0]["digest"]["sha256"] = digest.removeprefix("sha256:")

    return edit


@pytest.mark.parametrize("name", [DEPLOYED, IMAGE_DEPLOY])
def test_a_record_and_the_statement_of_its_run_do_not_differ_and_the_record_is_the_subject(name: str) -> None:
    found = compare_with_statement(lambda _s, _p: None, name)
    assert (found.listed_as, found.differences, found.notes, found.not_compared) == ("subject", [], [], [])


def test_the_record_digest_is_computed_from_the_record_itself() -> None:
    car, file_digest = record_of(DEPLOYED)
    assert (
        compare_with_statement(lambda _s, _p: None).record_digest
        == file_digest
        == digest_of(car.model_dump(by_alias=True))
    )


def test_a_statement_of_another_run_lists_that_difference_only() -> None:
    assert differences_of(sets_in_predicate(["run", "id"], "1c0a4d63-7d2e-4e5f-8a1b-3b8e6c2d9f54")) == ["another_run"]


def test_a_record_of_a_run_the_server_did_not_open_differs() -> None:
    # Its environment holds the unknown marker for the pipeline definitions it allows: never the settings' list.
    assert differences_of(lambda _s, _p: None, "iac/local_run.json") == [
        "run_not_opened_by_the_server",
        "allowed_pipeline_definitions_differ",
    ]


def test_a_statement_naming_another_production_flag_than_its_record_differs() -> None:
    # The deployed record's environment is production, as the server served it.
    assert differences_of(sets_in_predicate(["run", "production"], False)) == ["another_production_flag"]
    assert differences_of(sets_in_predicate(["run", "production"], True)) == []


def test_a_production_flag_the_record_holds_as_the_unknown_marker_is_not_compared() -> None:
    assert "another_production_flag" not in differences_of(lambda _s, _p: None, "iac/local_run.json")


def test_a_statement_of_another_activity_or_environment_lists_each() -> None:
    assert differences_of(sets_in_predicate(["run", "environment"], "staging")) == ["another_environment"]
    build = statement_parts(IMAGE_DEPLOY)[1]["units"][0]["accepted_build"]

    def image_deploy(_subjects: list[dict[str, Any]], predicate: dict[str, Any]) -> None:
        predicate["run"]["activity"] = "image_deploy"
        predicate["units"][0]["accepted_build"] = build
        # An image deploy has no plan stage, which the record the statement is compared with still lists.
        predicate["settings"]["required_assertion_digests"].pop("plan")
        predicate["settings"]["expected_stages"].remove("plan")
        predicate["units"][0]["stages"] = [s for s in predicate["units"][0]["stages"] if s["stage"] != "plan"]
        for stage in predicate["units"][0]["stages"]:
            for accepted in stage["accepted_records"]:
                accepted["scanner_results_counted"] = "not_counted_for_this_activity"

    assert differences_of(image_deploy) == ["another_activity", "expected_stages_differ", "stage_not_listed"]


def test_a_record_of_a_unit_the_statement_does_not_name_is_listed_and_not_listed() -> None:
    def another_unit(subjects: list[dict[str, Any]], predicate: dict[str, Any]) -> None:
        subjects[0]["name"] = predicate["units"][0]["unit"] = "network"
        predicate["run"]["units"] = ["network"]
        predicate["gaps"]["stages_never_accepted"][0]["unit"] = "network"

    assert differences_of(another_unit) == ["another_unit", "record_not_listed"]


def test_a_record_the_statement_does_not_list_is_not_listed() -> None:
    found = compare_with_statement(_final_is(OTHER))
    assert (found.listed_as, [d.reason for d in found.differences]) == ("not_listed", ["record_not_listed"])


def test_a_record_the_statement_lists_as_refused_is_refused_by_the_server() -> None:
    def refused(subjects: list[dict[str, Any]], predicate: dict[str, Any]) -> None:
        digest = "sha256:" + subjects.pop()["digest"]["sha256"]
        for stage in predicate["units"][0]["stages"]:
            stage["accepted_records"] = []
        expected = predicate["settings"]["expected_stages"]
        predicate["gaps"]["stages_never_accepted"] = [{"unit": "root", "stage": stage} for stage in expected]
        refusal = {"unit": "root", "stage": "plan", "digest": digest, "reason": "record_not_accepted"}
        predicate["gaps"]["refused_records"] = [{**refusal, "contract_version": CONTRACT_VERSION}]

    found = compare_with_statement(refused)
    assert (found.listed_as, [d.reason for d in found.differences]) == ("refused", ["record_refused_by_the_server"])


@pytest.mark.parametrize(
    ("reason", "why"),
    [
        ("check_did_not_finish", "its check did not finish"),
        ("run_ended_before_check", "the run ended before it was checked"),
    ],
)
def test_a_record_the_statement_lists_as_not_checked_says_the_statements_own_reason(reason: str, why: str) -> None:
    def not_checked(subjects: list[dict[str, Any]], predicate: dict[str, Any]) -> None:
        digest = "sha256:" + subjects.pop()["digest"]["sha256"]
        for stage in predicate["units"][0]["stages"]:
            stage["accepted_records"] = []
        expected = predicate["settings"]["expected_stages"]
        predicate["gaps"]["stages_never_accepted"] = [{"unit": "root", "stage": stage} for stage in expected]
        predicate["gaps"]["records_not_checked"] = [
            {"unit": "root", "stage": "plan", "digest": digest, "reason": reason}
        ]

    found = compare_with_statement(not_checked)
    assert found.listed_as == "not_checked"
    assert [(d.reason, d.problem) for d in found.differences] == [
        (
            "record_not_checked_by_the_server",
            f"the run statement lists this record as received but not checked: {why}",
        )
    ]
    assert found.notes == []


def _not_checked_and_refused(not_checked_stage: str, refused_stage: str) -> Edit:
    """The record not checked at one stage of its unit and the same bytes refused at another."""

    def edit(subjects: list[dict[str, Any]], predicate: dict[str, Any]) -> None:
        digest = "sha256:" + subjects.pop()["digest"]["sha256"]
        for stage in predicate["units"][0]["stages"]:
            stage["accepted_records"] = []
        expected = predicate["settings"]["expected_stages"]
        predicate["gaps"]["stages_never_accepted"] = [{"unit": "root", "stage": stage} for stage in expected]
        not_checked = {"unit": "root", "stage": not_checked_stage, "digest": digest, "reason": "check_did_not_finish"}
        predicate["gaps"]["records_not_checked"] = [not_checked]
        refusal = {"unit": "root", "stage": refused_stage, "digest": digest, "reason": "record_not_accepted"}
        predicate["gaps"]["refused_records"] = [{**refusal, "contract_version": CONTRACT_VERSION}]

    return edit


def test_a_record_not_checked_where_it_was_sent_is_listed_so_though_its_bytes_were_refused_elsewhere() -> None:
    # The deployed record was sent for its latest stage, post_deploy.
    found = compare_with_statement(_not_checked_and_refused("post_deploy", "plan"))
    assert found.listed_as == "not_checked"
    assert [d.reason for d in found.differences] == ["record_not_checked_by_the_server"]


def test_a_record_refused_where_it_was_sent_is_listed_so_though_its_bytes_were_not_checked_elsewhere() -> None:
    found = compare_with_statement(_not_checked_and_refused("plan", "post_deploy"))
    assert found.listed_as == "refused"
    assert [d.reason for d in found.differences] == ["record_refused_by_the_server"]


def test_a_record_listed_at_neither_of_its_own_unit_and_stage_is_listed_as_refused_before_not_checked() -> None:
    found = compare_with_statement(_not_checked_and_refused("plan", "pre_deploy"))
    assert found.listed_as == "refused"


def test_a_record_the_statement_lists_as_a_conflicting_upload_is_not_listed_as_accepted() -> None:
    def conflicting(subjects: list[dict[str, Any]], predicate: dict[str, Any]) -> None:
        digest = "sha256:" + subjects[0]["digest"]["sha256"]
        _final_is(OTHER)(subjects, predicate)
        predicate["units"][0]["stages"][-1]["conflicting_uploads"] = [digest]

    found = compare_with_statement(conflicting)
    assert found.listed_as == "conflicting_upload"
    assert [d.reason for d in found.differences] == ["record_is_a_conflicting_upload"]


def test_an_earlier_accepted_copy_is_listed_with_a_note_naming_the_record_that_replaced_it() -> None:
    found = compare_with_statement(_final_is(OTHER, earlier_copy=True))
    assert (found.listed_as, found.replaced_by, found.differences) == ("earlier_copy", OTHER, [])
    assert [note.reason for note in found.notes] == ["record_not_the_one_that_counts"]


def test_a_record_that_counts_at_an_earlier_stage_is_listed_with_the_subject_that_replaced_it() -> None:
    def earlier_counts(subjects: list[dict[str, Any]], predicate: dict[str, Any]) -> None:
        digest = "sha256:" + subjects[0]["digest"]["sha256"]
        counting = accepted_record(digest, counts=True)
        predicate["units"][0]["stages"][0]["accepted_records"] = [counting]
        _final_is(OTHER)(subjects, predicate)

    found = compare_with_statement(earlier_counts)
    assert (found.listed_as, found.replaced_by, found.differences, found.notes) == ("counting_record", OTHER, [], [])


@pytest.mark.parametrize("part", ["approvals", "commit_review", "apply_job_details"])
def test_a_served_part_the_record_keeps_whose_digest_is_not_the_signed_one_differs(part: str) -> None:
    for signed in (OTHER, None):
        edit = sets_in_predicate(["units", 0, "stages", PRE_DEPLOY, "served_parts", part], signed)
        assert differences_of(edit) == ["served_part_differs"]


@pytest.mark.parametrize("part", ["approvals", "commit_review", "apply_job_details"])
def test_a_served_part_that_differs_names_its_stage_and_part(part: str) -> None:
    (found,) = compare_with_statement(
        sets_in_predicate(["units", 0, "stages", PRE_DEPLOY, "served_parts", part], OTHER)
    ).differences
    assert isinstance(found, ServedPartDiffers) and (found.stage, found.part) == ("pre_deploy", part)


def test_served_exceptions_the_record_keeps_are_compared_by_the_digest_of_its_copy() -> None:
    edit = sets_in_predicate(["units", 0, "stages", 0, "served_parts", "served_exceptions"], OTHER)
    assert differences_of(edit) == ["served_part_differs"]


def test_a_part_the_server_signed_that_the_record_keeps_no_copy_of_is_returned_as_not_compared() -> None:
    name = "iac/tracked_run_deployed_without_server_reply.json"
    found = compare_with_statement(
        sets_in_predicate(["units", 0, "stages", PRE_DEPLOY, "served_parts", "approvals"], OTHER), name
    )
    assert found.differences == []
    assert [(n.stage, n.part) for n in found.not_compared] == [("pre_deploy", "approvals")]


def test_the_ci_job_of_the_evaluation_inputs_is_not_compared_when_a_kept_input_is_not_given() -> None:
    found = compare_with_statement(lambda _subjects, _predicate: None, files=statement_files(inputs={}))
    assert found.differences == []
    assert {part.part for part in found.not_compared} == {CI_JOB_OF_THE_EVALUATION_INPUTS}
    assert {part.stage for part in found.not_compared} >= {"pre_deploy"}


def test_a_differing_input_before_a_missing_one_still_leaves_the_ci_job_not_compared() -> None:
    car, _ = record_of()
    last = max(
        event.provenance.input_digest
        for event in car.events_if_listed
        if event.evaluation.stage.value == "pre_deploy"
        and event.provenance.input_digest is not None
        and event.provenance.scanner_checks is None
    )
    kept = {name: data for name, data in kept_files_by_digest(DEPLOYED).items() if name != last}
    edit = sets_in_predicate(
        ["units", 0, "stages", PRE_DEPLOY, "ci_job", "commit"], "a1b2c3d000000000000000000000000000000000"
    )
    found = compare_with_statement(edit, files=statement_files(inputs=kept))
    assert "verified_source_differs" in [difference.reason for difference in found.differences]
    assert ("pre_deploy", CI_JOB_OF_THE_EVALUATION_INPUTS) in [(part.stage, part.part) for part in found.not_compared]


def test_the_ci_job_of_the_evaluation_inputs_is_compared_when_every_kept_input_is_given() -> None:
    assert compare_with_statement(lambda _subjects, _predicate: None).not_compared == []


def test_the_served_parts_compared_are_the_fields_a_statement_signs() -> None:
    car, _ = record_of(DEPLOYED)
    pre_deploy = next(stage for key, stage in car.stages.items() if key.value == "pre_deploy")
    assert isinstance(kept_served_parts(pre_deploy), ServedPartDigests)


def test_the_record_commit_is_compared_with_the_ci_job_of_each_stage() -> None:
    edit = sets_in_predicate(
        ["units", 0, "stages", PRE_DEPLOY, "ci_job", "commit"], "a1b2c3d000000000000000000000000000000000"
    )
    # The stage's inputs name the commit the server verified, so they name another CI job than the one signed too.
    assert differences_of(edit) == ["ci_job_differs", "verified_source_differs"]


def test_who_started_the_attempt_is_not_compared_with_an_evaluation_input() -> None:
    other = {"outcome": "named", "account": {"provider": "github", "id": "4410999", "account_kind": "app"}}

    def edit(_subjects: list[dict[str, Any]], predicate: dict[str, Any]) -> None:
        for unit in predicate["units"]:
            for stage in unit["stages"]:
                stage["ci_job"]["attempt_started_by"] = other

    found = compare_with_statement(edit)
    assert found.differences == []
    assert found.not_compared == []


def test_the_repository_of_the_record_is_compared_with_the_one_each_ci_job_ran_in() -> None:
    car = _changed(DEPLOYED, ["subject", "source", "repository"], {"name": "example/another"})
    assert "ci_job_differs" not in differences_of(lambda _s, _p: None)
    assert differences_of(lambda _s, _p: None, car=car).count("ci_job_differs") == 3


def test_a_record_that_names_no_repository_is_not_compared_with_the_one_the_ci_job_ran_in() -> None:
    car, _ = record_of(DEPLOYED)
    source = car.subject.source.model_copy(update={"repository": None})
    nameless = car.model_copy(update={"subject": car.subject.model_copy(update={"source": source})})
    assert "ci_job_differs" not in differences_of(lambda _s, _p: None, car=nameless)
    assert "ci_job_differs" not in differences_of(lambda _s, _p: None, "iac/local_run.json")


def test_required_assertions_and_expected_stages_are_compared_with_the_settings() -> None:
    assert differences_of(sets_in_predicate(["settings", "required_assertion_digests", "plan"], OTHER)) == [
        "required_assertions_differ"
    ]

    def fewer(_subjects: list[dict[str, Any]], predicate: dict[str, Any]) -> None:
        predicate["settings"]["expected_stages"] = ["plan", "pre_deploy", "post_deploy"]
        predicate["settings"]["required_assertion_digests"].pop("post_verify")
        predicate["gaps"]["stages_never_accepted"] = []

    assert differences_of(fewer) == ["expected_stages_differ"]


PINNED_DEFINITION = {
    "repository": "example/payments",
    "path": ".github/workflows/deploy.yml",
    "ref": None,
    "commit": "a1b2c3d000000000000000000000000000000000",
}


def test_the_pipeline_definitions_the_records_environment_allows_are_compared_with_the_settings() -> None:
    assert differences_of(lambda _s, _p: None) == []
    assert differences_of(sets_in_predicate(["settings", "allowed_pipeline_definitions"], [PINNED_DEFINITION])) == [
        "allowed_pipeline_definitions_differ"
    ]
    assert differences_of(sets_in_predicate(["settings", "allowed_pipeline_definitions"], [])) == [
        "allowed_pipeline_definitions_differ"
    ]


def test_a_kept_input_naming_another_job_definition_than_the_signed_ci_job_differs() -> None:
    """A pre-deploy input that names another allowed definition than the one the statement signs for the stage's CI job
    fails the record's source identity: that property rests on the input's verified source."""
    car, _ = record_of(DEPLOYED)
    kept = kept_files_by_digest(DEPLOYED)
    named = {e.provenance.input_digest for e in car.events_if_listed if e.evaluation.stage is Stage.PRE_DEPLOY}
    inputs = dict(kept)
    document = car.model_dump(mode="json", by_alias=True)
    for old in sorted(d for d in named if d is not None):
        context = json.loads(kept[old])
        if not isinstance(context.get("verified_source"), dict) or "commit" not in context["verified_source"]:
            continue
        context["verified_source"]["job_definition"]["path"] = ".github/workflows/deploy-hotfix.yml"
        data = canonical_bytes(context)
        inputs[digest(data)] = data
        for event in document["events"]:
            if event["provenance"]["input_digest"] == old:
                event["provenance"]["input_digest"] = digest(data)
        for ref in document["evidence_refs"]:
            if ref["digest"] == old:
                ref.update(digest=digest(data), size_bytes=len(data))
    changed = CAR.model_validate(document, context={SKIP_INTEGRITY_CHECKS: True})
    found = compare_with_statement(lambda _s, _p: None, car=changed, files=statement_files(inputs=inputs))
    # The changed record is not the one the statement names, so it is not listed either.
    assert [difference.reason for difference in found.differences] == ["record_not_listed", "verified_source_differs"]
    assert found.differences[1].problem == (
        "the pre_deploy stage's evaluation input names another CI job identity than the one the run statement signs "
        "for that stage"
    )
    assert differences_of(lambda _s, _p: None) == []


def test_a_stage_of_the_record_the_statement_does_not_list_differs() -> None:
    def drop_plan(_subjects: list[dict[str, Any]], predicate: dict[str, Any]) -> None:
        predicate["units"][0]["stages"].pop(0)
        predicate["gaps"]["stages_never_accepted"].insert(0, {"unit": "root", "stage": "plan"})

    assert differences_of(drop_plan) == ["stage_not_listed"]


def test_a_plan_stage_on_the_servers_time_is_compared_with_when_the_server_issued_its_token() -> None:
    assert differences_of(sets_in_predicate(["units", 0, "stages", 0, "token_issued_at"], "2026-09-16T18:29:00Z")) == [
        "reference_time_differs"
    ]
    assert differences_of(sets_in_predicate(["units", 0, "stages", 0, "reply", "issued_at"], LATER)) == []


def test_a_pre_deploy_stage_on_the_servers_time_is_compared_with_when_the_server_issued_its_reply() -> None:
    stage: list[str | int] = ["units", 0, "stages", PRE_DEPLOY]
    assert differences_of(sets_in_predicate([*stage, "reply", "issued_at"], LATER)) == ["reference_time_differs"]
    assert differences_of(sets_in_predicate([*stage, "reply"], None)) == ["reference_time_differs"]
    assert differences_of(sets_in_predicate([*stage, "token_issued_at"], "2026-09-16T18:29:00Z")) == []


def test_a_reply_the_statement_says_the_server_issued_a_stage_before_its_token_differs() -> None:
    stage: list[str | int] = ["units", 0, "stages", PRE_DEPLOY]
    # The server read the latest attempt before it issued the run's last token, so it kept no reading.
    unread = sets_in_predicate(
        ["run", "latest_attempt_as_read"],
        {"state": "not_read", "not_read_because": "token_issued_after_reading", "attempt": None, "read_at": None},
    )

    def later_token(subjects: list[dict[str, Any]], predicate: dict[str, Any]) -> None:
        unread(subjects, predicate)
        sets_in_predicate([*stage, "token_issued_at"], LATER)(subjects, predicate)

    found = compare_with_statement(later_token).differences
    assert [(d.reason, d.problem) for d in found] == [
        (
            "reply_issued_before_token_issued",
            "the run statement says the server issued the pre_deploy stage its reply before it issued the stage's "
            "token",
        )
    ]
    assert differences_of(sets_in_predicate([*stage, "token_issued_at"], "2026-11-25T06:42:30Z")) == []


def test_every_server_reference_time_an_activity_binds_is_a_stage_of_the_activity() -> None:
    assert {name: dict(activity.server_reference_times) for name, activity in ACTIVITIES.items()} == {
        "iac_change": {Stage.PLAN: "token_issued_at", Stage.PRE_DEPLOY: "reply_issued_at"},
        "iac_runtime_check": {Stage.RUNTIME: "token_issued_at"},
        "image_build": {Stage.PLAN: "token_issued_at"},
        "image_deploy": {Stage.PRE_DEPLOY: "reply_issued_at"},
        "external_image_scan": {Stage.PLAN: "token_issued_at"},
    }


def _left_out(name: str = POST_VERIFY, stage: Stage = Stage.POST_VERIFY) -> CAR:
    """The record vector ``name`` whose ``stage`` counts one more required assertion than it evaluated."""
    required = record_of(name)[0].stages[stage].coverage.assertions_required.value
    return _changed(name, ["stages", stage.value, "coverage", "assertions_required", "value"], required + 1)


def _listing(car: CAR, count: int = 0, assertions: tuple[str, ...] = NOT_EVALUATED) -> Edit:
    """The statement names ``car`` as its unit's subject, and lists the first ``count`` of ``assertions`` as unanswered
    results of its post-verify stage."""

    def edit(subjects: list[dict[str, Any]], predicate: dict[str, Any]) -> None:
        _final_is(digest_of(car.model_dump(mode="json", by_alias=True)))(subjects, predicate)
        unanswered = [
            {"unit": "root", "stage": "post_verify", "assertion": assertion} for assertion in assertions[:count]
        ]
        predicate["gaps"]["unanswered_results"] = unanswered

    return edit


def test_a_required_assertion_the_record_left_out_that_the_statement_does_not_list_differs() -> None:
    car = _left_out()
    found = compare_with_statement(_listing(car), POST_VERIFY, car).differences
    assert [d.reason for d in found] == ["required_results_left_out_not_listed"]
    assert found[0].problem == (
        "the post_verify stage left out required assertions that the run statement does not list as unanswered"
    )
    assert compare_with_statement(_listing(car, 1), POST_VERIFY, car).differences == []
    assert compare_with_statement(_listing(car, 2), POST_VERIFY, car).differences == []


def test_an_assertion_the_record_evaluated_listed_as_unanswered_does_not_stand_for_one_it_left_out() -> None:
    car = _left_out()
    wrong = _listing(car, 1, (EVALUATED_AT_POST_VERIFY,))
    assert [d.reason for d in compare_with_statement(wrong, POST_VERIFY, car).differences] == [
        "required_results_left_out_not_listed"
    ]
    both = _listing(car, 2, (EVALUATED_AT_POST_VERIFY, NOT_EVALUATED[0]))
    assert compare_with_statement(both, POST_VERIFY, car).differences == []


def test_a_required_assertion_an_earlier_copy_left_out_is_the_record_that_counts_at_its_stage_to_answer() -> None:
    car = _left_out()
    digest = digest_of(car.model_dump(mode="json", by_alias=True))

    def earlier_copy(subjects: list[dict[str, Any]], predicate: dict[str, Any]) -> None:
        last = predicate["units"][0]["stages"][-1]
        last["accepted_records"] = [
            accepted_record(digest, counts=False),
            accepted_record(OTHER, counts=True),
        ]
        subjects[0]["digest"]["sha256"] = OTHER.removeprefix("sha256:")

    found = compare_with_statement(earlier_copy, POST_VERIFY, car)
    assert (found.listed_as, found.differences) == ("earlier_copy", [])


def test_the_bundle_enforcement_mode_and_scanner_check_mapping_are_compared_with_the_settings() -> None:
    assert differences_of(sets_in_predicate(["settings", "bundle_tarball_digest"], OTHER)) == ["bundle_differs"] * 3
    assert (
        differences_of(sets_in_predicate(["settings", "enforcement_mode"], "advisory"))
        == ["enforcement_mode_differs"] * 2
    )
    chosen = sorted([*ACTIVITIES["iac_change"].enforced_in_advisory_mode, "ILT.IAC.RESOURCE.AWS.RDS.NOT_PUBLIC"])
    listed = sets_in_predicate(["settings", "checks_enforced_in_advisory_mode"], chosen)
    assert differences_of(listed) == ["checks_enforced_in_advisory_mode_differ"] * 2
    scanned = "iac/tracked_run_scanned_with_the_served_mapping.json"
    edit = sets_in_predicate(["settings", "scanner_check_mapping_descriptor_digest"], OTHER)
    assert differences_of(edit, scanned) == ["scanner_check_mapping_differs"]


def test_a_bundle_signed_by_a_key_of_another_server_than_the_statements_differs() -> None:
    operator = KEYS[OPERATOR_RUN_STATEMENT_KEY_ID]
    assert operator.server != KEYS["dev-signing-key-vectors"].server
    assert [d.reason for d in compare_with_statement(lambda _s, _p: None, key=operator).differences] == [
        "bundle_of_another_server"
    ] * 3


def test_a_bundle_signed_by_a_key_the_trust_set_does_not_hold_differs() -> None:
    keys = {key_id: key for key_id, key in KEYS.items() if key_id != "dev-signing-key-vectors"}
    assert [d.reason for d in compare_with_statement(lambda _s, _p: None, keys=keys).differences] == [
        "bundle_of_another_server"
    ] * 3


def test_a_record_the_statement_lists_as_a_refused_upload_is_refused_by_the_server() -> None:
    def refused(subjects: list[dict[str, Any]], predicate: dict[str, Any]) -> None:
        digest = "sha256:" + subjects[0]["digest"]["sha256"]
        _final_is(OTHER)(subjects, predicate)
        refused_upload = {"unit": "root", "stage": "plan", "digest": digest, "reason": "too_large"}
        predicate["gaps"]["refused_uploads"] = [refused_upload]

    found = compare_with_statement(refused)
    assert (found.listed_as, [d.reason for d in found.differences]) == ("refused", ["record_refused_by_the_server"])


def test_an_image_deploy_of_another_build_differs() -> None:
    edit = sets_in_predicate(["units", 0, "accepted_build", "record_digest"], OTHER)
    assert differences_of(edit, IMAGE_DEPLOY) == ["another_build"]


def test_every_difference_is_listed_in_the_documented_order() -> None:
    def many(subjects: list[dict[str, Any]], predicate: dict[str, Any]) -> None:
        predicate["run"]["environment"] = "staging"
        _final_is(OTHER)(subjects, predicate)
        predicate["settings"]["expected_stages"] = ["plan", "pre_deploy", "post_deploy"]
        predicate["settings"]["required_assertion_digests"].pop("post_verify")
        predicate["gaps"]["stages_never_accepted"] = []
        predicate["settings"]["required_assertion_digests"]["plan"] = OTHER
        predicate["units"][0]["stages"][PRE_DEPLOY]["served_parts"]["approvals"] = OTHER
        predicate["units"][0]["stages"][PRE_DEPLOY]["reply"]["issued_at"] = LATER

    assert differences_of(many, DEPLOYED, _left_out(DEPLOYED, Stage.POST_DEPLOY)) == [
        "another_environment",
        "record_not_listed",
        "expected_stages_differ",
        "required_assertions_differ",
        "served_part_differs",
        "reference_time_differs",
        "required_results_left_out_not_listed",
    ]


def test_a_record_listed_as_refused_has_no_other_unit_difference_whatever_its_unit() -> None:
    def refused_with_no_unit(subjects: list[dict[str, Any]], predicate: dict[str, Any]) -> None:
        digest = "sha256:" + subjects.pop()["digest"]["sha256"]
        predicate["run"]["units"] = []
        predicate["run"]["run_started_by"] = None
        predicate["units"] = []
        expected = predicate["settings"]["expected_stages"]
        predicate["gaps"]["stages_never_accepted"] = [{"unit": None, "stage": stage} for stage in expected]
        refusal = {"unit": None, "stage": "plan", "digest": digest, "reason": "record_not_accepted"}
        predicate["gaps"]["refused_records"] = [{**refusal, "contract_version": CONTRACT_VERSION}]

    found = compare_with_statement(refused_with_no_unit, IMAGE_BUILD_RECORD)
    assert (found.listed_as, [d.reason for d in found.differences]) == ("refused", ["record_refused_by_the_server"])


def _budget_exceeded(received_digest: str | None) -> Edit:
    """Another record counts at the record's last stage, and the upload of ``received_digest`` (the record's own for
    None) exceeded the run's upload budget."""

    def edit(subjects: list[dict[str, Any]], predicate: dict[str, Any]) -> None:
        digest = received_digest or "sha256:" + subjects[0]["digest"]["sha256"]
        received_at = predicate["run"]["ended_at"]
        predicate["gaps"]["upload_budget_exceeded"] = {
            "stage": "plan",
            "unit": "root",
            "received_at": received_at,
            "received_digest": digest,
        }
        _final_is(OTHER)(subjects, predicate)

    return edit


def test_a_record_not_listed_of_a_run_that_exceeded_its_upload_budget_may_have_been_refused_for_it() -> None:
    found = compare_with_statement(_budget_exceeded("sha256:" + "0" * 63 + "2"))
    assert found.listed_as == "not_listed"
    assert [d.reason for d in found.differences] == ["record_not_listed"]
    assert [(note.reason, note.problem) for note in found.notes] == [
        (
            "record_may_have_been_refused_for_the_upload_budget",
            "the run exceeded its upload budget and the server refused every later upload without listing it, so this "
            "record may have been refused for the budget",
        )
    ]


def test_the_record_whose_upload_exceeded_the_upload_budget_is_noted_and_still_not_listed() -> None:
    found = compare_with_statement(_budget_exceeded(None))
    assert found.listed_as == "not_listed"
    assert [d.reason for d in found.differences] == ["record_not_listed"]
    assert [(note.reason, note.problem) for note in found.notes] == [
        ("record_exceeded_the_upload_budget", "this record's upload is the one that exceeded the run's upload budget")
    ]


def test_the_upload_budget_note_is_for_a_record_not_listed_only() -> None:
    def budget_only(subjects: list[dict[str, Any]], predicate: dict[str, Any]) -> None:
        predicate["gaps"]["upload_budget_exceeded"] = {
            "stage": "plan",
            "unit": "root",
            "received_at": predicate["run"]["ended_at"],
            "received_digest": OTHER,
        }

    found = compare_with_statement(budget_only)
    assert (found.listed_as, found.differences, found.notes) == ("subject", [], [])


def _outside_the_activity(ids: list[str]) -> list[dict[str, Any]]:
    return [{"id": each, "reason": "outside_the_activity", "reason_text_digest": None, "ends_at": None} for each in ids]


def test_the_assertions_a_stage_that_loaded_the_servers_bundle_lists_as_outside_its_activity_are_the_settings() -> None:
    scan = "image/tracked_run_external_scan.json"
    listed = sorted(each.id for each in record_of(scan)[0].stages[Stage.PLAN].excluded_assertions)
    assert listed
    excluded: list[str | int] = ["settings", "excluded_assertions"]
    assert differences_of(sets_in_predicate(excluded, _outside_the_activity(listed)), scan) == []
    for another in (listed[1:], sorted([*listed, "ILT.IMAGE.CHANGE.A.B"])):
        found = differences_of(sets_in_predicate(excluded, _outside_the_activity(another)), scan)
        assert found == ["assertions_outside_the_activity_differ"]
    # A policy exclusion is another reason, which this comparison leaves aside.
    policy = [{**each, "reason": "excluded_by_policy"} for each in _outside_the_activity(["ILT.IAC.CHANGE.A.B"])]
    both = sorted([*policy, *_outside_the_activity(listed)], key=lambda each: each["id"])
    assert differences_of(sets_in_predicate(excluded, both), scan) == []


def test_a_stage_that_did_not_load_the_servers_bundle_is_not_compared_for_the_assertions_outside_its_activity() -> None:
    scan = "image/tracked_run_external_scan.json"
    car = record_of(scan)[0]
    plan = car.stages[Stage.PLAN]
    assert plan.execution.bundle is not None
    own = plan.execution.bundle.model_copy(update={"kind": "local_bundle"})
    car = car.model_copy(
        update={
            "stages": {
                **car.stages,
                Stage.PLAN: plan.model_copy(update={"execution": plan.execution.model_copy(update={"bundle": own})}),
            }
        }
    )
    assert car.stages[Stage.PLAN].excluded_assertions
    found = differences_of(sets_in_predicate(["settings", "excluded_assertions"], []), scan, car)
    assert "assertions_outside_the_activity_differ" not in found


def _inputs_with_earlier_evaluations_as(value: Any) -> tuple[CAR, KeptFiles]:
    """The image deploy record and its kept files with each pre-deploy input holding ``value`` as its earlier
    evaluations, each evaluation naming the changed input."""
    car, _ = record_of(IMAGE_DEPLOY)
    files = statement_files(IMAGE_DEPLOY)
    inputs = dict(files.inputs)
    renamed: dict[str, str] = {}
    for named in {e.provenance.input_digest for e in car.listed_events if e.evaluation.stage == Stage.PRE_DEPLOY}:
        if named is None or named not in inputs:
            continue
        context = json.loads(inputs[named])
        if context.get("evaluations") is None:
            continue
        context["evaluations"] = value
        data = canonical_bytes(context)
        inputs[digest(data)] = data
        renamed[named] = digest(data)
    events = [
        e.model_copy(
            update={"provenance": e.provenance.model_copy(update={"input_digest": renamed[e.provenance.input_digest]})}
        )
        if e.provenance.input_digest in renamed
        else e
        for e in car.listed_events
    ]
    assert renamed
    return car.model_copy(update={"events": events}), dataclasses.replace(files, inputs=inputs)


def _pre_deploy_statement() -> Any:
    subjects, predicate = statement_parts(IMAGE_DEPLOY)
    statement = RunStatement.model_validate(statement_document(subjects, predicate))
    return next(each for each in statement.predicate.units[0].stages if each.stage == "pre_deploy")


def test_a_kept_input_holding_the_marker_for_a_part_the_statement_signs_a_digest_of_is_marked() -> None:
    car, files = _inputs_with_earlier_evaluations_as({"__unknown": True, "reason": "not_supplied_by_the_server"})
    signed = _pre_deploy_statement()
    assert signed.served_parts.evaluations is not None
    found = served_input_part_digests(car, signed, files.inputs)
    assert (found.marked["evaluations"], found.digests["evaluations"], found.unread) == (True, set(), False)


def test_an_empty_list_of_earlier_evaluations_is_a_value_with_the_digest_of_an_empty_list() -> None:
    car, files = _inputs_with_earlier_evaluations_as([])
    found = served_input_part_digests(car, _pre_deploy_statement(), files.inputs)
    assert (found.marked["evaluations"], found.digests["evaluations"]) == (False, {digest_of([])})


def test_an_input_that_cannot_be_read_is_reported_as_not_compared_not_dropped() -> None:
    car, _ = record_of(IMAGE_DEPLOY)
    files = statement_files(IMAGE_DEPLOY, inputs={})
    found = compare_with_statement(lambda _s, _p: None, IMAGE_DEPLOY, car, files=files)
    assert ("pre_deploy", "evaluations") in {(each.stage, each.part) for each in found.not_compared}
