"""Run statements and records agree with the run lists of the months they place their runs in, where a reader holds
those run lists."""

from __future__ import annotations

import json
from typing import Any

from iltero_schemas.canonical import canonical_bytes, digest
from iltero_schemas.models.common.car import CAR
from iltero_schemas.models.common.run_statement import RunStatement
from iltero_schemas.run_list import (
    RECORD_PROBLEMS,
    STATEMENT_PROBLEMS,
    run_list_content_digest,
)
from iltero_schemas.run_list import (
    listed_record_problems as listed_record_problems_for,
)
from iltero_schemas.run_list import (
    listed_statement_problems as listed_statement_problems_for,
)
from iltero_schemas.statement import VerifiedRunStatement, statement_content_digest, statement_payload
from iltero_schemas.vectors.vector_run_statements import RETENTION_DAYS, days_after
from tests.run_lists import (
    KEYS,
    OTHER_DIGEST,
    SAMPLE_ID,
    changed,
    document,
    end,
    predicate,
    run,
    verified,
    without_run,
)
from tests.statements import record_of, statement_document, statement_parts

SAMPLE_RECORD = "iac/tracked_run_post_verify.json"
STATEMENT_KEY = KEYS["dev-run-statements"]
ORGANIZATION = "c4b2a9e1-3f58-4d6a-b7c0-1e8d5a2f9c46"
OTHER_ORGANIZATION = "d5c3b0f2-4a69-4e7b-8c11-2f9e6b3a0d57"
SERVER = "development"
OTHER_SERVER = "iltero.operator.example"


def listed_statement_problems(
    lists: list[Any], statements: list[Any], organization_id: str = ORGANIZATION, server: str = SERVER
) -> Any:
    return listed_statement_problems_for(lists, statements, organization_id=organization_id, server=server)


def listed_record_problems(
    lists: list[Any], records: list[Any], organization_id: str = ORGANIZATION, server: str = SERVER
) -> Any:
    return listed_record_problems_for(lists, records, organization_id=organization_id, server=server)


def _statement(*edits: Any) -> VerifiedRunStatement[Any]:
    """The statement of the sample record, changed by ``edits`` (each given the subjects and the predicate)."""
    subjects, value = statement_parts(SAMPLE_RECORD)
    # As the vector run statement is: it names the run list of the month before the one its run ended in.
    value["latest_run_list"] = {
        "period_start": "2026-09-01T00:00:00Z",
        "content_digest": run_list_content_digest(verified(document("2026-09")).statement),
    }
    for edit in edits:
        edit(subjects, value)
    made = RunStatement.model_validate(statement_document(subjects, value))
    payload = statement_payload(made)
    return VerifiedRunStatement(made, payload, digest(payload), STATEMENT_KEY)


def _record() -> CAR:
    return record_of(SAMPLE_RECORD)[0]


def _october(*edits: Any) -> list[Any]:
    return [verified(changed("2026-10", *edits))]


def _problems(
    lists: list[Any],
    statement: VerifiedRunStatement[Any],
    organization_id: str = ORGANIZATION,
    server: str = SERVER,
) -> list[tuple[str, str]]:
    found = listed_statement_problems(lists, [statement], organization_id, server)
    return [(each.reason, each.problem) for each in found.problems]


def test_a_statement_agrees_with_the_run_list_of_its_month() -> None:
    found = listed_statement_problems(_october(), [_statement()])
    assert (found.problems, found.notes) == ([], [])
    assert (
        statement_content_digest(_statement().statement)
        == document("2026-10")["predicate"]["runs"][0]["end"]["statement_content_digest"]
    )


def test_no_run_list_gives_no_problem() -> None:
    assert listed_statement_problems([], [_statement()]).problems == []


def test_a_statement_of_a_month_without_a_held_run_list_is_not_checked_against_one() -> None:
    assert listed_statement_problems([verified(document("2026-09"))], [_statement()]).problems == []


def test_a_run_whose_month_has_too_many_runs_is_not_checked() -> None:
    november = [verified(document("2026-11"))]
    assert listed_statement_problems(november, [_statement(_ended("2026-11-10T00:00:00Z"))]).problems == []


def _ended(at: str) -> Any:
    def edit(_subjects: list[dict[str, Any]], value: dict[str, Any]) -> None:
        value["run"]["ended_at"] = at
        value["retention"]["ends_at"] = days_after(at, RETENTION_DAYS)

    return edit


def test_run_statement_not_listed() -> None:
    assert _problems(_october(without_run(SAMPLE_ID)), _statement()) == [
        (
            "run_statement_not_listed",
            f"the run statement of run {SAMPLE_ID}, which ended at 2026-10-29T02:35:00.000Z, is not listed with an end "
            "in the run list for 2026-10",
        )
    ]


def test_a_run_listed_as_open_at_the_end_of_its_month_has_no_listed_statement() -> None:
    september_entry = document("2026-09")["predicate"]["runs"][0]
    assert september_entry["run_id"] == SAMPLE_ID and september_entry["end"] is None
    open_at_the_end = run(0, end=None)

    def no_subject(value: dict[str, Any]) -> None:
        value["subject"] = []

    assert [reason for reason, _ in _problems(_october(open_at_the_end, no_subject), _statement())] == [
        "run_statement_not_listed"
    ]


def test_listed_statement_differs() -> None:
    assert _problems(_october(end(0, statement_content_digest=OTHER_DIGEST)), _statement()) == [
        ("listed_statement_differs", f"the run list for 2026-10 lists another run statement for run {SAMPLE_ID}")
    ]


def test_a_statement_listed_with_a_reason_for_having_none_differs() -> None:
    withheld = end(0, statement_content_digest=None, no_statement_reason="signing_failed")

    def no_subject(value: dict[str, Any]) -> None:
        value["subject"] = []

    assert [reason for reason, _ in _problems(_october(withheld, no_subject), _statement())] == [
        "listed_statement_differs"
    ]


def test_listed_run_differs_from_its_statement() -> None:
    assert _problems(_october(run(0, production=False)), _statement()) == [
        (
            "listed_run_differs_from_its_statement",
            f"the run list for 2026-10 lists run {SAMPLE_ID} with another production than its run statement",
        )
    ]
    others = _problems(
        _october(run(0, opened_at="2026-09-16T18:30:01Z"), end(0, ended_at="2026-10-29T02:35:01.000Z")), _statement()
    )
    assert [problem[1].split(" with another ")[1].split(" than")[0] for problem in others] == ["opened_at", "ended_at"]


def test_instants_are_compared_as_instants_not_as_strings() -> None:
    assert _problems(_october(end(0, ended_at="2026-10-29T02:35:00Z")), _statement()) == []


def test_run_statement_of_another_organization() -> None:
    other = predicate(organization_id="d5c3b0f2-4a69-4e7b-8c11-2f9e6b3a0d57")
    assert _problems(_october(other), _statement(), organization_id=OTHER_ORGANIZATION) == [
        (
            "run_statement_of_another_organization",
            f"the run statement of run {SAMPLE_ID} names another organization than the run list",
        )
    ]


def test_run_statement_of_another_server() -> None:
    assert _problems(_october(predicate(server=OTHER_SERVER)), _statement(), server=OTHER_SERVER) == [
        (
            "run_statement_of_another_server",
            f"the run statement of run {SAMPLE_ID} names another server than the run list",
        )
    ]


def test_statement_names_another_run_list() -> None:
    def names(_subjects: list[dict[str, Any]], value: dict[str, Any]) -> None:
        value["latest_run_list"] = {"period_start": "2026-09-01T00:00:00Z", "content_digest": OTHER_DIGEST}

    lists = [verified(document("2026-09")), verified(document("2026-10"))]
    found = _problems(lists, _statement(names))
    assert found[0] == (
        "statement_names_another_run_list",
        f"the run statement of run {SAMPLE_ID} names a run list for 2026-09 other than the one held",
    )


def test_a_statement_naming_the_run_list_held_names_no_other_run_list() -> None:
    september = verified(document("2026-09"))

    def names(_subjects: list[dict[str, Any]], value: dict[str, Any]) -> None:
        value["latest_run_list"] = {
            "period_start": "2026-09-01T00:00:00Z",
            "content_digest": run_list_content_digest(september.statement),
        }

    found = [reason for reason, _ in _problems([september, *_october()], _statement(names))]
    assert found == []


def test_run_statement_before_the_first_run_list() -> None:
    def early(_subjects: list[dict[str, Any]], value: dict[str, Any]) -> None:
        value["run"].update(opened_at="2026-07-29T00:00:00Z", ended_at="2026-07-30T00:00:00Z")
        value["retention"]["ends_at"] = "2027-07-30T00:00:00Z"

    assert _problems([verified(document("2026-08"))], _statement(early)) == [
        (
            "run_statement_before_the_first_run_list",
            f"the run statement of run {SAMPLE_ID} ended at 2026-07-30T00:00:00Z, before the organization's first run "
            "list",
        )
    ]


def test_undecided_then_signed_is_a_note() -> None:
    def not_decided(value: dict[str, Any]) -> None:
        run_end = value["predicate"]["runs"][0]["end"]
        run_end.update(statement_content_digest=None, no_statement_reason="statement_not_decided_at_the_cut")
        value["subject"] = []

    found = listed_statement_problems(_october(not_decided), [_statement()])
    assert found.problems == []
    assert [(note.reason, note.problem) for note in found.notes] == [
        (
            "statement_decided_after_the_cut",
            f"the run list for 2026-10 lists run {SAMPLE_ID} as not decided at the cut; its run statement was signed "
            "later",
        )
    ]


def test_statement_reissued_twice_matches_by_content() -> None:
    first = _statement()
    again = _statement(
        lambda _s, value: value.update(
            replaces={"digest": first.digest, "key_id": "dev-run-statements", "reason": "signing_key_revoked"},
            reissued_at="2026-11-27T12:00:00Z",
        )
    )
    assert statement_content_digest(first.statement) == statement_content_digest(again.statement)
    assert listed_statement_problems(_october(), [first, again]).problems == []


def test_the_content_digest_of_a_statement_is_the_digest_of_it_without_its_reissue_fields() -> None:
    made = _statement().statement
    value = json.loads(canonical_bytes(made.model_dump(mode="json", by_alias=True)))
    del value["predicate"]["replaces"], value["predicate"]["reissued_at"]
    assert statement_content_digest(made) == digest(canonical_bytes(value))


def test_every_statement_problem_code_is_one_the_contract_names() -> None:
    assert {
        "run_statement_not_listed",
        "listed_statement_differs",
        "listed_run_differs_from_its_statement",
        "run_statement_of_another_organization",
        "run_statement_of_another_server",
        "statement_names_another_run_list",
        "run_statement_before_the_first_run_list",
        "statement_names_an_older_run_list",
    } == STATEMENT_PROBLEMS


def test_record_run_not_listed() -> None:
    problems = listed_record_problems([verified(changed("2026-09", without_run(SAMPLE_ID)))], [_record()])
    assert [(each.reason, each.problem) for each in problems] == [
        (
            "record_run_not_listed",
            f"the record of unit root places run {SAMPLE_ID} in 2026-09, and the run list for 2026-09 does not list it",
        )
    ]


def test_a_record_whose_run_is_listed_with_its_environment_and_production_flag_agrees() -> None:
    assert listed_record_problems([verified(document("2026-09"))], [_record()]) == []


def test_listed_run_differs_from_its_record() -> None:
    for edit in (run(0, environment="staging"), run(0, production=False)):
        problems = listed_record_problems([verified(changed("2026-09", edit))], [_record()])
        assert [(each.reason, each.problem) for each in problems] == [
            (
                "listed_run_differs_from_its_record",
                f"the run list for 2026-09 lists run {SAMPLE_ID} with another environment or production flag than its "
                "record",
            )
        ]


def test_a_month_without_a_run_list_or_with_too_many_runs_checks_no_record() -> None:
    assert listed_record_problems([verified(document("2026-11"))], [_record()]) == []
    assert listed_record_problems([], [_record()]) == []


def test_a_record_of_a_run_the_tool_opened_is_not_checked() -> None:
    local = record_of("iac/local_run.json")[0]
    assert listed_record_problems([verified(document("2026-09"))], [local]) == []


def test_record_problem_codes() -> None:
    assert {"record_run_not_listed", "listed_run_differs_from_its_record"} == RECORD_PROBLEMS


def _naming_no_run_list(_subjects: list[dict[str, Any]], value: dict[str, Any]) -> None:
    value["latest_run_list"] = None


def test_a_statement_naming_no_run_list_though_one_was_cut_before_its_run_ended_is_a_problem() -> None:
    lists = [verified(document("2026-09")), *_october()]
    found = _problems(lists, _statement(_naming_no_run_list))
    assert found[0] == (
        "statement_names_an_older_run_list",
        f"the run statement of run {SAMPLE_ID} names no run list, or one older than the run list for 2026-09, which "
        "was issued before the run ended",
    )


def test_a_statement_naming_an_older_run_list_than_the_newest_cut_is_a_problem_and_the_newest_is_not() -> None:
    august = verified(document("2026-08"))
    september = verified(document("2026-09"))

    def names(held: Any) -> Any:
        def edit(_subjects: list[dict[str, Any]], value: dict[str, Any]) -> None:
            value["latest_run_list"] = {
                "period_start": held.statement.predicate.period_start,
                "content_digest": run_list_content_digest(held.statement),
            }

        return edit

    older = [reason for reason, _ in _problems([august, september], _statement(names(august)))]
    assert "statement_names_an_older_run_list" in older
    newest = [reason for reason, _ in _problems([august, september], _statement(names(september)))]
    assert "statement_names_an_older_run_list" not in newest


def test_a_run_list_issued_after_the_run_ended_is_no_reason_to_name_it() -> None:
    assert listed_statement_problems(_october(), [_statement()]).problems == []


def test_a_run_statement_that_was_never_re_issued_is_the_one_listed_only_if_its_payload_digest_is() -> None:
    def other_digest(value: dict[str, Any]) -> None:
        value["subject"][0]["digest"]["sha256"] = "0" * 64

    assert [reason for reason, _ in _problems(_october(other_digest), _statement())] == ["listed_statement_differs"]


def test_run_lists_of_another_organization_or_server_than_the_one_checked_for_are_reported_and_not_used() -> None:
    other = verified(changed("2026-10", predicate(organization_id=OTHER_ORGANIZATION)))
    september = verified(document("2026-09"))
    found = listed_statement_problems([september, other], [_statement()])
    assert [(each.reason, each.problem) for each in found.problems] == [
        (
            "run_list_of_another_organization",
            "the run list for 2026-10 is of another organization than the one the run lists are checked for",
        )
    ]
    foreign_server = verified(changed("2026-10", predicate(server=OTHER_SERVER)))
    again = listed_statement_problems([september, foreign_server], [_statement()])
    assert [each.reason for each in again.problems] == ["run_list_of_another_server"]
    records = listed_record_problems([september, other], [_record()])
    assert [each.reason for each in records] == ["run_list_of_another_organization"]


def test_a_run_list_that_comes_first_is_not_the_one_the_others_are_checked_for() -> None:
    other = verified(changed("2026-09", predicate(organization_id=OTHER_ORGANIZATION)))
    found = listed_statement_problems([other, *_october()], [_statement()])
    assert [each.reason for each in found.problems] == ["run_list_of_another_organization"]
