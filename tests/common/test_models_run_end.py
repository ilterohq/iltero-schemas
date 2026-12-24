"""How a run ended: each reason belongs to one ending and has its sentence, the server's reading of the CI run's
latest attempt is held exactly for the reasons that rest on it, and it agrees with the run's times and stages."""

from __future__ import annotations

import copy
from collections.abc import Callable
from typing import Any, get_args

import pytest
from pydantic import ValidationError

from iltero_schemas.display import DISPLAY_WORDS
from iltero_schemas.models.common.report_trust import ReportedRunEnd
from iltero_schemas.models.common.run_end import (
    ENDING_OF_REASON,
    REASONS_WITH_A_READING,
    RUN_ENDING_REASON_SENTENCES,
    AttemptState,
    NotReadBecause,
    RunEndingReason,
    check_ending_and_reason,
)
from iltero_schemas.models.common.run_statement import RunStatement
from tests.statements import DEPLOYED, statement_document, statement_parts

Edit = Callable[[Any, dict[str, Any]], None]
READING = "latest_attempt_as_read"
UNREAD = {"state": "not_read", "not_read_because": "ci_system_not_asked", "attempt": None, "read_at": None}
CLOSED_REASONS = ("completed", "pipeline_succeeded")
# Stands for the time the run ended in a reading, which ``_ended`` fills in.
WHEN_THE_RUN_ENDED = "when the run ended"
NAMES_REASON = "a reading names why it was not read exactly when the server did not read it"
MUST_HOLD = "exactly when the run ended for a reason that rests on it"
ONE_STARTER = "the stages of one attempt of a CI run name one starter for it, or say the server could not read it"


def _read_of(state: str, attempt: int | None = 1, read_at: str | None = WHEN_THE_RUN_ENDED) -> dict[str, Any]:
    return {"state": state, "not_read_because": None, "attempt": attempt, "read_at": read_at}


def _ended(reason: RunEndingReason, reading: dict[str, Any] | None) -> Edit:
    """The run ended for ``reason`` as that reason's ending says, naming ``reading``."""

    def edit(_subjects: Any, predicate: dict[str, Any]) -> None:
        run = predicate["run"]
        named = reading
        if named is not None and named["read_at"] == WHEN_THE_RUN_ENDED:
            named = {**named, "read_at": run["ended_at"]}
        run.update(ending=ENDING_OF_REASON[reason], ending_reason=reason, **{READING: named})

    return edit


def _read(*edits: Edit, name: str = DEPLOYED) -> RunStatement:
    subjects, predicate = statement_parts(name)
    subjects, predicate = copy.deepcopy(subjects), copy.deepcopy(predicate)
    for edit in edits:
        edit(subjects, predicate)
    return RunStatement.model_validate(statement_document(subjects, predicate))


def _refused(message: str, *edits: Edit, name: str = DEPLOYED) -> None:
    with pytest.raises(ValidationError, match=message):
        _read(*edits, name=name)


def _stage(index: int, **fields: Any) -> Edit:
    return lambda _s, p: p["units"][0]["stages"][index].update(fields)


def _run(**fields: Any) -> Edit:
    return lambda _s, p: p["run"].update(fields)


def test_every_reason_has_one_ending_and_one_sentence() -> None:
    reasons = set(get_args(RunEndingReason))
    assert set(ENDING_OF_REASON) == set(RUN_ENDING_REASON_SENTENCES) == reasons
    assert {reason for reason, ending in ENDING_OF_REASON.items() if ending == "closed"} == set(CLOSED_REASONS)


def test_the_display_words_give_each_reason_the_contract_sentence() -> None:
    assert {reason: entry.text for reason, entry in DISPLAY_WORDS.run_ending_reasons.items()} == (
        RUN_ENDING_REASON_SENTENCES
    )


@pytest.mark.parametrize("organization", [None, "not-a-uuid", "C4B2A9E1-3F58-4D6A-B7C0-1E8D5A2F9C46"])
def test_a_run_names_the_organization_it_belongs_to_by_a_uuid(organization: str | None) -> None:
    def edit(_subjects: Any, predicate: dict[str, Any]) -> None:
        if organization is None:
            del predicate["run"]["organization_id"]
        else:
            predicate["run"]["organization_id"] = organization

    with pytest.raises(ValidationError):
        _read(edit)


@pytest.mark.parametrize("reason", get_args(RunEndingReason))
def test_a_run_ends_for_each_reason_with_its_own_ending(reason: RunEndingReason) -> None:
    reading = _read_of("succeeded") if reason in REASONS_WITH_A_READING else None
    assert _read(_ended(reason, reading)).predicate.run.ending == ENDING_OF_REASON[reason]


@pytest.mark.parametrize("reason", get_args(RunEndingReason))
def test_a_reason_with_the_other_ending_is_refused(reason: RunEndingReason) -> None:
    other = "abandoned" if ENDING_OF_REASON[reason] == "closed" else "closed"
    reading = _read_of("succeeded") if reason in REASONS_WITH_A_READING else None
    _refused(
        "a closed run names a reason for closing and an abandoned run a reason for abandoning",
        _ended(reason, reading),
        _run(ending=other),
    )


def test_a_reason_the_contract_does_not_name_is_refused() -> None:
    _refused("Input should be 'completed'", _run(ending_reason="stopped_by_the_server"))


@pytest.mark.parametrize("reason", sorted(REASONS_WITH_A_READING))
def test_a_reading_is_held_for_each_reason_that_rests_on_it(reason: RunEndingReason) -> None:
    assert _read(_ended(reason, _read_of("succeeded"))).predicate.run.latest_attempt_as_read is not None
    _refused(MUST_HOLD, _ended(reason, None))


@pytest.mark.parametrize("reason", ["completed", "attempt_superseded"])
def test_a_reading_is_refused_for_a_reason_that_rests_on_none(reason: RunEndingReason) -> None:
    assert _read(_ended(reason, None)).predicate.run.latest_attempt_as_read is None
    _refused(MUST_HOLD, _ended(reason, _read_of("failed")))
    _refused(MUST_HOLD, _ended(reason, UNREAD))


@pytest.mark.parametrize("state", [state for state in get_args(AttemptState) if state != "succeeded"])
def test_a_run_closed_because_its_pipeline_succeeded_holds_a_reading_that_it_succeeded(state: str) -> None:
    _refused(
        "a run the server closed because its pipeline succeeded holds a reading that it succeeded",
        _ended("pipeline_succeeded", _read_of(state) if state != "not_read" else UNREAD),
    )


@pytest.mark.parametrize("state", get_args(AttemptState))
def test_a_reading_names_its_attempt_and_time_exactly_when_the_server_read_it(state: str) -> None:
    read = state != "not_read"
    reading = _read_of(state) if read else UNREAD
    assert _read(_ended("idle", reading)).predicate.run.latest_attempt_as_read is not None
    wrong = {"attempt": None, "read_at": None} if read else {"attempt": 1, "read_at": "2026-11-25T06:50:00Z"}
    rule = "names its attempt and the time it was read exactly when the server read it"
    because = {"not_read_because": None if read else "ci_system_not_asked"}
    _refused(rule, _ended("idle", {"state": state, **because, **wrong}))
    half = {"attempt": 1, "read_at": None} if read else {"attempt": None, "read_at": "2026-11-25T06:50:00Z"}
    _refused(rule, _ended("idle", {"state": state, **because, **half}))


@pytest.mark.parametrize("reason", get_args(NotReadBecause))
def test_a_reading_the_server_did_not_make_names_why_in_one_of_the_closed_reasons(reason: str) -> None:
    reading = {**UNREAD, "not_read_because": reason}
    assert _read(_ended("idle", reading)).predicate.run.latest_attempt_as_read is not None


def test_a_reading_the_server_did_not_make_names_a_reason() -> None:
    _refused(NAMES_REASON, _ended("idle", {**UNREAD, "not_read_because": None}))


@pytest.mark.parametrize("state", [state for state in get_args(AttemptState) if state != "not_read"])
def test_a_reading_the_server_made_names_no_reason(state: str) -> None:
    _refused(NAMES_REASON, _ended("idle", {**_read_of(state), "not_read_because": "ci_system_not_asked"}))


def test_a_reason_for_not_reading_that_the_contract_does_not_name_is_refused() -> None:
    _refused("Input should be 'ci_system_not_asked'", _ended("idle", {**UNREAD, "not_read_because": "asleep"}))


def test_the_display_words_give_each_reason_a_reading_was_not_made_a_sentence() -> None:
    assert set(DISPLAY_WORDS.latest_attempt_not_read_because) == set(get_args(NotReadBecause))


def test_a_state_the_contract_does_not_name_is_refused() -> None:
    _refused("Input should be 'not_finished'", _ended("idle", _read_of("stuck")))


def test_the_reading_is_made_between_the_run_opening_and_ending_and_the_edges_count() -> None:
    _, predicate = statement_parts()
    run = predicate["run"]
    stages = range(len(predicate["units"][0]["stages"]))
    assert _read(_ended("idle", _read_of("failed", 1, run["ended_at"])))
    # Every token issued when the run opened, so a reading made then is no earlier than any token.
    assert _read(
        _ended("idle", _read_of("failed", 1, run["opened_at"])),
        *(_stage(i, token_issued_at=run["opened_at"]) for i in stages),
    )
    rule = "no earlier than the run opened and no later than it ended"
    _refused(rule, _ended("idle", _read_of("failed", 1, "2027-01-01T00:00:00Z")))
    _refused(rule, _ended("idle", _read_of("failed", 1, "2026-01-01T00:00:00Z")))


def test_the_reading_is_made_no_earlier_than_any_stage_token_was_issued() -> None:
    _, predicate = statement_parts()
    run = predicate["run"]
    last = len(predicate["units"][0]["stages"]) - 1
    _refused(
        "no earlier than it issued any stage's token",
        _ended("idle", _read_of("failed", 1, run["opened_at"])),
        _stage(last, token_issued_at=run["ended_at"]),
    )


def _raise_attempt(index: int, attempt: int) -> Edit:
    return lambda _s, p: p["units"][0]["stages"][index]["ci_job"].update(ci_run_attempt=attempt)


def test_the_attempt_is_no_lower_than_the_highest_attempt_of_any_stage() -> None:
    _refused(
        "no lower than the highest attempt any stage's job names",
        _raise_attempt(0, 2),
        _ended("idle", _read_of("failed", 1)),
    )
    assert _read(_raise_attempt(0, 2), _ended("idle", _read_of("failed", 2)))
    assert _read(_raise_attempt(0, 2), _ended("idle", _read_of("failed", 5)))


@pytest.mark.parametrize(
    ("field", "other"),
    [
        ("ci_instance", "ci.example.com"),
        ("repository_id", "7002"),
        ("ci_run_id", "9876544"),
    ],
)
def test_one_run_is_one_ci_run(field: str, other: str) -> None:
    def another(_subjects: Any, predicate: dict[str, Any]) -> None:
        predicate["units"][0]["stages"][0]["ci_job"][field] = other

    _refused("one run is one CI run", another)


def _no_stage(subjects: Any, predicate: dict[str, Any]) -> None:
    subjects.clear()
    predicate["run"].update(units=[], run_started_by=None)
    predicate["units"] = []
    predicate["gaps"]["stages_never_accepted"] = [
        {"unit": None, "stage": stage} for stage in predicate["settings"]["expected_stages"]
    ]


def test_a_reading_the_server_made_names_a_ci_run_so_a_statement_with_no_stage_holds_only_one_it_did_not_make() -> None:
    assert _read(_no_stage, _ended("idle", UNREAD)).predicate.run.latest_attempt_as_read is not None
    _refused("names no CI run, so the server read no attempt of it", _no_stage, _ended("idle", _read_of("failed")))


@pytest.mark.parametrize("reason", get_args(NotReadBecause))
def test_a_statement_with_no_stage_may_name_any_reason_for_holding_no_reading(reason: str) -> None:
    reading = {**UNREAD, "not_read_because": reason}
    assert _read(_no_stage, _ended("idle", reading)).predicate.run.latest_attempt_as_read is not None


def _reported(**changes: Any) -> dict[str, Any]:
    """A reported end of a run, as a verification report holds it, with ``changes``."""
    ended = {
        "ending": "abandoned",
        "ending_reason": "idle",
        "latest_attempt_as_read": _read_of("failed", 1, "2026-11-25T06:45:00.000Z"),
        "ended_at": "2026-11-25T06:45:00.000Z",
        "units": 1,
        "unanswered_results": 0,
        "stages_never_accepted": 0,
        "documents_never_accepted": 0,
        "records_not_checked": 0,
        "upload_budget_exceeded": None,
        "exceptions_approved_by_the_run_starter": None,
        "kept_file_storage": {
            "state": "attested",
            "problem": None,
            "latest_check_id": "storage-attestation-7",
            "latest_check_at": "2026-01-02T03:04:05.000Z",
        },
        "when_kept_file_storage_is_not_attested": {
            "value": "run_refused",
            "source": "environment_policy",
            "policy_version": "policy-v3",
        },
    }
    return {**ended, **changes}


def test_a_reported_end_names_its_reason_and_reading_as_a_statement_does() -> None:
    assert ReportedRunEnd.model_validate(_reported()).latest_attempt_as_read is not None
    refusals: list[tuple[dict[str, Any], str]] = [
        ({"ending": "closed"}, "a closed run names a reason for closing"),
        ({"latest_attempt_as_read": None}, "exactly when the run ended for a reason that rests on it"),
        (
            {"ending": "closed", "ending_reason": "completed"},
            "exactly when the run ended for a reason that rests on it",
        ),
        (
            {"ending": "closed", "ending_reason": "pipeline_succeeded"},
            "holds a reading that it succeeded",
        ),
    ]
    for changes, message in refusals:
        with pytest.raises(ValidationError, match=message):
            ReportedRunEnd.model_validate(_reported(**changes))


def test_ending_and_reason_are_checked_without_a_reading() -> None:
    check_ending_and_reason("closed", "completed")
    with pytest.raises(ValueError, match="a closed run names a reason for closing"):
        check_ending_and_reason("abandoned", "completed")


STARTER = {"outcome": "named", "account": {"provider": "github", "id": "4410001", "account_kind": "user"}}
ANOTHER_STARTER = {"outcome": "named", "account": {"provider": "github", "id": "4410002", "account_kind": "user"}}
NOBODY = {"outcome": "named_nobody"}
NOT_READ = {"outcome": "could_not_read"}


def _starter(index: int, starter: dict[str, Any] | None) -> Edit:
    def edit(_subjects: Any, predicate: dict[str, Any]) -> None:
        job = predicate["units"][0]["stages"][index]["ci_job"]
        if starter is None:
            del job["attempt_started_by"]
        else:
            job["attempt_started_by"] = starter

    return edit


def test_every_stage_names_who_started_its_attempt() -> None:
    statement = _read()
    jobs = [stage.ci_job for unit in statement.predicate.units for stage in unit.stages]
    assert jobs and all(job.attempt_started_by.outcome == "named" for job in jobs)
    _refused("attempt_started_by", _starter(0, None))


def test_stages_of_one_attempt_naming_two_starters_are_refused() -> None:
    _refused(ONE_STARTER, _starter(1, ANOTHER_STARTER))


def test_stages_of_one_attempt_named_and_named_nobody_are_refused() -> None:
    _refused(ONE_STARTER, _starter(1, NOBODY))
    _refused(ONE_STARTER, _starter(0, NOBODY), _starter(1, STARTER))


def test_a_stage_that_could_not_read_its_starter_beside_one_that_named_it_is_accepted() -> None:
    _read(_starter(1, NOT_READ))
    _read(_starter(0, NOT_READ), _starter(1, NOT_READ))
    _read(_starter(0, NOT_READ), _starter(1, NOBODY), _starter(2, NOBODY))


def test_stages_of_two_attempts_may_name_two_starters() -> None:
    def later(_subjects: Any, predicate: dict[str, Any]) -> None:
        predicate["units"][0]["stages"][0]["ci_job"]["ci_run_attempt"] = 2
        if predicate["run"][READING] is not None:
            predicate["run"][READING]["attempt"] = 2

    statement = _read(later, _starter(0, ANOTHER_STARTER))
    jobs = [stage.ci_job for unit in statement.predicate.units for stage in unit.stages]
    assert {job.attempt_started_by.account.id for job in jobs if job.attempt_started_by.outcome == "named"} == {
        "4410001",
        "4410002",
    }


def test_a_statement_with_no_stage_names_no_run_starter() -> None:
    assert _read(_no_stage, _ended("idle", UNREAD)).predicate.run.run_started_by is None
    _refused(
        "names who started the run exactly when it lists a stage",
        _no_stage,
        _ended("idle", UNREAD),
        _run(run_started_by={"outcome": "named_nobody"}),
    )


def test_a_statement_with_a_stage_names_who_started_the_run() -> None:
    started_by = _read().predicate.run.run_started_by
    assert started_by is not None and started_by.outcome == "named"
    _refused("names who started the run exactly when it lists a stage", _run(run_started_by=None))
    for outcome in ("named_nobody", "could_not_read", "account_of_another_kind"):
        assert _read(_run(run_started_by={"outcome": outcome})).predicate.run.run_started_by is not None


def test_a_run_starter_outside_the_runs_ci_system_namespace_is_refused() -> None:
    iltero_user = {"provider": "iltero_user_id", "id": "3f2a1b4c-5d6e-4f70-8a9b-1c2d3e4f5a6b", "account_kind": "user"}
    iltero_user_starter = {"outcome": "named", "account": iltero_user}
    _refused(
        "a run statement names who started the run by an account of its CI system: github for github_actions",
        _run(run_started_by=iltero_user_starter),
    )
