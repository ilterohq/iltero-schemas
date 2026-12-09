"""The run statement vector cases of how a run ended and how the server read its CI run's latest attempt, for
``run_statement_vector_cases.py``."""

from __future__ import annotations

from collections.abc import Callable
from typing import Any, NamedTuple, get_args

from run_statement_vector_builders import DEPLOYED, IMAGE, Case, Edit, differs, ended_for, refused, sets
from run_statement_vector_refusal_cases import holds_no_unit

from iltero_schemas.models.common.run_end import AttemptState, NotReadBecause
from iltero_schemas.vectors.vector_run_statements import days_after

POST_VERIFY = "iac/tracked_run_post_verify.json"
STAGE = "/units/0/stages/0"
READING = "/run/latest_attempt_as_read"
# A time before every run of the vectors opened, and one after every run ended.
BEFORE_THE_RUN = "2026-01-01T00:00:00Z"
AFTER_THE_RUN = "2027-01-01T00:00:00Z"
# A minute after the deployed record's run ended.
A_MINUTE = "2026-11-25T06:46:00.000Z"
CLOSING_REASON = "a closed run names a reason for closing and an abandoned run a reason for abandoning"
MUST_READ = (
    "a run statement holds the server's reading of the latest attempt exactly when the run ended for a reason that "
    "rests on it"
)
NAMES_REASON = "a reading names why it was not read exactly when the server did not read it"
NAMES_ATTEMPT = "a reading names its attempt and the time it was read exactly when the server read it"
BETWEEN = "the server read the latest attempt no earlier than the run opened and no later than it ended"
NOT_A_STATEMENT = "payload_not_a_run_statement"
ONE_STARTER = "the stages of one attempt of a CI run name one starter for it, or say the server could not read it"
# Another person than the one the vectors' CI run attempts were started by.
ANOTHER_STARTER = {"outcome": "named", "account": {"provider": "github", "id": "4410002", "account_kind": "user"}}


class EndingCases(NamedTuple):
    """The cases of these rules: the invalid ``iac`` ones, and the valid ones of each change type."""

    invalid_iac: list[Case]
    valid_iac: list[Case]
    valid_image: list[Case]


def _read(
    state: str,
    attempt: int | None = 1,
    read_at: str | None = None,
    not_read_because: NotReadBecause | None = None,
) -> Edit:
    """The run's reading names ``state``, ``attempt``, ``read_at`` (when the run ended, for None) and the reason it was
    not read."""

    def edit(predicate: dict[str, Any], subjects: list[dict[str, Any]]) -> None:
        when = read_at or predicate["run"]["ended_at"]
        predicate["run"]["latest_attempt_as_read"] = {
            "state": state,
            "not_read_because": not_read_because,
            "attempt": attempt,
            "read_at": when,
        }

    return edit


def _both(*edits: Edit) -> Edit:
    def edit(predicate: dict[str, Any], subjects: list[dict[str, Any]]) -> None:
        for each in edits:
            each(predicate, subjects)

    return edit


def _read_when_the_run_opened(predicate: dict[str, Any], subjects: list[dict[str, Any]]) -> None:
    _read("failed", 1, predicate["run"]["opened_at"])(predicate, subjects)


def _last_token_when_the_run_ended(predicate: dict[str, Any], subjects: list[dict[str, Any]]) -> None:
    predicate["units"][0]["stages"][-1]["token_issued_at"] = predicate["run"]["ended_at"]


def _ended_a_minute_later(predicate: dict[str, Any], subjects: list[dict[str, Any]]) -> None:
    """The run ended a minute later, and its records are kept as long after it as they were."""
    predicate["run"]["ended_at"] = A_MINUTE
    predicate["retention"]["ends_at"] = days_after(A_MINUTE, predicate["retention"]["floor_days"])


def _without_an_organization(predicate: dict[str, Any], subjects: list[dict[str, Any]]) -> None:
    del predicate["run"]["organization_id"]


def ending_cases(signed: Callable[..., dict[str, Any]]) -> EndingCases:
    """The cases of these rules; ``signed`` signs an edit of a record's statement."""
    deployed = {"record": DEPLOYED}

    def not_a_statement(name: str, edit: Edit, rule: str) -> Case:
        return name, deployed, signed(edit, deployed, checked=False), "development", refused(NOT_A_STATEMENT, rule)

    def valid(name: str, edit: Edit, base: dict[str, Any] = deployed) -> Case:
        return name, base, signed(edit, base), "development", differs()

    invalid = [
        not_a_statement("statement_naming_no_organization", _without_an_organization, "Field required"),
        not_a_statement(
            "statement_of_a_closed_run_naming_a_reason_for_abandoning", sets({"/run/ending": "closed"}), CLOSING_REASON
        ),
        not_a_statement(
            "statement_of_an_abandoned_run_naming_a_reason_for_closing",
            _both(ended_for("idle", "failed"), sets({"/run/ending_reason": "completed", READING: None})),
            CLOSING_REASON,
        ),
        not_a_statement(
            "statement_of_a_run_that_ended_for_a_reason_the_contract_does_not_name",
            sets({"/run/ending_reason": "stopped_by_the_server"}),
            "Input should be 'completed', 'pipeline_succeeded', 'idle', 'too_old', 'bundle_key_revoked', "
            "'attempt_superseded' or 'environment_became_production'",
        ),
        not_a_statement("statement_of_an_idle_run_holding_no_reading", sets({READING: None}), MUST_READ),
        not_a_statement(
            "statement_of_a_run_its_pipeline_closed_holding_a_reading", ended_for("completed", "succeeded"), MUST_READ
        ),
        not_a_statement(
            "statement_of_a_run_a_later_attempt_superseded_holding_a_reading",
            ended_for("attempt_superseded", "failed"),
            MUST_READ,
        ),
        not_a_statement(
            "statement_of_a_run_closed_after_its_pipeline_succeeded_reading_another_state",
            ended_for("pipeline_succeeded", "failed"),
            "a run the server closed because its pipeline succeeded holds a reading that it succeeded",
        ),
        not_a_statement(
            "statement_naming_a_state_the_contract_does_not_name",
            sets({f"{READING}/state": "unknown"}),
            "Input should be 'not_finished', 'succeeded', 'failed', 'cancelled', 'ended_otherwise' or 'not_read'",
        ),
        not_a_statement(
            "statement_naming_no_attempt_for_a_reading_the_server_made", _read("failed", None, None), NAMES_ATTEMPT
        ),
        not_a_statement(
            "statement_naming_an_attempt_for_a_reading_the_server_did_not_make",
            _read("not_read", 1, None),
            NAMES_ATTEMPT,
        ),
        not_a_statement(
            "statement_naming_no_reason_for_a_reading_the_server_did_not_make",
            sets(
                {
                    f"{READING}/not_read_because": None,
                    f"{READING}/state": "not_read",
                    f"{READING}/attempt": None,
                    f"{READING}/read_at": None,
                }
            ),
            NAMES_REASON,
        ),
        not_a_statement(
            "statement_naming_a_reason_for_a_reading_the_server_made",
            _read("failed", 1, None, "ci_system_not_asked"),
            NAMES_REASON,
        ),
        not_a_statement(
            "statement_naming_a_reason_the_contract_does_not_name",
            sets({f"{READING}/not_read_because": "ci_system_was_asleep"}),
            "Input should be 'ci_system_not_asked', 'ci_system_gave_no_usable_answer', "
            "'repository_connection_ended' or 'token_issued_after_reading'",
        ),
        not_a_statement("statement_naming_a_reading_after_the_run_ended", _read("failed", 1, AFTER_THE_RUN), BETWEEN),
        not_a_statement(
            "statement_naming_a_reading_before_the_run_opened", _read("failed", 1, BEFORE_THE_RUN), BETWEEN
        ),
        not_a_statement(
            "statement_naming_a_reading_before_a_token_was_issued",
            _both(_read_when_the_run_opened, _last_token_when_the_run_ended),
            "the server read the latest attempt no earlier than it issued any stage's token",
        ),
        not_a_statement(
            "statement_naming_a_reading_of_an_attempt_below_the_attempt_of_a_stage",
            sets({f"{STAGE}/ci_job/ci_run_attempt": 2}),
            "the attempt the server read is no lower than the highest attempt any stage's job names",
        ),
        not_a_statement(
            "statement_whose_stages_name_another_ci_run",
            sets({f"{STAGE}/ci_job/ci_run_id": "9876544"}),
            "every stage of a run names the same CI run: one run is one CI run",
        ),
        not_a_statement(
            "statement_naming_two_starters_for_one_attempt",
            sets({f"{STAGE}/ci_job/attempt_started_by": ANOTHER_STARTER}),
            ONE_STARTER,
        ),
        not_a_statement(
            "statement_naming_a_starter_and_nobody_for_one_attempt",
            sets({f"{STAGE}/ci_job/attempt_started_by": {"outcome": "named_nobody"}}),
            ONE_STARTER,
        ),
        not_a_statement(
            "statement_naming_a_reading_of_a_run_that_names_no_stage",
            _both(holds_no_unit("abandoned"), _read("failed")),
            "a statement with no stage names no CI run, so the server read no attempt of it",
        ),
    ]
    reasons: list[tuple[str, Edit, dict[str, Any]]] = [
        (
            f"statement_of_an_idle_run_reading_the_latest_attempt_as_{state}",
            ended_for("idle", state, "ci_system_not_asked" if state == "not_read" else None),
            deployed,
        )
        for state in get_args(AttemptState)
    ]
    reasons += [
        ("statement_of_a_run_too_old_reading_the_latest_attempt_as_failed", ended_for("too_old", "failed"), deployed),
        (
            "statement_of_a_run_abandoned_for_a_revoked_bundle_key_reading_the_latest_attempt_as_cancelled",
            ended_for("bundle_key_revoked", "cancelled"),
            deployed,
        ),
        (
            "statement_of_a_run_abandoned_for_a_revoked_bundle_key_that_the_server_did_not_read",
            ended_for("bundle_key_revoked", "not_read", "ci_system_not_asked"),
            deployed,
        ),
        (
            "statement_of_an_idle_run_whose_ci_system_gave_no_usable_answer",
            ended_for("idle", "not_read", "ci_system_gave_no_usable_answer"),
            deployed,
        ),
        (
            "statement_of_a_run_too_old_whose_repository_connection_had_ended",
            ended_for("too_old", "not_read", "repository_connection_ended"),
            deployed,
        ),
        (
            "statement_of_an_idle_run_read_before_its_last_token_was_issued",
            ended_for("idle", "not_read", "token_issued_after_reading"),
            deployed,
        ),
        (
            "statement_of_a_run_that_became_production_that_the_server_did_not_read",
            ended_for("environment_became_production", "not_read", "ci_system_not_asked"),
            deployed,
        ),
        ("statement_of_a_run_a_later_attempt_superseded", ended_for("attempt_superseded"), deployed),
        (
            "statement_of_a_closed_run_naming_an_expected_stage_never_accepted",
            ended_for("pipeline_succeeded", "succeeded"),
            deployed,
        ),
        (
            "statement_of_a_run_the_server_closed_after_its_pipeline_succeeded",
            ended_for("pipeline_succeeded", "succeeded"),
            {"record": POST_VERIFY},
        ),
        (
            "statement_naming_a_reading_of_a_higher_attempt_than_any_stage",
            _both(ended_for("idle", "failed"), _read("failed", 3)),
            deployed,
        ),
        (
            "statement_naming_a_reading_made_after_the_last_token_and_before_the_run_ended",
            _both(_ended_a_minute_later, ended_for("idle", "failed"), _read("failed", 1, "2026-11-25T06:45:30.000Z")),
            deployed,
        ),
        (
            "statement_naming_a_reading_made_when_the_last_token_was_issued",
            _both(_ended_a_minute_later, ended_for("idle", "failed"), _read("failed", 1, "2026-11-25T06:45:00.000Z")),
            deployed,
        ),
        (
            "statement_whose_server_could_not_read_who_started_an_attempt",
            sets({"/units/0/stages/1/ci_job/attempt_started_by": {"outcome": "could_not_read"}}),
            deployed,
        ),
        (
            "statement_of_an_image_deploy_run_reading_the_latest_attempt_as_failed",
            ended_for("too_old", "failed"),
            {"record": IMAGE},
        ),
    ]
    return EndingCases(invalid, [valid(*case) for case in reasons[:-1]], [valid(*reasons[-1])])
