"""How a record of a runtime check differs from the statement it is read with: the applied identities documents, the
cloud accounts and the unresolved resources document (``statement.runtime_differences``)."""

from __future__ import annotations

from datetime import UTC, datetime

from iltero_schemas.change_types.iac.runtime_check import IacRuntimeCheck
from iltero_schemas.display import DISPLAY_WORDS
from iltero_schemas.display.words import result_sentence
from iltero_schemas.models.common.car import CAR
from iltero_schemas.models.common.fields import NANOSECONDS_PER_SECOND, nanoseconds_between
from iltero_schemas.models.providers.aws import AwsAccounts, AwsAccountsRead
from iltero_schemas.statement.runtime_differences import RUNTIME_SCAN_ALLOWANCE_SECONDS
from iltero_schemas.vectors.vector_reports import vector_report
from tests.conftest import ACCOUNT, REGION
from tests.server_runs import verify_es256
from tests.statements import differences_of, record_of, sets_in_predicate

RUNTIME = "iac/tracked_run_runtime_check.json"
EMPTY = "iac/tracked_run_runtime_check_empty_reading.json"
TIME_CODES = {"reading_made_too_long_before_the_token", "reading_made_after_the_run_ended"}
OTHER_ACCOUNT = "9999" + "8888" + "7777"
SETTINGS: list[str | int] = ["settings", "expected_cloud_accounts"]


def _covering(*accounts: str) -> CAR:
    """The record vector of a runtime check whose reading covered ``accounts``."""
    car, _ = record_of(RUNTIME)
    assert isinstance(car.change, IacRuntimeCheck)
    covers = [AwsAccountsRead(provider="aws", accounts=sorted(accounts), regions=[REGION])]
    return car.model_copy(update={"change": car.change.model_copy(update={"reading_covers": covers})})


def _expecting(*accounts: str) -> list[dict[str, object]]:
    return [AwsAccounts(provider="aws", accounts=sorted(accounts)).model_dump(mode="json")]


def test_a_record_the_statement_signs_for_differs_in_nothing() -> None:
    assert differences_of(lambda _s, _p: None, RUNTIME) == []


# Changing the record changes its digest, so the statement also lists another record: only the account rule is read.
def _account_differences(expected: list[dict[str, object]], *read: str) -> list[str]:
    found = differences_of(sets_in_predicate(SETTINGS, expected), RUNTIME, _covering(*read))
    return [code for code in found if code == "another_cloud_account"]


def test_a_reading_of_an_account_the_environment_expects_differs_in_nothing() -> None:
    assert _account_differences(_expecting(ACCOUNT), ACCOUNT) == []


def test_a_reading_of_an_account_the_environment_does_not_expect_differs() -> None:
    assert _account_differences(_expecting(ACCOUNT), ACCOUNT, OTHER_ACCOUNT) == ["another_cloud_account"]


def test_a_reading_of_an_account_when_the_settings_expect_none_differs() -> None:
    assert _account_differences([], ACCOUNT) == ["another_cloud_account"]


def test_a_reading_that_covers_no_account_differs_from_no_expected_account_in_nothing() -> None:
    assert differences_of(sets_in_predicate(SETTINGS, _expecting(ACCOUNT)), RUNTIME) == []


def test_a_record_resolved_against_other_bindings_than_the_statement_signs_differs() -> None:
    edit = sets_in_predicate(["settings", "applied_identities", 0, "bound_at"], "2026-11-25T23:51:00.000Z")
    assert differences_of(edit, RUNTIME) == ["another_applied_identities"]


def test_a_record_resolved_against_a_document_the_statement_does_not_serve_differs() -> None:
    assert differences_of(sets_in_predicate(["settings", "applied_identities"], []), RUNTIME) == [
        "another_applied_identities"
    ]


def test_a_record_that_keeps_another_unresolved_resources_document_than_the_statement_signs_differs() -> None:
    other = "sha256:" + "9" * 64
    assert differences_of(sets_in_predicate(["unresolved_resources_digest"], other), RUNTIME) == [
        "another_unresolved_resources"
    ]


def test_a_record_of_another_activity_never_differs_by_a_runtime_rule() -> None:
    codes = differences_of(lambda _s, _p: None)
    assert not {"another_applied_identities", "another_cloud_account", "another_unresolved_resources"} & set(codes)


# The record vector's statement signs the token of its runtime stage at 21:00:00 and ends the run at 21:10:00.
TOKEN_ISSUED = "2026-12-04T21:00:00Z"  # noqa: S105
RUN_ENDED = "2026-12-04T21:10:00.000Z"


def _read_at(seconds_from: int, moment: str) -> CAR:
    """The record vector of a runtime check whose reading was made ``seconds_from`` seconds after ``moment``."""
    car, _ = record_of(RUNTIME)
    assert isinstance(car.change, IacRuntimeCheck)
    start = nanoseconds_between("1970-01-01T00:00:00Z", moment) // NANOSECONDS_PER_SECOND
    read = start + seconds_from
    stamp = f"{datetime.fromtimestamp(read, UTC):%Y-%m-%dT%H:%M:%S}.000Z"
    return car.model_copy(update={"change": car.change.model_copy(update={"read_at": stamp})})


def _time_differences(car: CAR, name: str = RUNTIME) -> set[str]:
    return TIME_CODES & set(differences_of(lambda _s, _p: None, name, car))


def test_a_reading_made_exactly_the_allowance_before_the_token_holds() -> None:
    assert _time_differences(_read_at(-RUNTIME_SCAN_ALLOWANCE_SECONDS, TOKEN_ISSUED)) == set()


def test_a_reading_made_one_second_more_than_the_allowance_before_the_token_differs() -> None:
    car = _read_at(-RUNTIME_SCAN_ALLOWANCE_SECONDS - 1, TOKEN_ISSUED)
    assert _time_differences(car) == {"reading_made_too_long_before_the_token"}


def test_a_reading_made_300_seconds_after_the_run_ended_holds() -> None:
    assert _time_differences(_read_at(300, RUN_ENDED)) == set()


def test_a_reading_made_301_seconds_after_the_run_ended_differs() -> None:
    assert _time_differences(_read_at(301, RUN_ENDED)) == {"reading_made_after_the_run_ended"}


def test_an_empty_reading_is_never_compared_with_the_window() -> None:
    assert differences_of(lambda _s, _p: None, EMPTY) == []


def test_an_empty_reading_names_no_time_so_a_late_token_gives_no_window_difference() -> None:
    late_token = sets_in_predicate(["units", 0, "stages", 0, "token_issued_at"], "2026-12-05T04:10:00Z")
    assert TIME_CODES.isdisjoint(differences_of(late_token, EMPTY))


def test_a_unit_with_no_signed_runtime_stage_is_not_compared() -> None:
    car = _read_at(-RUNTIME_SCAN_ALLOWANCE_SECONDS - 1, TOKEN_ISSUED).model_copy(update={"unit": "another-unit"})
    assert TIME_CODES.isdisjoint(differences_of(lambda _s, _p: None, RUNTIME, car))


DRIFT = "iac/tracked_run_runtime_check_with_a_drift_check.json"
DRIFT_CODES = {"drift_reading_made_too_long_before_the_token", "drift_reading_made_after_the_run_ended"}


def _drift_read_at(*, first: int | None = None, second: int | None = None) -> CAR:
    """The record vector of a runtime check with a drift check whose first reading was made ``first`` seconds after the
    token was issued and whose second ``second`` seconds after the run ended; a reading left out keeps its time."""
    car, _ = record_of(DRIFT)
    assert isinstance(car.change, IacRuntimeCheck) and car.change.drift_check is not None
    changes: dict[str, str] = {}
    for moment, seconds, name in ((TOKEN_ISSUED, first, "first_reading_at"), (RUN_ENDED, second, "second_reading_at")):
        if seconds is not None:
            start = nanoseconds_between("1970-01-01T00:00:00Z", moment) // NANOSECONDS_PER_SECOND
            changes[name] = f"{datetime.fromtimestamp(start + seconds, UTC):%Y-%m-%dT%H:%M:%S}.000Z"
    check = car.change.drift_check.model_copy(update=changes)
    return car.model_copy(update={"change": car.change.model_copy(update={"drift_check": check})})


def _drift_differences(car: CAR, name: str = DRIFT) -> set[str]:
    return DRIFT_CODES & set(differences_of(lambda _s, _p: None, name, car))


def test_a_first_drift_reading_exactly_the_allowance_before_the_token_holds() -> None:
    assert _drift_differences(_drift_read_at(first=-RUNTIME_SCAN_ALLOWANCE_SECONDS)) == set()


def test_a_first_drift_reading_one_second_more_than_the_allowance_before_the_token_differs() -> None:
    car = _drift_read_at(first=-RUNTIME_SCAN_ALLOWANCE_SECONDS - 1)
    assert _drift_differences(car) == {"drift_reading_made_too_long_before_the_token"}


def test_a_second_drift_reading_300_seconds_after_the_run_ended_holds() -> None:
    assert _drift_differences(_drift_read_at(second=300)) == set()


def test_a_second_drift_reading_301_seconds_after_the_run_ended_differs() -> None:
    assert _drift_differences(_drift_read_at(second=301)) == {"drift_reading_made_after_the_run_ended"}


def test_a_late_drift_reading_fails_check_after_deployment_not_scanner_reports() -> None:
    late = "iac/statement_of_a_runtime_check_that_ended_before_its_drift_check_was_read_again"
    properties = vector_report(
        "iac", {"every_accepted_record_required": False, "record": {"run_statement_case": late}}, verify_es256
    ).properties
    assert (properties.check_after_deployment.state, properties.check_after_deployment.reason) == (
        "failed",
        "drift_reading_made_after_the_run_ended",
    )
    held = {"every_accepted_record_required": False, "record": {"vector": DRIFT}, "run_statement": {"vector": DRIFT}}
    assert properties.scanner_reports == vector_report("iac", held, verify_es256).properties.scanner_reports


def test_the_hours_the_words_name_are_the_runtime_scan_allowance() -> None:
    hours = f"{RUNTIME_SCAN_ALLOWANCE_SECONDS // 3600} hours"
    for name, reason in (
        ("scanner_reports", "reading_made_too_long_before_the_token"),
        ("check_after_deployment", "drift_reading_made_too_long_before_the_token"),
    ):
        assert hours in result_sentence(DISPLAY_WORDS, name, "failed", reason).text


def test_an_empty_reading_with_a_timely_drift_check_holds() -> None:
    drifted, _ = record_of(DRIFT)
    car, _ = record_of(EMPTY)
    assert isinstance(car.change, IacRuntimeCheck) and isinstance(drifted.change, IacRuntimeCheck)
    timely = car.model_copy(
        update={"change": car.change.model_copy(update={"drift_check": drifted.change.drift_check})}
    )
    assert _drift_differences(timely, EMPTY) == set()
    late = _drift_read_at(second=301).change
    assert isinstance(late, IacRuntimeCheck)
    assert _drift_differences(
        car.model_copy(update={"change": car.change.model_copy(update={"drift_check": late.drift_check})}), EMPTY
    ) == {"drift_reading_made_after_the_run_ended"}
