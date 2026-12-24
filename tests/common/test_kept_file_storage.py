"""The storage of a run's kept files: its state, problem and latest check, the setting that says what to do when it is
not attested or no storage is connected, and how a report and the population table show it."""

from __future__ import annotations

import copy
import csv
import io
from collections.abc import Callable
from typing import Any, get_args

import pytest
from pydantic import ValidationError

from iltero_schemas.display import DISPLAY_WORDS
from iltero_schemas.models.common.kept_file_storage import (
    KEPT_FILE_STORAGE_PROBLEM_ORDER,
    KeptFileStorage,
    KeptFileStorageProblem,
    KeptFileStorageSetting,
    first_kept_file_storage_problem,
)
from iltero_schemas.models.common.run_statement import RunStatement
from iltero_schemas.vectors.vector_reports import vector_report
from tests.conftest import VECTORS
from tests.server_runs import verify_es256
from tests.statements import DEPLOYED, IMAGE_DEPLOY, statement_document, statement_parts

Edit = Callable[[dict[str, Any]], None]
POPULATION = VECTORS / "audit_package_population_tables"
NOT_ATTESTED_CASE = "iac/statement_of_a_run_whose_kept_file_storage_was_not_attested"
NO_STORAGE_CASE = "iac/statement_of_a_run_that_had_no_kept_file_storage"
IMAGE_BUILD = "image/tracked_run_build.json"
SETTING = "when_kept_file_storage_is_not_attested"
CHECK = {"latest_check_id": "storage-attestation-7", "latest_check_at": "2026-01-02T03:04:05.000Z"}
NO_CHECK: dict[str, Any] = {"latest_check_id": None, "latest_check_at": None}
ATTESTED = {"state": "attested", "problem": None, **CHECK}
NEVER_ATTESTED = {"state": "not_attested", "problem": "never_attested", **NO_CHECK}
NO_STORAGE = {"state": "no_storage", "problem": None, **NO_CHECK}


def _read(edit: Edit, name: str = DEPLOYED) -> RunStatement:
    subjects, predicate = statement_parts(name)
    predicate = copy.deepcopy(predicate)
    edit(predicate)
    return RunStatement.model_validate(statement_document(subjects, predicate))


def _refused(edit: Edit, message: str, name: str = DEPLOYED) -> None:
    with pytest.raises(ValidationError, match=message):
        _read(edit, name)


def _opened_with(storage: dict[str, Any], value: str = "run_opened") -> Edit:
    def edit(predicate: dict[str, Any]) -> None:
        predicate["kept_file_storage"] = storage
        predicate["settings"][SETTING]["value"] = value

    return edit


@pytest.mark.parametrize(
    "storage",
    [ATTESTED, NO_STORAGE, NEVER_ATTESTED, {"state": "not_attested", "problem": "lock_period_too_short", **CHECK}],
)
def test_a_storage_names_its_problem_exactly_when_it_is_not_attested(storage: dict[str, Any]) -> None:
    assert KeptFileStorage.model_validate(storage).state == storage["state"]


@pytest.mark.parametrize(
    "storage",
    [
        {**ATTESTED, "problem": "never_attested"},
        {**NO_STORAGE, "problem": "never_attested"},
        {**NEVER_ATTESTED, "problem": None},
    ],
)
def test_a_storage_naming_a_problem_beside_a_state_that_has_none_is_refused(storage: dict[str, Any]) -> None:
    with pytest.raises(ValidationError, match="names its problem exactly when the storage is not attested"):
        KeptFileStorage.model_validate(storage)


@pytest.mark.parametrize(
    ("storage", "message"),
    [
        ({**ATTESTED, **NO_CHECK}, "exactly when the server checked a storage"),
        ({**ATTESTED, "latest_check_at": None}, "or neither"),
        ({**ATTESTED, "latest_check_id": None}, "or neither"),
        ({**NEVER_ATTESTED, **CHECK}, "exactly when the server checked a storage"),
        ({**NO_STORAGE, **CHECK}, "exactly when the server checked a storage"),
        (
            {"state": "not_attested", "problem": "last_attestation_failed", **NO_CHECK},
            "exactly when the server checked",
        ),
    ],
)
def test_a_storage_names_its_latest_check_and_its_time_exactly_when_the_server_checked_a_storage(
    storage: dict[str, Any], message: str
) -> None:
    with pytest.raises(ValidationError, match=message):
        KeptFileStorage.model_validate(storage)


@pytest.mark.parametrize("check", [CHECK, NO_CHECK])
def test_a_storage_switched_off_names_its_latest_check_only_when_the_server_checked_it(check: dict[str, Any]) -> None:
    storage = KeptFileStorage.model_validate({"state": "not_attested", "problem": "storage_switched_off", **check})
    assert storage.latest_check_id == check["latest_check_id"]


def test_when_several_problems_apply_the_storage_is_given_the_first_of_the_order() -> None:
    assert set(KEPT_FILE_STORAGE_PROBLEM_ORDER) == set(get_args(KeptFileStorageProblem))
    assert first_kept_file_storage_problem(set(KEPT_FILE_STORAGE_PROBLEM_ORDER)) == "storage_switched_off"
    assert first_kept_file_storage_problem({"last_attestation_too_old", "lock_period_too_short"}) == (
        "lock_period_too_short"
    )
    assert first_kept_file_storage_problem({"checked_with_older_checks", "last_attestation_too_old"}) == (
        "checked_with_older_checks"
    )


def test_a_name_that_is_no_problem_or_no_problem_at_all_is_refused() -> None:
    with pytest.raises(ValueError, match="unreachable is not a problem a storage that is not attested is given"):
        first_kept_file_storage_problem({"unreachable"})
    with pytest.raises(ValueError, match="no problem applies to the storage, so it is not given one"):
        first_kept_file_storage_problem(set())


def test_a_latest_check_made_after_the_run_opened_is_refused() -> None:
    def edit(predicate: dict[str, Any]) -> None:
        predicate["kept_file_storage"] = {**ATTESTED, "latest_check_at": "2999-01-01T00:00:00.000Z"}

    _refused(edit, "latest check of a run's kept file storage was made no later than the run opened")


def test_a_problem_nobody_defined_is_refused() -> None:
    with pytest.raises(ValidationError, match="storage_switched_off"):
        KeptFileStorage.model_validate({**NEVER_ATTESTED, "problem": "unreachable"})


def test_the_setting_names_its_policy_version_exactly_when_a_policy_set_it() -> None:
    KeptFileStorageSetting.model_validate({"value": "run_refused", "source": "server_default", "policy_version": None})
    for source, version in (("server_default", "v1"), ("environment_policy", None), ("build_policy", None)):
        with pytest.raises(ValidationError, match="names its policy version exactly when a policy set it"):
            KeptFileStorageSetting.model_validate({"value": "run_refused", "source": source, "policy_version": version})


def test_a_run_whose_storage_was_not_attested_opens_when_its_setting_does_not_refuse() -> None:
    assert _read(_opened_with(NEVER_ATTESTED)).predicate.kept_file_storage.problem == "never_attested"
    assert _read(_opened_with(NO_STORAGE)).predicate.kept_file_storage.state == "no_storage"


@pytest.mark.parametrize("storage", [NEVER_ATTESTED, NO_STORAGE])
def test_a_statement_whose_setting_refuses_a_run_names_an_attested_storage(storage: dict[str, Any]) -> None:
    _refused(
        _opened_with(storage, "run_refused"), "refuse a run whose kept file storage is not attested or has no storage"
    )


def test_the_build_policy_sets_the_setting_of_a_run_of_no_environment_only() -> None:
    message = "set by the server's default, by the build policy for a run of no environment, or by the environment"
    _refused(lambda p: p["settings"][SETTING].update(source="build_policy"), message)
    _refused(lambda p: p["settings"][SETTING].update(source="environment_policy"), message, IMAGE_BUILD)
    assert _read(lambda _p: None, IMAGE_BUILD).predicate.settings.when_kept_file_storage_is_not_attested.source == (
        "build_policy"
    )


def _server_default(value: str) -> Edit:
    def edit(predicate: dict[str, Any]) -> None:
        predicate["settings"][SETTING] = {"value": value, "source": "server_default", "policy_version": None}

    return edit


def test_the_servers_default_refuses_a_run_in_production_and_lets_any_other_run_open() -> None:
    assert _read(_server_default("run_refused")).predicate.run.production is True
    _refused(_server_default("run_opened"), "default refuses a run in production")
    _refused(_server_default("run_refused"), "default lets a run that is not in production open", IMAGE_BUILD)
    assert _read(_server_default("run_opened"), IMAGE_BUILD).predicate.run.environment is None


def test_a_report_gives_the_kept_file_storage_and_its_setting_of_the_run() -> None:
    report = vector_report(
        "iac",
        {"every_accepted_record_required": False, "record": {"run_statement_case": NOT_ATTESTED_CASE}},
        verify_es256,
    )
    found = report.run_statement
    assert found is not None and found.run is not None
    assert (found.run.kept_file_storage.state, found.run.kept_file_storage.problem) == (
        "not_attested",
        "never_attested",
    )
    assert found.run.when_kept_file_storage_is_not_attested.value == "run_opened"


def test_a_report_of_a_run_with_no_kept_file_storage_says_so() -> None:
    report = vector_report(
        "iac",
        {"every_accepted_record_required": False, "record": {"run_statement_case": NO_STORAGE_CASE}},
        verify_es256,
    )
    found = report.run_statement
    assert found is not None and found.run is not None
    assert (found.run.kept_file_storage.state, found.run.kept_file_storage.latest_check_id) == ("no_storage", None)


def test_a_report_of_a_run_with_attested_storage_names_its_latest_check() -> None:
    report = vector_report(
        "iac",
        {
            "every_accepted_record_required": False,
            "record": {"vector": "iac/tracked_run_deployed.json"},
            "run_statement": {"vector": "iac/tracked_run_deployed.json"},
        },
        verify_es256,
    )
    found = report.run_statement
    assert found is not None and found.run is not None
    assert found.run.kept_file_storage.state == "attested"
    assert found.run.kept_file_storage.latest_check_id == CHECK["latest_check_id"]


def test_the_vector_statements_of_an_image_deploy_are_held_to_the_environments_policy() -> None:
    setting = _read(lambda _p: None, IMAGE_DEPLOY).predicate.settings.when_kept_file_storage_is_not_attested
    assert (setting.value, setting.source) == ("run_refused", "environment_policy")


@pytest.mark.parametrize(
    ("case", "state", "problem", "value"),
    [
        ("a_run_whose_kept_file_storage_was_not_attested", "not_attested", "never_attested", "run_opened"),
        ("a_run_that_had_no_kept_file_storage", "no_storage", "", "run_opened"),
        ("a_deployed_run", "attested", "", "run_refused"),
    ],
)
def test_a_population_row_names_the_state_of_the_runs_kept_file_storage_and_its_setting(
    case: str, state: str, problem: str, value: str
) -> None:
    rows = list(csv.DictReader(io.StringIO((POPULATION / f"{case}.csv").read_text(encoding="utf-8"))))
    assert rows and {
        (
            row["kept_file_storage_when_opened"],
            row["kept_file_storage_problem_when_opened"],
            row["when_kept_file_storage_is_not_attested"],
        )
        for row in rows
    } == {(state, problem, value)}
    assert {row["when_kept_file_storage_is_not_attested_source"] for row in rows} == {"environment_policy"}


def test_every_problem_has_a_sentence_saying_what_the_server_could_not_show() -> None:
    words = DISPLAY_WORDS.notes.kept_file_storage_not_attested
    assert set(words.not_attested) == set(get_args(KeptFileStorageProblem))
    for entry in (words.no_storage, *words.not_attested.values()):
        assert "A copy you obtain can still be checked against the digest its record names." in entry.text
        assert "word alone" not in entry.text
    for entry in words.not_attested.values():
        assert entry.text.startswith(
            "Iltero cannot show that the storage for this run's kept files keeps files where they cannot be deleted"
        )
    assert words.no_storage.text.startswith("The organization had connected no storage for this run's kept files")
