"""The run statement vector cases of the storage of a run's kept files and what the settings say to do when it is not
attested or no storage is connected, and of the scanner results rules of a run's accepted and refused records, for
``run_statement_vector_cases.py``. The image cases are of an image build, which is of no environment, so the build
policy sets its setting, and of an image deploy, which is in production."""

from __future__ import annotations

from collections.abc import Callable
from typing import Any

from run_statement_vector_builders import (
    DEPLOYED,
    IMAGE,
    OTHER_DIGEST,
    Case,
    Edit,
    differs,
    no_record_accepted,
    refused,
    sets,
)

from iltero_schemas.canonical import digest_of
from iltero_schemas.models.common.scanner_results_refusals import SCANNER_RESULTS_REFUSAL_PLACES
from iltero_schemas.statement.reasons import (
    KEPT_FILE_DIFFERS_FROM_THE_RECORD,
    KEPT_FILE_HOLDS_A_HIDDEN_VALUE,
    KEPT_FILE_MISSING_OR_UNREADABLE,
    PAYLOAD_NOT_A_RUN_STATEMENT,
    SERVER_COULD_NOT_CHECK_KEPT_FILES,
)
from iltero_schemas.vectors.vector_accepted_records import CONTRACT_VERSION
from iltero_schemas.vectors.vector_kept_file_storage import STORAGE_LATEST_CHECK_AT, STORAGE_LATEST_CHECK_ID
from iltero_schemas.vectors.vector_run_statement_cases import case_record
from iltero_schemas.vectors.vector_run_statements import POLICY_VERSION

IMAGE_BUILD = "image/tracked_run_build.json"
SCANNED_RECORD = "iac/tracked_run_scanned_with_the_served_mapping.json"
ENVIRONMENT_SETTING = {"source": "environment_policy", "policy_version": POLICY_VERSION}
BUILD_SETTING = {"source": "build_policy", "policy_version": POLICY_VERSION}
SERVER_DEFAULT = {"source": "server_default", "policy_version": None}
SETTING = "/settings/when_kept_file_storage_is_not_attested"
STORAGE = "/kept_file_storage"
CHECK = {"latest_check_id": STORAGE_LATEST_CHECK_ID, "latest_check_at": STORAGE_LATEST_CHECK_AT}
NO_CHECK: dict[str, Any] = {"latest_check_id": None, "latest_check_at": None}
ATTESTED = {"state": "attested", "problem": None, **CHECK}
NEVER_ATTESTED = {"state": "not_attested", "problem": "never_attested", **NO_CHECK}
NO_STORAGE = {"state": "no_storage", "problem": None, **NO_CHECK}
LATEST_CHECK_FAILED = {"state": "not_attested", "problem": "last_attestation_failed", **CHECK}
# What the model says of a setting whose source does not fit the run, and of a storage that names a wrong problem.
NOT_ATTESTED_OR_NONE = "is not attested or has no storage connected"
SOURCE_RULE = (
    f"the setting for a run whose kept file storage {NOT_ATTESTED_OR_NONE} is set by the server's default, by the "
    "build policy for a run of no environment, or by the environment's policy"
)
POLICY_RULE = (
    f"the setting for a run whose kept file storage {NOT_ATTESTED_OR_NONE} names its policy version exactly when a "
    "policy set it, not the server's default"
)
PRODUCTION_RULE = f"the server's default refuses a run in production whose kept file storage {NOT_ATTESTED_OR_NONE}"
NOT_PRODUCTION_RULE = (
    f"the server's default lets a run that is not in production open when its kept file storage {NOT_ATTESTED_OR_NONE}"
)
PROBLEM_RULE = "a run's kept file storage names its problem exactly when the storage is not attested"
CHECK_RULE = (
    "a run's kept file storage names its latest check exactly when the server checked a storage, though one that was "
    "switched off may name none"
)
CHECK_PAIR_RULE = "a run's kept file storage names its latest check and when it was made, or neither"
CHECK_TIME_RULE = "the server's latest check of a run's kept file storage was made no later than the run opened"
REFUSED_RULE = (
    f"the settings of a run statement refuse a run whose kept file storage {NOT_ATTESTED_OR_NONE}, so the kept file "
    "storage of a run that opened is attested"
)
SCANNER_RULE = (
    "a record of an external_image_scan run is never refused for its scanner results: the server checks no kept "
    "scanner files of its records"
)
STAGE_RULE = (
    "a record of an {activity} run is refused for its scanner results at the {stage} stage only: the server checks the "
    "kept files of that stage"
)
REASON_RULE = "a record of an {activity} run is never refused for the reason {reason}"
UPLOAD_RULE = "an upload the server refused before reading it is never refused for its scanner results"
COUNTED_RULE = (
    "a record of an {activity} run says the server counted its scanner results exactly when the run is an iac_change "
    "run: the server counts the scanner results of those records only"
)
SCANNER_REASON = "scanner_results_differ_from_the_server"
EXTERNAL_SCAN = "image/tracked_run_external_scan.json"
# Each image record and reason a server may refuse it for because of its kept files.
REFUSED_IMAGE_RECORDS = (
    (IMAGE_BUILD, KEPT_FILE_DIFFERS_FROM_THE_RECORD),
    (IMAGE_BUILD, KEPT_FILE_HOLDS_A_HIDDEN_VALUE),
    (IMAGE_BUILD, KEPT_FILE_MISSING_OR_UNREADABLE),
    (IMAGE, SERVER_COULD_NOT_CHECK_KEPT_FILES),
)


def _setting(value: str, source: dict[str, Any]) -> dict[str, Any]:
    return {SETTING: {"value": value, **source}}


def _says_scanner_results(value: str) -> Edit:
    """Every accepted record of the statement says the server's counting of its scanner results is ``value``."""

    def edit(predicate: dict[str, Any], _subjects: list[dict[str, Any]]) -> None:
        for unit in predicate["units"]:
            for stage in unit["stages"]:
                for accepted in stage["accepted_records"]:
                    accepted["scanner_results_counted"] = value

    return edit


def _refusal(stage: str, reason: str, unit: str | None) -> dict[str, Any]:
    return {
        "unit": unit,
        "stage": stage,
        "digest": OTHER_DIGEST,
        "reason": reason,
        "contract_version": CONTRACT_VERSION,
    }


def _refused_image_record(signed: Callable[..., dict[str, Any]], record: str, reason: str) -> Case:
    """The statement that lists the image record ``record`` as one the server refused for ``reason``, at the stage it
    refuses such a record for its kept files."""
    base = {"record": record}
    car = case_record(base)
    stage = SCANNER_RESULTS_REFUSAL_PLACES[car.change.activity][0]
    refusal = {**_refusal(stage, reason, car.unit), "digest": digest_of(car.model_dump(mode="json", by_alias=True))}

    def edit(predicate: dict[str, Any], subjects: list[dict[str, Any]]) -> None:
        no_record_accepted(predicate, subjects)
        predicate["gaps"]["refused_records"] = [refusal]

    return (
        f"statement_listing_the_{car.change.activity}_record_as_refused_for_{reason}",
        base,
        signed(edit, base),
        "development",
        differs("record_refused_by_the_server", listed_as="refused"),
    )


def iac_storage_cases(signed: Callable[..., dict[str, Any]]) -> tuple[list[Case], list[Case]]:
    """The invalid and the valid ``iac`` cases of these rules; ``signed`` signs an edit of a record's statement."""
    deployed = {"record": DEPLOYED}

    def not_a_statement(name: str, edit: Edit, rule: str) -> Case:
        return (
            name,
            deployed,
            signed(edit, deployed, checked=False),
            "development",
            refused(PAYLOAD_NOT_A_RUN_STATEMENT, rule),
        )

    def opened_with(name: str, setting: dict[str, Any], storage: dict[str, Any]) -> Case:
        edit = sets({**setting, STORAGE: storage})
        return name, deployed, signed(edit, deployed), "development", differs()

    run_opened = _setting("run_opened", ENVIRONMENT_SETTING)
    invalid: list[Case] = [
        not_a_statement(
            "statement_naming_a_build_policy_storage_setting_for_a_run_in_an_environment",
            sets(_setting("run_opened", BUILD_SETTING)),
            SOURCE_RULE,
        ),
        not_a_statement(
            "statement_of_a_run_in_production_opened_by_the_servers_default_without_refusing_storage_not_attested",
            sets(_setting("run_opened", SERVER_DEFAULT)),
            PRODUCTION_RULE,
        ),
        not_a_statement(
            "statement_refusing_a_scanned_record_at_a_stage_whose_kept_files_the_server_does_not_check_scanner_results",
            sets({"/gaps/refused_records": [_refusal("post_deploy", SCANNER_REASON, "root")]}),
            STAGE_RULE.format(activity="iac_change", stage="plan"),
        ),
        not_a_statement(
            "statement_of_an_iac_change_saying_the_server_does_not_count_its_scanner_results",
            _says_scanner_results("not_counted_for_this_activity"),
            COUNTED_RULE.format(activity="iac_change"),
        ),
    ]
    scanned = {"record": SCANNED_RECORD}
    valid: list[Case] = [
        (
            "statement_saying_the_server_counted_scanner_results_of_a_record_that_holds_none",
            deployed,
            signed(_says_scanner_results("counted"), deployed),
            "development",
            differs(),
        ),
        (
            "statement_saying_the_server_counted_no_scanner_results_of_a_scanned_record",
            scanned,
            signed(_says_scanner_results("no_scanner_results"), scanned),
            "development",
            differs(),
        ),
        opened_with("statement_of_a_run_whose_kept_file_storage_was_not_attested", run_opened, NEVER_ATTESTED),
        opened_with("statement_of_a_run_that_had_no_kept_file_storage", run_opened, NO_STORAGE),
        opened_with(
            "statement_of_a_run_opened_by_the_servers_default_with_its_storage_attested",
            _setting("run_refused", SERVER_DEFAULT),
            ATTESTED,
        ),
    ]
    return invalid, valid


def image_storage_cases(signed: Callable[..., dict[str, Any]]) -> tuple[list[Case], list[Case]]:
    """The invalid and the valid ``image`` cases of these rules; ``signed`` signs an edit of a record's statement."""
    build, deploy = {"record": IMAGE_BUILD}, {"record": IMAGE}

    def not_a_statement(name: str, edit: Edit, rule: str, base: dict[str, Any] = build) -> Case:
        return name, base, signed(edit, base, checked=False), "development", refused(PAYLOAD_NOT_A_RUN_STATEMENT, rule)

    image_setting = _setting("run_opened", BUILD_SETTING)
    invalid: list[Case] = [
        not_a_statement(
            "statement_of_a_refused_setting_beside_a_storage_not_attested",
            sets({**_setting("run_refused", BUILD_SETTING), STORAGE: NEVER_ATTESTED}),
            REFUSED_RULE,
        ),
        not_a_statement(
            "statement_of_a_refused_setting_beside_no_storage",
            sets({**_setting("run_refused", BUILD_SETTING), STORAGE: NO_STORAGE}),
            REFUSED_RULE,
        ),
        not_a_statement(
            "statement_naming_a_storage_problem_beside_an_attested_storage",
            sets({STORAGE: {**ATTESTED, "problem": "never_attested"}}),
            PROBLEM_RULE,
        ),
        not_a_statement(
            "statement_naming_no_problem_beside_a_storage_not_attested",
            sets({**image_setting, STORAGE: {**NEVER_ATTESTED, "problem": None}}),
            PROBLEM_RULE,
        ),
        not_a_statement(
            "statement_naming_a_storage_problem_beside_no_storage",
            sets({**image_setting, STORAGE: {**NO_STORAGE, "problem": "never_attested"}}),
            PROBLEM_RULE,
        ),
        not_a_statement(
            "statement_naming_a_storage_problem_nobody_defined",
            sets({**image_setting, STORAGE: {**NEVER_ATTESTED, "problem": "unreachable"}}),
            "Input should be 'storage_switched_off', 'never_attested', 'last_attestation_failed', "
            "'last_attestation_too_old', 'checked_with_older_checks' or 'lock_period_too_short'",
        ),
        not_a_statement(
            "statement_of_an_attested_storage_naming_no_check",
            sets({STORAGE: {**ATTESTED, **NO_CHECK}}),
            CHECK_RULE,
        ),
        not_a_statement(
            "statement_of_an_attested_storage_naming_a_check_without_its_time",
            sets({STORAGE: {**ATTESTED, "latest_check_at": None}}),
            CHECK_PAIR_RULE,
        ),
        not_a_statement(
            "statement_of_a_storage_never_attested_naming_a_check",
            sets({**image_setting, STORAGE: {**NEVER_ATTESTED, **CHECK}}),
            CHECK_RULE,
        ),
        not_a_statement(
            "statement_of_a_storage_checked_after_the_run_opened",
            sets({STORAGE: {**ATTESTED, "latest_check_at": "2999-01-01T00:00:00.000Z"}}),
            CHECK_TIME_RULE,
        ),
        not_a_statement(
            "statement_of_no_storage_naming_a_check",
            sets({**image_setting, STORAGE: {**NO_STORAGE, **CHECK}}),
            CHECK_RULE,
        ),
        not_a_statement(
            "statement_naming_a_policy_version_beside_the_servers_default_storage_setting",
            sets(_setting("run_refused", {"source": "server_default", "policy_version": POLICY_VERSION})),
            POLICY_RULE,
        ),
        not_a_statement(
            "statement_naming_an_environment_policy_storage_setting_without_its_version",
            sets(_setting("run_refused", {"source": "environment_policy", "policy_version": None})),
            POLICY_RULE,
        ),
        not_a_statement(
            "statement_naming_an_environment_policy_storage_setting_for_a_build",
            sets(_setting("run_opened", ENVIRONMENT_SETTING)),
            SOURCE_RULE,
        ),
        not_a_statement(
            "statement_of_a_build_opened_by_the_servers_default_refusing_storage_not_attested",
            sets(_setting("run_refused", SERVER_DEFAULT)),
            NOT_PRODUCTION_RULE,
        ),
        not_a_statement(
            "statement_of_an_image_deploy_in_production_opened_by_the_servers_default_without_refusing_storage",
            sets(_setting("run_opened", SERVER_DEFAULT)),
            PRODUCTION_RULE,
            deploy,
        ),
        *(
            not_a_statement(
                f"statement_refusing_{record}",
                sets({"/gaps/refused_records": [_refusal(stage, reason, None)]}),
                rule,
                base,
            )
            for record, stage, reason, rule, base in (
                (
                    "a_builds_record_for_scanner_results_that_differ",
                    "plan",
                    SCANNER_REASON,
                    REASON_RULE.format(activity="image_build", reason=SCANNER_REASON),
                    build,
                ),
                (
                    "a_builds_record_for_a_check_of_its_kept_files_that_failed",
                    "plan",
                    SERVER_COULD_NOT_CHECK_KEPT_FILES,
                    REASON_RULE.format(activity="image_build", reason=SERVER_COULD_NOT_CHECK_KEPT_FILES),
                    build,
                ),
                (
                    "a_deploys_record_for_a_missing_kept_file",
                    "pre_deploy",
                    KEPT_FILE_MISSING_OR_UNREADABLE,
                    REASON_RULE.format(activity="image_deploy", reason=KEPT_FILE_MISSING_OR_UNREADABLE),
                    deploy,
                ),
                (
                    "a_deploys_record_for_its_kept_files_after_the_deployment",
                    "post_deploy",
                    SERVER_COULD_NOT_CHECK_KEPT_FILES,
                    STAGE_RULE.format(activity="image_deploy", stage="pre_deploy"),
                    deploy,
                ),
                (
                    "an_external_scans_record_for_its_kept_files",
                    "plan",
                    KEPT_FILE_MISSING_OR_UNREADABLE,
                    SCANNER_RULE,
                    {"record": EXTERNAL_SCAN},
                ),
            )
        ),
        not_a_statement(
            "statement_refusing_an_upload_before_reading_it_for_its_scanner_results",
            sets(
                {
                    "/gaps/refused_uploads": [
                        {k: v for k, v in _refusal("plan", SCANNER_REASON, None).items() if k != "contract_version"}
                    ]
                }
            ),
            UPLOAD_RULE,
        ),
        not_a_statement(
            "statement_of_a_build_saying_the_server_counted_its_scanner_results",
            _says_scanner_results("counted"),
            COUNTED_RULE.format(activity="image_build"),
        ),
        not_a_statement(
            "statement_of_a_build_saying_its_record_holds_no_scanner_results",
            _says_scanner_results("no_scanner_results"),
            COUNTED_RULE.format(activity="image_build"),
        ),
        *(_refused_image_record(signed, record, reason) for record, reason in REFUSED_IMAGE_RECORDS),
    ]
    switched_off = {"state": "not_attested", "problem": "storage_switched_off"}
    valid: list[Case] = [
        (
            "statement_of_a_build_whose_kept_file_storage_was_switched_off_before_it_was_checked",
            build,
            signed(sets({**image_setting, STORAGE: {**switched_off, **NO_CHECK}}), build),
            "development",
            differs(),
        ),
        (
            "statement_of_a_build_whose_kept_file_storage_was_not_attested",
            build,
            signed(sets({STORAGE: LATEST_CHECK_FAILED}), build),
            "development",
            differs(),
        ),
        (
            "statement_of_a_build_opened_by_the_servers_default_without_refusing_storage_not_attested",
            build,
            signed(sets(_setting("run_opened", SERVER_DEFAULT)), build),
            "development",
            differs(),
        ),
    ]
    return invalid, valid
