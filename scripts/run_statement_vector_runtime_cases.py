"""The run statement vector cases of a runtime check, a run that reads what is deployed in one environment, for
``run_statement_vector_cases.py``: the statements the model refuses, and what comparing a record with its statement
gives."""

from __future__ import annotations

from collections.abc import Callable
from typing import Any

from run_statement_vector_builders import Case, differs, refused, sets

RUNTIME = "iac/tracked_run_runtime_check.json"
CHANGE = "iac/tracked_run_deployed.json"
OTHER_DIGEST = "sha256:" + "9" * 64
NO_ACCOUNTS = {"provider": "aws", "accounts": []}
# An account no vector reading covered, built from parts so this file holds no 12-digit number.
ANOTHER_ACCOUNT = "9999" + "8888" + "7777"
NO_CLOUD_SETTINGS = (
    "the settings of a run statement of an iac_change run name no expected cloud accounts, no applied identities "
    "documents, no record that decided the current units and no units that are no longer current: the run reads no "
    "cloud"
)
# The pipeline definition the record's environment allows, and one it does not.
ALLOWED_BY_REFERENCE = {
    "repository": "example/payments",
    "path": ".github/workflows/deploy.yml",
    "ref": "refs/heads/main",
    "commit": None,
}


def _a_unit_twice(predicate: dict[str, Any], _subjects: list[dict[str, Any]]) -> None:
    """Name the applied identities document of the record's unit a second time."""
    entries = predicate["settings"]["applied_identities"]
    entries.append(dict(entries[0]))


def _without_the_second_unit(predicate: dict[str, Any], _subjects: list[dict[str, Any]]) -> None:
    """Leave the second unit, which holds only an applied identities document, out of the run."""
    left_out = predicate["run"]["units"].pop()
    predicate["units"].pop()
    never = predicate["gaps"]["stages_never_accepted"]
    predicate["gaps"]["stages_never_accepted"] = [gap for gap in never if gap["unit"] != left_out]


def _a_units_file_decided_the_current_units(predicate: dict[str, Any], subjects: list[dict[str, Any]]) -> None:
    """Name the record whose units file decided the current units, a unit no longer current, and a current unit with no
    applied identities document and no stage, listed as never accepted."""
    sets(
        {
            "/settings/current_units_record_digest": OTHER_DIGEST,
            "/settings/units_no_longer_current": ["retired"],
        }
    )(predicate, subjects)
    predicate["run"]["units"].append("reporting")
    predicate["units"].append(
        {"unit": "reporting", "stages": [], "accepted_build": None, "accepted_external_image": None}
    )
    predicate["gaps"]["stages_never_accepted"].append({"stage": "runtime", "unit": "reporting"})


def _with_a_drift_check(signed: Callable[..., dict[str, Any]]) -> list[Case]:
    """The valid cases of the runtime checks that carry a drift check."""
    names = {
        "statement_of_a_runtime_check_with_a_drift_check": "tracked_run_runtime_check_with_a_drift_check",
        "statement_of_a_runtime_check_with_a_drift_check_of_a_state_that_moved": (
            "tracked_run_runtime_check_drift_state_moved"
        ),
        "statement_of_a_runtime_check_with_a_drift_check_of_a_resource_deleted_outside_terraform": (
            "tracked_run_runtime_check_drift_on_a_resource_deleted_outside_terraform"
        ),
        "statement_of_a_runtime_check_with_a_drift_check_of_a_withheld_address": (
            "tracked_run_runtime_check_drift_on_a_withheld_address"
        ),
    }
    cases: list[Case] = []
    for name, record_name in names.items():
        record = {"record": f"iac/{record_name}.json"}
        cases.append((name, record, signed(sets({}), record), "development", differs()))
    return cases


def runtime_cases(signed: Callable[..., dict[str, Any]]) -> tuple[list[Case], list[Case]]:
    """The invalid and the valid cases for a runtime check; ``signed`` signs an edit of a record's statement."""
    runtime = {"record": RUNTIME}
    drift = {"record": "iac/tracked_run_runtime_check_with_a_drift_check.json"}

    def not_a_statement(name: str, edit: dict[str, Any], rule: str, record: dict[str, Any] = runtime) -> Case:
        return (
            name,
            record,
            signed(sets(edit), record, checked=False),
            "development",
            refused("payload_not_a_run_statement", rule),
        )

    invalid: list[Case] = [
        not_a_statement(
            "statement_of_a_runtime_check_naming_no_environment",
            {"/run/environment": None, "/run/production": None},
            "a run names an environment exactly when its activity changes or reads one",
        ),
        not_a_statement(
            "statement_of_a_runtime_check_naming_a_scanned_image",
            {"/settings/scanned_image": {"repository": "127.0.0.1:5000/acme/another-image", "digest": OTHER_DIGEST}},
            "the settings of a run statement of an iac_runtime_check run name no scanned image: the run scans no image",
        ),
        not_a_statement(
            "statement_of_a_runtime_check_admitted_by_a_protected_tag_through_an_entry_the_run_does_not_allow",
            {
                "/units/0/stages/0/ci_job/job_definition/ref": "refs/tags/v1.2.0",
                "/units/0/stages/0/ci_job/job_definition_admitted_by_protected_tag": {
                    **ALLOWED_BY_REFERENCE,
                    "ref": "refs/heads/release",
                },
            },
            "a stage's CI job is admitted by a protected tag only by an entry of the run's allowed pipeline "
            "definitions",
        ),
        not_a_statement(
            "statement_of_a_runtime_check_expecting_the_plan_stage",
            {
                "/settings/expected_stages": ["plan"],
                "/settings/required_assertion_digests": {"plan": OTHER_DIGEST},
            },
            "the settings of a run statement of an iac_runtime_check run expect only its stages",
        ),
        not_a_statement(
            "statement_of_a_change_expecting_the_runtime_stage",
            {
                "/settings/expected_stages": ["plan", "pre_deploy", "post_deploy", "post_verify", "runtime"],
                "/settings/required_assertion_digests/runtime": "sha256:" + "0" * 64,
            },
            "the settings of a run statement of an iac_change run expect only its stages",
            {"record": CHANGE},
        ),
        (
            "statement_of_a_runtime_check_allowing_other_pipeline_definitions_than_the_records_environment",
            runtime,
            signed(
                sets(
                    {
                        "/settings/allowed_pipeline_definitions": [
                            {**ALLOWED_BY_REFERENCE, "ref": None, "commit": "a1b2c3d000000000000000000000000000000000"}
                        ]
                    }
                ),
                runtime,
            ),
            "development",
            differs("allowed_pipeline_definitions_differ"),
        ),
        (
            "statement_of_a_runtime_check_of_another_environment_than_the_record_names",
            runtime,
            signed(sets({"/run/environment": "production"}), runtime),
            "development",
            differs("another_environment"),
        ),
        (
            "statement_of_a_runtime_check_naming_another_production_flag_than_the_record",
            runtime,
            signed(sets({"/run/production": True}), runtime),
            "development",
            differs("another_production_flag"),
        ),
        not_a_statement(
            "statement_of_a_change_naming_expected_cloud_accounts",
            {"/settings/expected_cloud_accounts": [NO_ACCOUNTS]},
            NO_CLOUD_SETTINGS,
            {"record": CHANGE},
        ),
        not_a_statement(
            "statement_of_a_change_naming_the_record_that_decided_the_current_units",
            {"/settings/current_units_record_digest": OTHER_DIGEST},
            NO_CLOUD_SETTINGS,
            {"record": CHANGE},
        ),
        not_a_statement(
            "statement_of_a_change_naming_units_no_longer_current",
            {"/settings/units_no_longer_current": ["retired"]},
            NO_CLOUD_SETTINGS,
            {"record": CHANGE},
        ),
        not_a_statement(
            "statement_of_a_runtime_check_naming_units_no_longer_current_out_of_order",
            {"/settings/current_units_record_digest": OTHER_DIGEST, "/settings/units_no_longer_current": ["b", "a"]},
            "the units that are no longer current are sorted and named once",
        ),
        not_a_statement(
            "statement_of_a_runtime_check_naming_a_unit_no_longer_current_twice",
            {"/settings/current_units_record_digest": OTHER_DIGEST, "/settings/units_no_longer_current": ["a", "a"]},
            "the units that are no longer current are sorted and named once",
        ),
        not_a_statement(
            "statement_of_a_runtime_check_naming_units_no_longer_current_though_no_units_file_decided",
            {"/settings/units_no_longer_current": ["retired"]},
            "a run names units that are no longer current only when a units file decided the current units",
        ),
        not_a_statement(
            "statement_of_a_runtime_check_naming_a_unit_with_an_applied_identities_document_as_no_longer_current",
            {"/settings/current_units_record_digest": OTHER_DIGEST, "/settings/units_no_longer_current": ["database"]},
            "a unit with an applied identities document in the settings is a current unit",
        ),
        (
            "statement_of_a_runtime_check_serving_a_document_for_a_unit_outside_the_run",
            runtime,
            signed(_without_the_second_unit, runtime, checked=False),
            "development",
            refused(
                "payload_not_a_run_statement",
                "every unit a run was served an applied identities document for is a unit of the run",
            ),
        ),
        not_a_statement(
            "statement_of_a_runtime_check_naming_the_expected_accounts_of_a_provider_twice",
            {"/settings/expected_cloud_accounts": [NO_ACCOUNTS, NO_ACCOUNTS]},
            "the expected cloud accounts are sorted by provider, one entry for each",
        ),
        (
            "statement_of_a_runtime_check_naming_the_applied_identities_of_a_unit_twice",
            runtime,
            signed(_a_unit_twice, runtime, checked=False),
            "development",
            refused(
                "payload_not_a_run_statement", "the applied identities documents are sorted by unit, one for each unit"
            ),
        ),
        not_a_statement(
            "statement_of_a_runtime_check_serving_a_document_recorded_after_the_run_opened",
            {"/settings/applied_identities/0/bound_at": "2026-12-04T21:01:00.000Z"},
            "a run uses the applied identities documents in force when it opened: each was recorded no later than the "
            "run opened",
        ),
        not_a_statement(
            "statement_of_a_runtime_check_naming_withheld_addresses_out_of_order",
            {"/settings/applied_identities/0/withheld_addresses": ["aws_s3_bucket.b", "aws_s3_bucket.a"]},
            "the withheld addresses are sorted and named once",
        ),
        not_a_statement(
            "statement_of_a_runtime_check_naming_no_unresolved_resources_beside_an_accepted_record",
            {"/unresolved_resources_digest": None},
            "a run statement names the digest of the unresolved resources exactly when the run reads the cloud and the "
            "server accepted a record of it",
        ),
        not_a_statement(
            "statement_of_a_change_naming_unresolved_resources",
            {"/unresolved_resources_digest": OTHER_DIGEST},
            "a run statement names the digest of the unresolved resources exactly when the run reads the cloud and the "
            "server accepted a record of it",
            {"record": CHANGE},
        ),
        (
            "statement_of_a_runtime_check_whose_applied_identities_are_not_the_records",
            runtime,
            signed(sets({"/settings/applied_identities/0/bound_at": "2026-12-03T10:01:00.000Z"}), runtime),
            "development",
            differs("another_applied_identities"),
        ),
        (
            "statement_of_a_runtime_check_naming_a_withheld_address_the_record_does_not",
            runtime,
            signed(sets({"/settings/applied_identities/0/withheld_addresses": ["aws_s3_bucket.logs"]}), runtime),
            "development",
            differs("another_applied_identities"),
        ),
        (
            "statement_of_a_runtime_check_signing_another_document_of_unresolved_resources_than_the_records",
            runtime,
            signed(sets({"/unresolved_resources_digest": OTHER_DIGEST}), runtime),
            "development",
            differs("another_unresolved_resources"),
        ),
        (
            "statement_of_a_runtime_check_requiring_other_assertions_than_the_record_was_held_to",
            runtime,
            signed(sets({"/settings/required_assertion_digests/runtime": OTHER_DIGEST}), runtime),
            "development",
            differs("required_assertions_differ"),
        ),
        (
            "statement_of_a_runtime_check_expecting_another_account_than_the_reading_covered",
            runtime,
            signed(
                sets({"/settings/expected_cloud_accounts": [{"provider": "aws", "accounts": [ANOTHER_ACCOUNT]}]}),
                runtime,
            ),
            "development",
            differs("another_cloud_account"),
        ),
        (
            "statement_of_a_runtime_check_expecting_no_account_though_the_reading_covered_one",
            runtime,
            signed(sets({"/settings/expected_cloud_accounts": []}), runtime),
            "development",
            differs("another_cloud_account"),
        ),
        (
            "statement_of_a_runtime_check_whose_rerun_uploaded_a_report_older_than_a_scan_may_take",
            runtime,
            signed(sets({"/units/0/stages/0/token_issued_at": "2026-12-05T04:10:00Z"}), runtime),
            "development",
            differs(
                "reference_time_differs", "reply_issued_before_token_issued", "reading_made_too_long_before_the_token"
            ),
        ),
        (
            "statement_of_a_runtime_check_that_ended_before_the_reading",
            runtime,
            signed(
                sets({"/run/ended_at": "2026-12-04T21:01:00.000Z", "/retention/ends_at": "2027-12-04T21:01:00.000Z"}),
                runtime,
            ),
            "development",
            differs("reading_made_after_the_run_ended"),
        ),
        (
            "statement_of_a_runtime_check_whose_drift_check_was_first_read_longer_before_its_token_than_the_runtime_stage_window_allows",
            drift,
            signed(sets({"/units/0/stages/0/token_issued_at": "2026-12-05T03:10:00Z"}), drift),
            "development",
            differs(
                "reference_time_differs",
                "reply_issued_before_token_issued",
                "reading_made_too_long_before_the_token",
                "drift_reading_made_too_long_before_the_token",
            ),
        ),
        (
            "statement_of_a_runtime_check_with_a_drift_check_whose_applied_identities_are_not_the_records",
            drift,
            signed(sets({"/settings/applied_identities/0/bound_at": "2026-12-03T10:01:00.000Z"}), drift),
            "development",
            differs("another_applied_identities"),
        ),
        (
            "statement_of_a_runtime_check_that_ended_before_its_drift_check_was_read_again",
            drift,
            signed(
                sets({"/run/ended_at": "2026-12-04T21:04:59.000Z", "/retention/ends_at": "2027-12-04T21:04:59.000Z"}),
                drift,
            ),
            "development",
            differs("drift_reading_made_after_the_run_ended"),
        ),
    ]
    earlier = {"record": "iac/tracked_run_runtime_check_read_before_the_applied_identities.json"}
    empty = {"record": "iac/tracked_run_runtime_check_empty_reading.json"}
    valid: list[Case] = [
        ("statement_of_a_runtime_check", runtime, signed(sets({}), runtime), "development", differs()),
        (
            "statement_of_a_runtime_check_read_two_hours_before_its_token",
            earlier,
            signed(sets({}), earlier),
            "development",
            differs(),
        ),
        (
            "statement_of_a_runtime_check_with_an_empty_reading",
            empty,
            signed(sets({}), empty),
            "development",
            differs(),
        ),
        (
            "statement_of_a_runtime_check_whose_units_file_decided_the_current_units",
            runtime,
            signed(_a_units_file_decided_the_current_units, runtime),
            "development",
            differs(),
        ),
        *_with_a_drift_check(signed),
    ]
    return invalid, valid
