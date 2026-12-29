"""The run statement vector cases in which what the statement signs of a stage, or the settings the run was held to,
differ from the record, for ``run_statement_vector_cases.py``."""

from __future__ import annotations

from collections.abc import Callable
from typing import Any

from run_statement_vector_builders import DEPLOYED, OTHER_DIGEST, Case, Signer, differs, payload_of, sets

from iltero_schemas.vectors.vector_run_statements import OPERATOR_SERVER
from iltero_schemas.vectors.vector_signing_keys import OPERATOR_KEY_ID

PRE_DEPLOY = "/units/0/stages/1"


def _drop_plan(predicate: dict[str, Any], _subjects: list[dict[str, Any]]) -> None:
    predicate["units"][0]["stages"].pop(0)
    predicate["gaps"]["stages_never_accepted"].insert(0, {"unit": "root", "stage": "plan"})


def _expects_no_post_verify(predicate: dict[str, Any], _subjects: list[dict[str, Any]]) -> None:
    """The run expects no post-verify stage, so it names none never accepted and no required assertions of it."""
    predicate["settings"]["expected_stages"] = ["plan", "pre_deploy", "post_deploy"]
    predicate["settings"]["required_assertion_digests"].pop("post_verify")
    predicate["gaps"]["stages_never_accepted"] = []


def stage_difference_cases(signed: Callable[..., dict[str, Any]], operator: Signer) -> list[Case]:
    """The ``iac`` cases whose statement differs from its record at a stage or in its settings; ``signed`` signs an
    edit of a record's statement, and ``operator`` signs for the sample operator's server."""
    deployed = {"record": DEPLOYED}
    scanned = {"record": "iac/tracked_run_scanned_with_the_served_mapping.json"}
    return [
        (
            "statement_whose_apply_job_details_digest_differs",
            deployed,
            signed(sets({f"{PRE_DEPLOY}/served_parts/apply_job_details": OTHER_DIGEST})),
            "development",
            differs("served_part_differs"),
        ),
        (
            "statement_whose_approvals_digest_differs",
            deployed,
            signed(sets({f"{PRE_DEPLOY}/served_parts/approvals": OTHER_DIGEST})),
            "development",
            differs("served_part_differs"),
        ),
        (
            "statement_whose_commit_review_digest_differs",
            deployed,
            signed(sets({f"{PRE_DEPLOY}/served_parts/commit_review": OTHER_DIGEST})),
            "development",
            differs("served_part_differs"),
        ),
        (
            "statement_whose_served_exceptions_digest_differs",
            deployed,
            signed(sets({"/units/0/stages/0/served_parts/served_exceptions": OTHER_DIGEST})),
            "development",
            differs("served_part_differs"),
        ),
        (
            "statement_signing_no_approvals_the_record_keeps",
            deployed,
            signed(sets({f"{PRE_DEPLOY}/served_parts/approvals": None})),
            "development",
            differs("served_part_differs"),
        ),
        (
            "statement_signed_by_another_server_over_a_record_whose_bundle_is_the_development_servers",
            deployed,
            operator.envelope(payload_of(deployed, sets({"/run/server": OPERATOR_SERVER})), key_id=OPERATOR_KEY_ID),
            "development",
            differs("bundle_of_another_server", "bundle_of_another_server", "bundle_of_another_server"),
        ),
        (
            "statement_whose_ci_job_names_another_commit",
            deployed,
            signed(sets({f"{PRE_DEPLOY}/ci_job/commit": "a1b2c3d000000000000000000000000000000000"})),
            "development",
            differs("ci_job_differs", "verified_source_differs"),
        ),
        (
            "statement_whose_ci_job_ran_in_another_repository",
            deployed,
            signed(sets({f"/units/0/stages/{index}/ci_job/repository": "example/another" for index in range(3)})),
            "development",
            differs("ci_job_differs", "ci_job_differs", "verified_source_differs", "ci_job_differs"),
        ),
        (
            "statement_whose_pre_deploy_ci_job_ran_from_another_definition_than_its_inputs_name",
            deployed,
            signed(sets({f"{PRE_DEPLOY}/ci_job/job_definition/path": ".github/workflows/deploy-hotfix.yml"})),
            "development",
            differs("verified_source_differs"),
        ),
        (
            "statement_with_other_required_assertions",
            deployed,
            signed(sets({"/settings/required_assertion_digests/plan": OTHER_DIGEST})),
            "development",
            differs("required_assertions_differ"),
        ),
        (
            "statement_whose_settings_allow_other_pipeline_definitions_than_the_records_environment",
            deployed,
            signed(
                sets(
                    {
                        "/settings/allowed_pipeline_definitions": [
                            {
                                "repository": "example/payments",
                                "path": ".github/workflows/deploy.yml",
                                "ref": None,
                                "commit": "a1b2c3d000000000000000000000000000000000",
                            }
                        ]
                    }
                )
            ),
            "development",
            differs("allowed_pipeline_definitions_differ"),
        ),
        (
            "statement_with_other_expected_stages",
            deployed,
            signed(_expects_no_post_verify),
            "development",
            differs("expected_stages_differ"),
        ),
        ("statement_listing_no_plan_stage", deployed, signed(_drop_plan), "development", differs("stage_not_listed")),
        (
            "statement_whose_pre_deploy_reply_was_issued_at_another_time",
            deployed,
            signed(sets({f"{PRE_DEPLOY}/reply/issued_at": "2026-11-25T06:43:00Z"})),
            "development",
            differs("reference_time_differs"),
        ),
        (
            "statement_whose_pre_deploy_reply_was_issued_before_its_token",
            deployed,
            signed(sets({f"{PRE_DEPLOY}/token_issued_at": "2026-11-25T06:43:00Z"})),
            "development",
            differs("reply_issued_before_token_issued"),
        ),
        (
            "statement_naming_another_bundle",
            deployed,
            signed(sets({"/settings/bundle_content_digest": OTHER_DIGEST})),
            "development",
            differs("bundle_differs", "bundle_differs", "bundle_differs"),
        ),
        (
            "statement_naming_another_enforcement_mode",
            deployed,
            signed(sets({"/settings/enforcement_mode": "advisory"})),
            "development",
            differs("enforcement_mode_differs", "enforcement_mode_differs"),
        ),
        (
            "statement_naming_another_scanner_check_mapping",
            scanned,
            signed(sets({"/settings/scanner_check_mapping_descriptor_digest": OTHER_DIGEST}), scanned),
            "development",
            differs("scanner_check_mapping_differs"),
        ),
        (
            "statement_naming_another_scanner_pin_than_the_scanners_the_cli_ran",
            scanned,
            signed(sets({"/settings/scanner_pin_digest": OTHER_DIGEST}), scanned),
            "development",
            differs("scanner_pin_differs"),
        ),
        (
            "statement_naming_no_scanner_pin_for_scanners_the_cli_ran",
            scanned,
            signed(sets({"/settings/scanner_pin_digest": None}), scanned),
            "development",
            differs("scanner_pin_differs"),
        ),
        (
            "statement_naming_other_scanner_groups",
            scanned,
            signed(sets({"/settings/scanner_requirements": [{"any_of": ["checkov", "trivy"]}]}), scanned),
            "development",
            differs("scanner_requirements_differ"),
        ),
        (
            "statement_naming_scanner_groups_of_a_plan_stage_that_names_no_scanners",
            deployed,
            signed(sets({"/settings/scanner_requirements": [{"any_of": ["checkov"]}]})),
            "development",
            differs("scanner_requirements_differ"),
        ),
    ]
