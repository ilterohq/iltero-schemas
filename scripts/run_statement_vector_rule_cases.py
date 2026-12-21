"""The run statement vector cases of the rules about a run's units, its exclusions, its retention, the documents its
stages never had accepted, the required results a record left out and the signed time a stage's server time is bound
to, for ``run_statement_vector_cases.py``."""

from __future__ import annotations

from collections.abc import Callable
from typing import Any

from run_statement_vector_builders import (
    DEPLOYED,
    GRYPE_DATABASE,
    GRYPE_LISTING,
    OTHER_DIGEST,
    TRIVY_DATABASE,
    Case,
    Edit,
    accepted_record,
    differs,
    final_is,
    refused,
    sets,
)
from run_statement_vector_outside_cases import outside_the_activity_cases
from run_statement_vector_refusal_cases import IMAGE_BUILD, iac_refusal_cases, image_refusal_cases

from iltero_schemas.canonical import digest_of
from iltero_schemas.change_types import ACTIVITIES
from iltero_schemas.models.common.assertion import Stage
from iltero_schemas.vectors.vector_accepted_records import CONTRACT_VERSION
from iltero_schemas.vectors.vector_run_statement_cases import case_record
from iltero_schemas.vectors.vector_run_statements import days_after

POST_VERIFY = "iac/tracked_run_post_verify.json"
SCANNED = "iac/tracked_run_scanned_with_the_served_mapping.json"
# The evidence register entry a statement names a redacted plan by, for a record whose plan stage names none: the
# statement cannot check it against a record it does not hold.
REDACTED_PLAN_REF = "plan/redacted-plan.json"
# The assertion the post-verify stage of POST_VERIFY evaluates: listed as unanswered, it answers itself.
ANSWERED = "ILT.IAC.DEPLOYMENT.DRIFT.NO_DRIFT_AFTER_APPLY"
PRE_DEPLOY = "/units/0/stages/1"
ANOTHER_TIME = "2026-09-16T18:29:00Z"
# A time after every stage's token of the deployed record's statement was issued: replies the server issued later.
LATER_TIME = "2026-11-25T06:50:00Z"
EXCLUDED = "ILT.IAC.RESOURCE.AWS.RDS.NOT_PUBLIC"
EXTENSION_DAYS = 30
# A database age limit.
AGE_LIMIT_DAYS = 7
IMAGE_DEPLOY = "image/tracked_run_deploy_rolled_out.json"
DEFAULT_LIMIT = {"days": AGE_LIMIT_DAYS, "source": "server_default", "policy_version": None}
ENVIRONMENT_LIMIT = {"days": AGE_LIMIT_DAYS, "source": "environment_policy", "policy_version": "policy-v3"}
EXTENSION_CITATION = "The longer retention the environment's policy sets for a production change"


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


def _documents(*documents: dict[str, Any]) -> Edit:
    return sets({"/gaps/documents_never_accepted": list(documents)})


def _retention(days: int, citation: str | None, *, ends_late: bool = False) -> Edit:
    """The run's records are kept ``days`` more days by the rule ``citation``, ending a day late with ``ends_late``."""

    def edit(predicate: dict[str, Any], _subjects: list[dict[str, Any]]) -> None:
        retention = predicate["retention"]
        total = retention["floor_days"] + days + (1 if ends_late else 0)
        retention.update(
            extension_days=days,
            extension_citation=citation,
            ends_at=days_after(predicate["run"]["ended_at"], total),
        )

    return edit


# Two pipeline definitions an environment may allow: one by its Git reference, and one pinned to a commit, which sorts
# first.
ALLOWED_BY_REFERENCE = {
    "repository": "example/payments",
    "path": ".github/workflows/deploy.yml",
    "ref": "refs/heads/main",
    "commit": None,
}
ALLOWED_BY_COMMIT = {**ALLOWED_BY_REFERENCE, "ref": None, "commit": "a" * 40}


def _excluded(reason: str, text: str | None) -> Edit:
    excluded = {
        "id": EXCLUDED,
        "reason": reason,
        "reason_text_digest": None if text is None else digest_of(text),
        "ends_at": None,
    }
    return sets({"/settings/excluded_assertions": [excluded]})


def _unanswered_at(stage: str, assertion: str = EXCLUDED) -> Edit:
    return sets({"/gaps/unanswered_results": [{"unit": "root", "stage": stage, "assertion": assertion}]})


def rule_cases(signed: Callable[..., dict[str, Any]]) -> tuple[list[Case], list[Case]]:
    """The invalid and the valid ``iac`` cases of these rules; ``signed`` signs an edit of a record's statement."""
    deployed = {"record": DEPLOYED}
    post_verify = {"record": POST_VERIFY}
    stages = {stage.value: record for stage, record in case_record(post_verify).stages.items()}
    required = stages["post_verify"].coverage.assertions_required.value
    # The post-verify stage counts one more required assertion than it holds an evaluation of.
    left_out = {**post_verify, "record_set": {"/stages/post_verify/coverage/assertions_required/value": required + 1}}
    earlier_copy = [accepted_record(left_out, counts=False)]
    scanned = {"record": SCANNED}
    scanned_record = case_record(scanned)
    named = ACTIVITIES[scanned_record.change.activity].named_documents(scanned_record)
    report_ref = named[Stage.PLAN]["scanner_report"][0]

    def not_a_statement(name: str, edit: Edit, rule: str, base: dict[str, Any] = deployed) -> Case:
        return (
            name,
            base,
            signed(edit, base, checked=False),
            "development",
            refused("payload_not_a_run_statement", rule),
        )

    invalid: list[Case] = [
        not_a_statement(
            "statement_naming_a_unit_that_is_not_a_unit_name",
            sets({"/run/units": ["Payments"]}),
            "String should match pattern '^[a-z0-9_][a-z0-9_-]{0,63}$'",
        ),
        not_a_statement(
            "statement_naming_a_contract_version_for_the_whole_run",
            sets({"/run/contract_version": CONTRACT_VERSION}),
            "Extra inputs are not permitted",
        ),
        not_a_statement(
            "statement_excluding_an_assertion_for_a_reason_of_its_own",
            _excluded("not_in_scope", None),
            "Input should be 'excluded_by_policy' or 'outside_the_activity'",
        ),
        not_a_statement(
            "statement_whose_retention_ends_a_day_late",
            _retention(0, None, ends_late=True),
            "a run's records are kept until floor_days and extension_days whole days after the run ended",
        ),
        not_a_statement(
            "statement_extending_its_retention_by_no_rule",
            _retention(EXTENSION_DAYS, None),
            "a retention names the rule that extends it exactly when extension_days is not 0",
        ),
        not_a_statement(
            "statement_allowing_a_pipeline_definition_by_both_a_git_reference_and_a_commit",
            sets({"/settings/allowed_pipeline_definitions": [{**ALLOWED_BY_REFERENCE, "commit": "a" * 40}]}),
            "an allowed pipeline definition names exactly one of a Git reference or a commit",
        ),
        not_a_statement(
            "statement_allowing_pipeline_definitions_out_of_order",
            sets({"/settings/allowed_pipeline_definitions": [ALLOWED_BY_REFERENCE, ALLOWED_BY_COMMIT]}),
            "a list of allowed pipeline definitions is sorted by repository, path, Git reference and commit, each "
            "entry once",
        ),
        not_a_statement(
            "statement_whose_job_is_admitted_by_a_protected_tag_through_an_entry_the_run_does_not_allow",
            sets(
                {
                    "/units/0/stages/0/ci_job/job_definition/ref": "refs/tags/v1.2.0",
                    "/units/0/stages/0/ci_job/job_definition_admitted_by_protected_tag": {
                        **ALLOWED_BY_REFERENCE,
                        "ref": "refs/heads/release",
                    },
                }
            ),
            "a stage's CI job is admitted by a protected tag only by an entry of the run's allowed pipeline "
            "definitions",
        ),
        not_a_statement(
            "statement_naming_a_document_of_a_stage_never_accepted",
            _documents(_document("post_verify", "resource_identities")),
            "documents_never_accepted names documents of stages that accepted a record only",
        ),
        not_a_statement(
            "statement_naming_a_document_its_activity_does_not_send_at_the_stage",
            _documents(_document("plan", "image_index")),
            "documents_never_accepted names only documents other than the record that the run's activity sends at "
            "the stage; a record never accepted is a stage never accepted or a refused record",
        ),
        not_a_statement(
            "statement_naming_the_record_as_a_document_never_accepted",
            _documents(_document("post_deploy", "record")),
            "documents_never_accepted names only documents other than the record that the run's activity sends at "
            "the stage; a record never accepted is a stage never accepted or a refused record",
        ),
        not_a_statement(
            "statement_naming_a_refused_document_without_its_digest",
            _documents(_document("post_deploy", "resource_identities", reason="refused")),
            "a document never accepted names the digest of the bytes received exactly when the server refused it",
        ),
        not_a_statement(
            "statement_naming_documents_never_accepted_out_of_order",
            _documents(
                _document("post_deploy", "resource_identities"), _document("plan", "redacted_plan", REDACTED_PLAN_REF)
            ),
            "documents_never_accepted names each entry once, sorted by unit, then stage in the order of the lifecycle, "
            "then assertion id, document and its evidence register entry, or digest",
        ),
        not_a_statement(
            "statement_naming_a_document_beside_the_required_ones_without_its_evidence_register_entry",
            _documents(_document("plan", "redacted_plan")),
            "a document never accepted names its evidence register entry exactly when the record names it beside the "
            "stage's required documents",
        ),
        not_a_statement(
            "statement_naming_a_required_document_by_an_evidence_register_entry",
            _documents(_document("post_deploy", "resource_identities", "post_deploy/resource-identities.json")),
            "a document never accepted names its evidence register entry exactly when the record names it beside the "
            "stage's required documents",
        ),
        not_a_statement(
            "statement_naming_vulnerability_databases_for_a_run_of_no_image",
            sets({"/settings/vulnerability_databases": [GRYPE_DATABASE]}),
            "the settings of a run statement of an iac_change run name no vulnerability database: the run downloads "
            "none",
        ),
        not_a_statement(
            "statement_naming_a_database_age_limit_for_a_run_of_no_image",
            sets({"/settings/vulnerability_database_age_limit": DEFAULT_LIMIT}),
            "the settings of a run statement of an iac_change run name no vulnerability database age limit: the run "
            "reads no vulnerability scan",
        ),
        (
            "statement_whose_pre_deploy_stage_was_issued_no_reply",
            deployed,
            signed(sets({f"{PRE_DEPLOY}/reply": None})),
            "development",
            differs("reference_time_differs"),
        ),
        (
            "statement_whose_plan_token_was_issued_at_another_time",
            deployed,
            signed(sets({"/units/0/stages/0/token_issued_at": ANOTHER_TIME})),
            "development",
            differs("reference_time_differs"),
        ),
        (
            "statement_not_listing_a_required_result_the_record_left_out",
            left_out,
            signed(None, left_out),
            "development",
            differs("required_results_left_out_not_listed"),
        ),
        (
            "statement_listing_an_assertion_the_record_answered_in_place_of_the_one_it_left_out",
            left_out,
            signed(_unanswered_at("post_verify", ANSWERED), left_out),
            "development",
            differs("required_results_left_out_not_listed"),
        ),
    ]
    valid: list[Case] = [
        (
            "statement_of_a_closed_run_naming_a_document_never_received",
            post_verify,
            signed(_documents(_document("post_deploy", "resource_identities")), post_verify),
            "development",
            differs(),
        ),
        (
            "statement_naming_a_document_the_server_refused",
            scanned,
            signed(_documents(_document("plan", "scanner_report", report_ref, "refused", OTHER_DIGEST)), scanned),
            "development",
            differs(),
        ),
        (
            "statement_whose_plan_reply_was_issued_at_another_time_than_its_token",
            deployed,
            signed(sets({"/units/0/stages/0/reply/issued_at": LATER_TIME})),
            "development",
            differs(),
        ),
        (
            "statement_whose_retention_the_environment_policy_extends",
            deployed,
            signed(_retention(EXTENSION_DAYS, EXTENSION_CITATION)),
            "development",
            differs(),
        ),
        (
            "statement_excluding_an_assertion_by_the_environment_policy_with_its_reason",
            deployed,
            signed(_excluded("excluded_by_policy", "Not used in this environment until the database moves.")),
            "development",
            differs(),
        ),
        (
            "statement_listing_the_required_result_the_record_left_out",
            left_out,
            signed(_unanswered_at("post_verify"), left_out),
            "development",
            differs(),
        ),
        (
            "statement_listing_the_record_that_left_out_a_required_result_as_an_earlier_copy",
            left_out,
            signed(final_is(OTHER_DIGEST, also=earlier_copy), left_out),
            "development",
            differs(listed_as="earlier_copy", replaced_by=OTHER_DIGEST, notes=("record_not_the_one_that_counts",)),
        ),
    ]
    invalid_refusals, valid_refusals = iac_refusal_cases(signed)
    return [*invalid, *invalid_refusals], [*valid, *valid_refusals]


def image_rule_cases(signed: Callable[..., dict[str, Any]]) -> tuple[list[Case], list[Case]]:
    """The invalid and the valid ``image`` cases of the rules of what a run's settings name of vulnerability databases;
    ``signed`` signs an edit of a record's statement."""
    build = {"record": IMAGE_BUILD}
    deploy = {"record": IMAGE_DEPLOY}
    building = "the settings of a run statement of an image_build run"

    def not_a_statement(name: str, edit: Edit, rule: str, base: dict[str, Any] = build) -> Case:
        return (
            name,
            base,
            signed(edit, base, checked=False),
            "development",
            refused("payload_not_a_run_statement", rule),
        )

    served = {
        "/settings/vulnerability_database_age_limit": DEFAULT_LIMIT,
        "/settings/scanner_pin_digest": OTHER_DIGEST,
    }
    databases = {**served, "/settings/vulnerability_databases": [GRYPE_DATABASE, TRIVY_DATABASE]}
    invalid: list[Case] = [
        not_a_statement(
            "statement_of_a_build_allowing_pipeline_definitions",
            sets({"/settings/allowed_pipeline_definitions": [ALLOWED_BY_REFERENCE]}),
            "a run of no environment names no allowed pipeline definitions",
        ),
        not_a_statement(
            "statement_naming_vulnerability_databases_without_an_age_limit",
            sets({"/settings/vulnerability_databases": [GRYPE_DATABASE], "/settings/scanner_pin_digest": OTHER_DIGEST}),
            f"{building} name the vulnerability databases its scans are measured against exactly when they name the "
            "age limit they are measured with",
        ),
        not_a_statement(
            "statement_naming_an_age_limit_without_vulnerability_databases",
            sets({"/settings/vulnerability_database_age_limit": DEFAULT_LIMIT}),
            f"{building} name the vulnerability databases its scans are measured against exactly when they name the "
            "age limit they are measured with",
        ),
        not_a_statement(
            "statement_naming_vulnerability_databases_without_a_scanner_pin",
            sets(
                {**served, "/settings/vulnerability_databases": [GRYPE_DATABASE], "/settings/scanner_pin_digest": None}
            ),
            f"{building} that name vulnerability databases name the scanner pin too",
        ),
        not_a_statement(
            "statement_naming_a_java_database_of_grype",
            sets({**served, "/settings/vulnerability_databases": [{**GRYPE_DATABASE, "database": "java_database"}]}),
            "a served database is one its scanner matches against: Grype has no Java database",
        ),
        not_a_statement(
            "statement_naming_a_manifest_digest_for_a_grype_database",
            sets(
                {**served, "/settings/vulnerability_databases": [{**GRYPE_DATABASE, "manifest_digest": OTHER_DIGEST}]}
            ),
            "a served database names the digest of its manifest exactly when its scanner is Trivy: Trivy downloads a "
            "database by its manifest, Grype an archive by its address",
        ),
        not_a_statement(
            "statement_naming_no_manifest_digest_for_a_trivy_database",
            sets({**served, "/settings/vulnerability_databases": [{**TRIVY_DATABASE, "manifest_digest": None}]}),
            "a served database names the digest of its manifest exactly when its scanner is Trivy: Trivy downloads a "
            "database by its manifest, Grype an archive by its address",
        ),
        not_a_statement(
            "statement_naming_vulnerability_databases_out_of_order",
            sets({**served, "/settings/vulnerability_databases": [TRIVY_DATABASE, GRYPE_DATABASE]}),
            "a run's settings name each scanner's database of each role once, sorted by scanner and role",
        ),
        not_a_statement(
            "statement_naming_a_database_registry_with_a_query_string",
            sets(
                {
                    **served,
                    "/settings/vulnerability_databases": [{**GRYPE_DATABASE, "registry": f"{GRYPE_LISTING}?token=1"}],
                }
            ),
            "a database's registry address names no user information, query string or fragment: it holds no @, ? or #",
        ),
        not_a_statement(
            "statement_naming_a_database_published_outside_the_publisher_locations",
            sets(
                {
                    **served,
                    "/settings/vulnerability_databases": [
                        {**GRYPE_DATABASE, "published_at": "https://mirror.example/db"}
                    ],
                }
            ),
            "a served database names where the server saw its publisher publish it: one of the publisher locations "
            "this contract lists for its scanner and role, as written",
        ),
        not_a_statement(
            "statement_naming_a_mirror_declared_by_iltero",
            sets({**served, "/settings/vulnerability_databases": [{**TRIVY_DATABASE, "declared_by": "iltero"}]}),
            "a served database downloaded from anywhere but its publisher's download location is from a mirror the "
            "organization declared: declared_by is organization",
        ),
        not_a_statement(
            "statement_naming_a_database_age_limit_of_31_days",
            sets({**databases, "/settings/vulnerability_database_age_limit": {**DEFAULT_LIMIT, "days": 31}}),
            "Input should be less than or equal to 30",
        ),
        not_a_statement(
            "statement_naming_a_policy_version_beside_the_servers_default_age_limit",
            sets(
                {**databases, "/settings/vulnerability_database_age_limit": {**DEFAULT_LIMIT, "policy_version": "v3"}}
            ),
            "a vulnerability database age limit names its policy version exactly when a policy set it, not the "
            "server's default",
        ),
        not_a_statement(
            "statement_naming_an_age_limit_of_the_build_policy_without_its_version",
            sets(
                {**databases, "/settings/vulnerability_database_age_limit": {**DEFAULT_LIMIT, "source": "build_policy"}}
            ),
            "a vulnerability database age limit names its policy version exactly when a policy set it, not the "
            "server's default",
        ),
        not_a_statement(
            "statement_naming_an_environment_policy_age_limit_for_a_build",
            sets({**databases, "/settings/vulnerability_database_age_limit": ENVIRONMENT_LIMIT}),
            "a run's database age limit is set by the server's default, by the build policy for a run of no "
            "environment, or by the environment's policy",
        ),
        not_a_statement(
            "statement_naming_a_build_policy_age_limit_for_an_image_deploy",
            sets({"/settings/vulnerability_database_age_limit": {**ENVIRONMENT_LIMIT, "source": "build_policy"}}),
            "a run's database age limit is set by the server's default, by the build policy for a run of no "
            "environment, or by the environment's policy",
            deploy,
        ),
        not_a_statement(
            "statement_naming_vulnerability_databases_for_an_image_deploy",
            sets({**served, "/settings/vulnerability_databases": [GRYPE_DATABASE]}),
            "the settings of a run statement of an image_deploy run name no vulnerability database: the run downloads "
            "none",
            deploy,
        ),
    ]
    invalid.append(
        (
            "statement_naming_a_scanner_group_the_deploy_does_not_state",
            deploy,
            signed(sets({"/settings/scanner_requirements": [{"any_of": ["grype"]}]}), deploy),
            "development",
            differs("scanner_requirements_differ"),
        )
    )
    valid: list[Case] = [
        (
            "statement_naming_a_database_age_limit_alone_for_an_image_deploy",
            deploy,
            signed(sets({"/settings/vulnerability_database_age_limit": ENVIRONMENT_LIMIT}), deploy),
            "development",
            differs(),
        ),
        (
            "statement_naming_the_databases_served_a_build_with_their_age_limit",
            build,
            signed(sets(databases), build),
            "development",
            differs(),
        ),
    ]
    invalid.extend(outside_the_activity_cases(signed))
    invalid_refusals, valid_refusals = image_refusal_cases(signed)
    return [*invalid, *invalid_refusals], [*valid, *valid_refusals]
