"""The verification reports of the conformance vectors: what ``verifier.verification_report`` gives a record of the
vectors, read with its kept files and, when a source names one, a run statement.

A source names its record as ``{"vector": "<change type>/<record>.json"}``, a record of ``vectors/records``;
``{"case": "<name>"}``, the record of a ``records_valid`` case of the source's change type; or
``{"run_statement_case": "<change type>/<name>"}``, the record of a case of ``run_statements_valid`` or
``run_statements_invalid``, read with that case's statement, trust set and paths before packaging. A source whose
record is a vector may name its statement as ``"run_statement": {"vector": "<change type>/<record>.json"}``, the
statement of ``vectors/run_statements`` of that record, or ``"operator_trust_file": true``, for a reader also given the
sample operator's trust file ``signing_keys/operator.json``, whose trust set is then the keys of
``signing_keys/development.json`` and that file. A source that names ``"without_evaluation_files": true`` is read
without the files of the evaluations of its runtime check, which were not given; ``"without_resolution_files": true``
does the same for the files of its resolutions. A source that names ``"other_records"`` gives the report the other
records of its unit, each a ``unit_record_cases.written_record`` spec; ``"every_accepted_record_required": true``
makes the report require every record its run statement accepts for the unit (every source names it, true or
false), ``"records_given_with_a_wrong_file"`` lists, as ``written_record`` specs, the accepted records the reader was
given another file for, and ``"records_not_read"`` those it left unread because it compares at most
``MAX_UNIT_RECORDS`` other records. Every report is written at
``REPORT_VERIFIED_AT`` by version ``REPORT_VERIFIER_VERSION`` of the verifier. The reader's trust set is the vectors'
development keys (``run_statement_vector_keys``, or the trust set a case names), and the trust data it holds is that of
``signing_keys/development.json`` alone, the trust data the vector records name: the run statement keys are kept in a
file of their own so that signing the statements again never changes the records.
"""

from __future__ import annotations

import json
from collections.abc import Mapping
from dataclasses import dataclass, replace
from typing import Any

from iltero_schemas.canonical.common.encoding import digest
from iltero_schemas.models.common.car import CAR, SKIP_INTEGRITY_CHECKS
from iltero_schemas.models.common.kept_files import KeptFiles
from iltero_schemas.models.common.verification import VerificationReport
from iltero_schemas.statement.reasons import POLICY_RESULTS_REFUSALS, SCANNER_RESULTS_REFUSALS
from iltero_schemas.trust.keys import SigningKey, TrustFile, read_trust_file
from iltero_schemas.trust.operator import OperatorSigningKeys, parse_operator_signing_keys
from iltero_schemas.trust.signature_check import SignatureCheck
from iltero_schemas.vectors.kept_files import kept_files_of, kept_files_of_case
from iltero_schemas.vectors.paths import VECTORS
from iltero_schemas.vectors.reader_files import reader_kept_files
from iltero_schemas.vectors.record_cases import case_document, valid_case
from iltero_schemas.vectors.run_statement_case_files import run_statement_case_paths
from iltero_schemas.vectors.unit_record_cases import written_record
from iltero_schemas.vectors.vector_reports_approval_authorship import APPROVAL_AUTHORSHIP_REPORT_VECTORS
from iltero_schemas.vectors.vector_reports_unit_records import OTHER_PROJECT_DIRECTORY, UNIT_RECORDS_REPORT_VECTORS
from iltero_schemas.vectors.vector_run_statement_cases import case_kept_files, case_record
from iltero_schemas.vectors.vector_run_statements import run_statement_vector_keys
from iltero_schemas.vectors.vector_signing_keys import VECTOR_SIGNING_KEYS_FILE
from iltero_schemas.vectors.vector_trust_sets import RUN_STATEMENT_TRUST_SETS, vector_trust_sets
from iltero_schemas.verifier.report import verification_report
from iltero_schemas.verifier.unit_records import record_digest_of

__all__ = [
    "NOT_REVIEWED_CASE",
    "REPORT_VECTORS",
    "REPORT_VERIFIED_AT",
    "REPORT_VERIFIER_VERSION",
    "ReportSource",
    "report_source",
    "run_statement_case",
    "vector_reader_trust_file",
    "vector_report",
]

# When every report of the vectors was written, by the verifier's clock, and by which version of it.
REPORT_VERIFIED_AT = "2026-09-22T13:10:00.000Z"
REPORT_VERIFIER_VERSION = "0.1.0"
# The not-reviewed commit's record: a run the server opened whose pre-deploy stage kept a commit not reviewed.
NOT_REVIEWED_CASE = "iac_record_of_a_run_the_server_opened_keeping_its_commit_review_without_a_commit_review_check"
# The record of a runtime check whose unit has an applied identities document older than the unit's latest apply.
_OLDER = "applied_identities_older_than_the_latest_apply"
# Each report of ``vectors/reports``, by its path from that folder, and its source.
REPORT_VECTORS: Mapping[str, Mapping[str, Any]] = {
    "iac/verification_report.json": {
        "every_accepted_record_required": False,
        "record": {"vector": "iac/local_run.json"},
    },
    "iac/verification_report_commit_not_reviewed.json": {
        "every_accepted_record_required": False,
        "record": {"case": NOT_REVIEWED_CASE},
    },
    "iac/verification_report_tracked_run_without_its_run_statement.json": {
        "every_accepted_record_required": False,
        "record": {"vector": "iac/tracked_run_deployed.json"},
    },
    "iac/verification_report_tracked_run_with_its_run_statement.json": {
        "every_accepted_record_required": False,
        "record": {"vector": "iac/tracked_run_deployed.json"},
        "run_statement": {"vector": "iac/tracked_run_deployed.json"},
    },
    "iac/verification_report_tracked_run_met_and_closed_with_its_run_statement.json": {
        "every_accepted_record_required": False,
        "record": {"vector": "iac/tracked_run_met_and_closed.json"},
        "run_statement": {"vector": "iac/tracked_run_met_and_closed.json"},
    },
    "iac/verification_report_tracked_run_failed_at_plan_and_closed_with_its_run_statement.json": {
        "every_accepted_record_required": False,
        "record": {"vector": "iac/tracked_run_failed_at_plan_and_closed.json"},
        "run_statement": {"vector": "iac/tracked_run_failed_at_plan_and_closed.json"},
    },
    "image/verification_report_tracked_run_deploy_approved_and_closed_with_its_run_statement.json": {
        "every_accepted_record_required": False,
        "record": {"vector": "image/tracked_run_deploy_approved_and_closed.json"},
        "run_statement": {"vector": "image/tracked_run_deploy_approved_and_closed.json"},
    },
    "iac/verification_report_packaged_record_with_its_run_statement.json": {
        "every_accepted_record_required": False,
        "record": {"run_statement_case": "iac/packaged_record_against_its_statement"},
    },
    "iac/verification_report_run_statement_signed_with_a_revoked_key.json": {
        "every_accepted_record_required": False,
        "record": {"run_statement_case": "iac/statement_signed_with_a_revoked_key"},
    },
    "iac/verification_report_reissued_run_statement.json": {
        "every_accepted_record_required": False,
        "record": {"run_statement_case": "iac/statement_reissued_after_its_key_was_revoked"},
    },
    "iac/verification_report_record_the_server_refused.json": {
        "every_accepted_record_required": False,
        "record": {"run_statement_case": "iac/statement_listing_the_record_as_refused"},
    },
    "iac/verification_report_run_statement_signing_other_approvals.json": {
        "every_accepted_record_required": False,
        "record": {"run_statement_case": "iac/statement_whose_approvals_digest_differs"},
    },
    "iac/verification_report_run_statement_signing_parts_the_record_keeps_no_copy_of.json": {
        "every_accepted_record_required": False,
        "record": {"run_statement_case": "iac/statement_signing_parts_the_record_keeps_no_copy_of"},
    },
    "iac/verification_report_run_statement_listing_other_checks_enforced_in_advisory_mode.json": {
        "every_accepted_record_required": False,
        "record": {
            "run_statement_case": "iac/statement_listing_a_check_enforced_in_advisory_mode_the_record_does_not_name"
        },
    },
    "iac/verification_report_run_statement_recording_an_approver_not_linked_to_the_run_starter.json": {
        "every_accepted_record_required": False,
        "record": {"run_statement_case": "iac/statement_recording_an_approver_not_linked_to_the_run_starter"},
    },
    "iac/verification_report_run_statement_refusing_exceptions_approved_by_the_run_starter.json": {
        "every_accepted_record_required": False,
        "record": {"run_statement_case": "iac/statement_refusing_run_starter_approvals_beside_a_copy_holding_one"},
    },
    "iac/verification_report_run_statement_naming_an_independent_approver_as_the_attempt_starter.json": {
        "every_accepted_record_required": False,
        "record": {"run_statement_case": "iac/statement_naming_an_independent_approver_as_the_attempt_starter"},
    },
    "iac/verification_report_run_statement_of_a_run_the_server_did_not_read.json": {
        "every_accepted_record_required": False,
        "record": {"run_statement_case": "iac/statement_of_a_run_that_became_production_that_the_server_did_not_read"},
    },
    "iac/verification_report_run_statement_of_a_run_closed_after_its_pipeline_succeeded.json": {
        "every_accepted_record_required": False,
        "record": {"run_statement_case": "iac/statement_of_a_run_the_server_closed_after_its_pipeline_succeeded"},
    },
    "iac/verification_report_run_statement_saying_the_server_could_not_evaluate.json": {
        "every_accepted_record_required": False,
        "record": {"run_statement_case": "iac/statement_saying_the_server_could_not_evaluate"},
    },
    "iac/verification_report_run_statement_saying_the_record_holds_nothing_to_decide_again.json": {
        "every_accepted_record_required": False,
        "record": {
            "run_statement_case": "iac/statement_saying_a_record_holds_nothing_to_decide_again_that_holds_something"
        },
    },
    "iac/verification_report_run_statement_saying_the_server_did_not_decide_again.json": {
        "every_accepted_record_required": False,
        "record": {"run_statement_case": "iac/statement_saying_the_server_did_not_decide_again"},
    },
    "iac/verification_report_runtime_check_statement_not_deciding_again_a_record_that_holds_none.json": {
        "every_accepted_record_required": False,
        "record": {
            "run_statement_case": "iac/statement_saying_the_server_did_not_decide_again_a_record_that_holds_none"
        },
    },
    "iac/verification_report_runtime_check_statement_saying_the_server_decided_again_a_record_that_holds_none.json": {
        "every_accepted_record_required": False,
        "record": {"run_statement_case": "iac/statement_saying_the_server_decided_again_a_record_that_holds_none"},
    },
    "iac/verification_report_record_listed_as_an_earlier_copy_reads_its_own_entry.json": {
        "every_accepted_record_required": False,
        "record": {"run_statement_case": "iac/statement_listing_the_record_as_an_earlier_accepted_copy"},
    },
    **{
        f"iac/verification_report_record_refused_for_{reason}.json": {
            "every_accepted_record_required": False,
            "record": {"run_statement_case": f"iac/statement_listing_the_record_as_refused_for_{reason}"},
        }
        for reason in sorted(POLICY_RESULTS_REFUSALS)
    },
    **{
        f"iac/verification_report_scanned_record_refused_for_{reason}.json": {
            "every_accepted_record_required": False,
            "record": {"run_statement_case": f"iac/statement_listing_the_scanned_record_as_refused_for_{reason}"},
        }
        for reason in sorted(SCANNER_RESULTS_REFUSALS)
    },
    "iac/verification_report_run_statement_of_a_run_whose_kept_file_storage_was_not_attested.json": {
        "every_accepted_record_required": False,
        "record": {"run_statement_case": "iac/statement_of_a_run_whose_kept_file_storage_was_not_attested"},
    },
    "iac/verification_report_run_statement_of_a_run_that_had_no_kept_file_storage.json": {
        "every_accepted_record_required": False,
        "record": {"run_statement_case": "iac/statement_of_a_run_that_had_no_kept_file_storage"},
    },
    "iac/verification_report_run_statement_counting_no_scanner_results_of_a_scanned_record.json": {
        "every_accepted_record_required": False,
        "record": {
            "run_statement_case": "iac/statement_saying_the_server_counted_no_scanner_results_of_a_scanned_record"
        },
    },
    "iac/verification_report_run_statement_counting_scanner_results_of_a_record_that_holds_none.json": {
        "every_accepted_record_required": False,
        "record": {
            "run_statement_case": "iac/statement_saying_the_server_counted_scanner_results_of_a_record_that_holds_none"
        },
    },
    "iac/verification_report_tracked_run_scanned_with_its_run_statement.json": {
        "every_accepted_record_required": False,
        "record": {"vector": "iac/tracked_run_scanned_with_the_served_mapping.json"},
        "run_statement": {"vector": "iac/tracked_run_scanned_with_the_served_mapping.json"},
    },
    "iac/verification_report_record_the_server_received_and_did_not_check.json": {
        "every_accepted_record_required": False,
        "record": {"run_statement_case": "iac/statement_listing_the_record_as_not_checked"},
    },
    "iac/verification_report_local_run_runtime_check.json": {
        "every_accepted_record_required": False,
        "record": {"vector": "iac/local_run_runtime_check.json"},
    },
    "iac/verification_report_tracked_run_runtime_check_without_its_run_statement.json": {
        "every_accepted_record_required": False,
        "record": {"vector": "iac/tracked_run_runtime_check.json"},
    },
    "iac/verification_report_tracked_run_runtime_check_with_its_run_statement.json": {
        "every_accepted_record_required": False,
        "record": {"vector": "iac/tracked_run_runtime_check.json"},
        "run_statement": {"vector": "iac/tracked_run_runtime_check.json"},
    },
    "iac/verification_report_runtime_check_with_a_drift_check_with_its_run_statement.json": {
        "every_accepted_record_required": False,
        "record": {"vector": "iac/tracked_run_runtime_check_with_a_drift_check.json"},
        "run_statement": {"vector": "iac/tracked_run_runtime_check_with_a_drift_check.json"},
    },
    "iac/verification_report_runtime_check_missed_instance_with_its_run_statement.json": {
        "every_accepted_record_required": False,
        "record": {"vector": "iac/tracked_run_runtime_check_missed_instance.json"},
        "run_statement": {"vector": "iac/tracked_run_runtime_check_missed_instance.json"},
    },
    "iac/verification_report_runtime_check_failed_and_missed_instance_with_its_run_statement.json": {
        "every_accepted_record_required": False,
        "record": {"vector": "iac/tracked_run_runtime_check_failed_and_missed_instance.json"},
        "run_statement": {"vector": "iac/tracked_run_runtime_check_failed_and_missed_instance.json"},
    },
    "iac/verification_report_runtime_check_read_before_the_applied_identities_with_its_run_statement.json": {
        "every_accepted_record_required": False,
        "record": {"vector": "iac/tracked_run_runtime_check_read_before_the_applied_identities.json"},
        "run_statement": {"vector": "iac/tracked_run_runtime_check_read_before_the_applied_identities.json"},
    },
    "iac/verification_report_runtime_check_without_a_cloud_identifier_with_its_run_statement.json": {
        "every_accepted_record_required": False,
        "record": {"vector": "iac/tracked_run_runtime_check_without_a_cloud_identifier.json"},
        "run_statement": {"vector": "iac/tracked_run_runtime_check_without_a_cloud_identifier.json"},
    },
    "iac/verification_report_runtime_check_withheld_beside_a_passing_resource_with_its_run_statement.json": {
        "every_accepted_record_required": False,
        "record": {"vector": "iac/tracked_run_runtime_check_withheld_beside_a_passing_resource.json"},
        "run_statement": {"vector": "iac/tracked_run_runtime_check_withheld_beside_a_passing_resource.json"},
    },
    "iac/verification_report_runtime_check_no_applied_identities_with_its_run_statement.json": {
        "every_accepted_record_required": False,
        "record": {"vector": "iac/tracked_run_runtime_check_no_applied_identities.json"},
        "run_statement": {"vector": "iac/tracked_run_runtime_check_no_applied_identities.json"},
    },
    f"iac/verification_report_runtime_check_{_OLDER}_with_its_run_statement.json": {
        "every_accepted_record_required": False,
        "record": {"vector": f"iac/tracked_run_runtime_check_{_OLDER}.json"},
        "run_statement": {"vector": f"iac/tracked_run_runtime_check_{_OLDER}.json"},
    },
    "iac/verification_report_runtime_check_empty_reading_with_its_run_statement.json": {
        "every_accepted_record_required": False,
        "record": {"vector": "iac/tracked_run_runtime_check_empty_reading.json"},
        "run_statement": {"vector": "iac/tracked_run_runtime_check_empty_reading.json"},
    },
    "iac/verification_report_runtime_check_empty_reading_no_selected_type_with_its_run_statement.json": {
        "every_accepted_record_required": False,
        "record": {"vector": "iac/tracked_run_runtime_check_empty_reading_no_selected_type.json"},
        "run_statement": {"vector": "iac/tracked_run_runtime_check_empty_reading_no_selected_type.json"},
    },
    "iac/verification_report_local_run_runtime_check_empty_reading.json": {
        "every_accepted_record_required": False,
        "record": {"vector": "iac/local_run_runtime_check_empty_reading.json"},
    },
    "iac/verification_report_local_run_runtime_check_without_its_evaluation_files.json": {
        "every_accepted_record_required": False,
        "record": {"vector": "iac/local_run_runtime_check.json"},
        "without_evaluation_files": True,
    },
    "iac/verification_report_tracked_run_runtime_check_without_its_evaluation_files_with_its_run_statement.json": {
        "every_accepted_record_required": False,
        "record": {"vector": "iac/tracked_run_runtime_check.json"},
        "run_statement": {"vector": "iac/tracked_run_runtime_check.json"},
        "without_evaluation_files": True,
    },
    "iac/verification_report_runtime_check_without_its_evaluation_files_with_a_run_statement_that_does_not_hold.json": {
        "every_accepted_record_required": False,
        "record": {"vector": "iac/local_run_runtime_check.json"},
        "run_statement": {"vector": "iac/tracked_run_runtime_check.json"},
        "without_evaluation_files": True,
    },
    "iac/verification_report_local_run_runtime_check_without_its_evaluation_files_with_a_record_that_differs.json": {
        "every_accepted_record_required": False,
        "record": {"vector": "iac/local_run_runtime_check.json"},
        "without_evaluation_files": True,
        "other_records": [
            {"vector": "iac/local_run_runtime_check.json", "last_stage": "plan", "set": OTHER_PROJECT_DIRECTORY}
        ],
    },
    "iac/verification_report_run_statement_that_does_not_hold_with_a_record_that_differs.json": {
        "every_accepted_record_required": False,
        "record": {"vector": "iac/local_run_runtime_check.json"},
        "run_statement": {"vector": "iac/tracked_run_runtime_check.json"},
        "other_records": [
            {"vector": "iac/local_run_runtime_check.json", "last_stage": "plan", "set": OTHER_PROJECT_DIRECTORY}
        ],
    },
    "iac/verification_report_tracked_run_runtime_check_without_its_resolution_files_with_its_run_statement.json": {
        "every_accepted_record_required": False,
        "record": {"vector": "iac/tracked_run_runtime_check.json"},
        "run_statement": {"vector": "iac/tracked_run_runtime_check.json"},
        "without_resolution_files": True,
    },
    "image/verification_report_build.json": {
        "every_accepted_record_required": False,
        "record": {"vector": "image/local_run_build.json"},
    },
    "image/verification_report_build_with_vulnerability_scans.json": {
        "every_accepted_record_required": False,
        "record": {"vector": "image/local_run_build_scanned.json"},
    },
    "image/verification_report_run_statement_naming_the_upload_that_exceeded_the_budget.json": {
        "every_accepted_record_required": False,
        "record": {"run_statement_case": "image/statement_naming_the_upload_that_exceeded_the_run_upload_budget"},
    },
    "image/verification_report_tracked_run_build_with_its_run_statement.json": {
        "every_accepted_record_required": False,
        "record": {"vector": "image/tracked_run_build.json"},
        "run_statement": {"vector": "image/tracked_run_build.json"},
    },
    "image/verification_report_tracked_run_deploy_with_its_run_statement.json": {
        "every_accepted_record_required": False,
        "record": {"vector": "image/tracked_run_deploy_rolled_out.json"},
        "run_statement": {"vector": "image/tracked_run_deploy_rolled_out.json"},
    },
    "image/verification_report_tracked_run_deploy_accepted_by_its_digest_with_its_run_statement.json": {
        "every_accepted_record_required": False,
        "record": {"vector": "image/tracked_run_deploy_accepted_by_its_digest.json"},
        "run_statement": {"vector": "image/tracked_run_deploy_accepted_by_its_digest.json"},
    },
    "image/verification_report_tracked_run_deploy_accepted_by_its_digest_with_a_scan_with_its_run_statement.json": {
        "every_accepted_record_required": False,
        "record": {"vector": "image/tracked_run_deploy_accepted_by_its_digest_with_a_scan.json"},
        "run_statement": {"vector": "image/tracked_run_deploy_accepted_by_its_digest_with_a_scan.json"},
    },
    "image/verification_report_local_run_external_scan.json": {
        "every_accepted_record_required": False,
        "record": {"vector": "image/local_run_external_scan.json"},
    },
    "image/verification_report_tracked_run_external_scan_with_its_run_statement.json": {
        "every_accepted_record_required": False,
        "record": {"vector": "image/tracked_run_external_scan.json"},
        "run_statement": {"vector": "image/tracked_run_external_scan.json"},
    },
    **APPROVAL_AUTHORSHIP_REPORT_VECTORS,
    **UNIT_RECORDS_REPORT_VECTORS,
}


@dataclass(frozen=True)
class ReportSource:
    """What a report of the vectors is written from: the record, the files it kept as a reader gives them, its paths
    before packaging (None for a record not packaged), the statement's envelope (None when none is given) and the
    reader's trust set: Iltero's keys, and the operator's trust file when the reader is given one."""

    record: CAR
    files: KeptFiles
    unpackaged_paths: Mapping[str, str] | None
    statement: bytes | None
    iltero: TrustFile
    operator: OperatorSigningKeys | None
    other_records: tuple[CAR, ...]
    every_accepted_record_required: bool
    records_given_with_a_wrong_file: tuple[str, ...]
    records_not_read: tuple[str, ...]


def vector_reader_trust_file(keys: Mapping[str, SigningKey]) -> TrustFile:
    """The trust file a reader of the vectors holds as Iltero's: ``keys`` (the keys of
    ``signing_keys/development.json``, with the run statement keys of ``signing_keys/run_statements.json`` for a
    reader of a statement) and the digest of ``signing_keys/development.json``, the trust data every vector record's
    stages name. The run statement keys are
    kept in a file of their own so that signing the statements again never changes the records; a real reader's file
    is one file (``trust.read_trust_file``)."""
    return TrustFile(keys, digest(VECTOR_SIGNING_KEYS_FILE.read_bytes()))


def run_statement_case(path: str) -> dict[str, Any]:
    """The run statement case ``<change type>/<name>``, of ``run_statements_valid`` or ``run_statements_invalid``."""
    change_type, name = path.split("/")
    for folder, change_type_of_file, file in run_statement_case_paths():
        if change_type_of_file != change_type:
            continue
        cases = json.loads((VECTORS / folder / change_type / file).read_text(encoding="utf-8"))
        found: dict[str, Any] | None = next((case for case in cases if case["name"] == name), None)
        if found is not None:
            return found
    raise KeyError(f"the vectors hold no run statement case {path}")


def _statement_case_source(path: str, unit_records: Mapping[str, Any]) -> ReportSource:
    """What the report of the record of the run statement case ``path`` is written from, read with its statement and
    the unit records ``unit_records`` gives (``_unit_records_given``)."""
    case = run_statement_case(path)
    record = case_record(case)
    files = case_kept_files(case)
    envelope = json.dumps(case["envelope"]).encode("utf-8")
    trust = vector_trust_sets(RUN_STATEMENT_TRUST_SETS)[case["trust_set"]]
    return ReportSource(
        record, files, case.get("unpackaged_paths"), envelope, vector_reader_trust_file(trust), None, **unit_records
    )


def _unit_records_given(source: Mapping[str, Any]) -> dict[str, Any]:
    """The other records of the unit ``source`` gives its report, whether the report requires every accepted record, the
    digests of the accepted records the reader was given another file for, and those it left unread."""
    return {
        "other_records": tuple(written_record(spec) for spec in source.get("other_records", ())),
        "every_accepted_record_required": source["every_accepted_record_required"],
        "records_given_with_a_wrong_file": tuple(
            record_digest_of(written_record(spec)) for spec in source.get("records_given_with_a_wrong_file", ())
        ),
        "records_not_read": tuple(
            record_digest_of(written_record(spec)) for spec in source.get("records_not_read", ())
        ),
    }


def report_source(change_type: str, source: Mapping[str, Any]) -> ReportSource:
    """What the report of ``source``, a source of ``change_type`` the module describes, is written from."""
    named = source["record"]
    unit_records = _unit_records_given(source)
    if "run_statement_case" in named:
        return _statement_case_source(named["run_statement_case"], unit_records)
    if "case" in named:
        case = valid_case(change_type, named["case"])
        document = case_document(case)
        files = reader_kept_files(document, kept_files_of_case(case))
    else:
        document = json.loads((VECTORS / "records" / named["vector"]).read_text(encoding="utf-8"))
        files = reader_kept_files(document, kept_files_of(named["vector"]))
    if source.get("without_evaluation_files"):
        files = replace(files, evaluation_files={})
    if source.get("without_resolution_files"):
        files = replace(files, resolution_files={})
    given = source.get("run_statement")
    statement = None if given is None else (VECTORS / "run_statements" / given["vector"]).read_bytes()
    record = CAR.model_validate(document, context={SKIP_INTEGRITY_CHECKS: True})
    if source.get("operator_trust_file"):
        operator = parse_operator_signing_keys((VECTORS / "signing_keys" / "operator.json").read_bytes())
        development = read_trust_file(VECTOR_SIGNING_KEYS_FILE.read_bytes(), development=True)
        return ReportSource(record, files, None, statement, development, operator, **unit_records)
    return ReportSource(
        record, files, None, statement, vector_reader_trust_file(run_statement_vector_keys()), None, **unit_records
    )


def vector_report(change_type: str, source: Mapping[str, Any], signature_check: SignatureCheck) -> VerificationReport:
    """The verification report of ``source``, a source of ``change_type``, checking signatures with
    ``signature_check``; the reader's own checks of the vector records hold."""
    given = report_source(change_type, source)
    return verification_report(
        given.record,
        given.files,
        reader_checks_hold=True,
        unpackaged_paths=given.unpackaged_paths,
        statement=given.statement,
        iltero=given.iltero,
        operator=given.operator,
        other_records=given.other_records,
        every_accepted_record_required=given.every_accepted_record_required,
        records_given_with_a_wrong_file=given.records_given_with_a_wrong_file,
        records_not_read=given.records_not_read,
        signature_check=signature_check,
        verifier_version=REPORT_VERIFIER_VERSION,
        verified_at=REPORT_VERIFIED_AT,
    ).report
