"""Checks that the built wheel, installed alone, reproduces the conformance vectors a verifier reads.

CI runs this with ``python -I`` outside the checkout, in a new environment holding the locked packages and the wheel
(see the ``build`` job). It refuses to run unless ``iltero_schemas`` is the installed copy, lists every folder of the
wheel's vector root, and refuses unless each is checked here, read through a checked folder, or listed as producer-only.
It uses no network and nothing of ``tests/``.

``python -I`` keeps this script's own folder off the import path, so the script adds it before it imports the modules
that hold the checks (``wheel_check_support`` and the ``wheel_checks_*`` files beside it).
"""

from __future__ import annotations

import sys
import sysconfig
from collections.abc import Callable
from pathlib import Path

sys.path.append(str(Path(__file__).resolve().parent))

from wheel_check_support import NOTES, NotReproducedError  # noqa: E402
from wheel_checks_kept import (  # noqa: E402
    check_kept_assertion_applicability,
    check_kept_attestations,
    check_kept_build_metadata,
    check_kept_bundles,
    check_kept_files,
    check_kept_identities,
    check_kept_inputs,
    check_kept_plans,
    check_kept_sent_documents,
    check_plan_stage_recounts,
    check_replan_recounts,
    check_runtime_scanner_evidence,
    check_scanner_evidence,
    check_served_exceptions_kept,
)
from wheel_checks_numbered_files import check_runtime_evaluation_files, check_runtime_resolution_files  # noqa: E402
from wheel_checks_readers import (  # noqa: E402
    check_apply_job_timing,
    check_arguments_left_out,
    check_arguments_that_refer_to_a_resource,
    check_assertion_applicability,
    check_assertion_origins,
    check_attestations_and_build_metadata,
    check_external_scans,
    check_identity_resolution,
    check_policy_results,
    check_scan_documents_invalid,
    check_scanner_results_not_required,
    check_scanner_verdicts,
    check_sent_document_splits,
    check_sent_documents,
    check_subject_keys,
    check_values_only_a_server_supplies,
)
from wheel_checks_records import (  # noqa: E402
    check_attached_build_records,
    check_documents,
    check_records,
    check_reports_expected,
    check_scanner_check_mapping_descriptors,
)
from wheel_checks_rules import (  # noqa: E402
    check_assertions_invalid,
    check_canonical,
    check_redaction_problems,
    check_vulnerability_scans,
)
from wheel_checks_signed import (  # noqa: E402
    check_admission,
    check_audit_package_archives,
    check_audit_package_populations,
    check_audit_package_reissues,
    check_audit_package_runs,
    check_audit_package_tables,
    check_audit_packages,
    check_csv_files,
    check_run_lists,
    check_run_statement_reissues,
    check_run_statements,
    check_unsigned_audit_packages,
)
from wheel_checks_unit_records import check_evaluation_inputs, check_unit_records  # noqa: E402

import iltero_schemas  # noqa: E402
from iltero_schemas.vectors.paths import VECTORS  # noqa: E402

# What each check covers, by the vector folders it reads.
CHECKS: tuple[tuple[tuple[str, ...], Callable[[], None]], ...] = (
    (("reports_expected", "reports"), check_reports_expected),
    (("records_invalid", "records_valid", "records_integrity_failed"), check_records),
    (
        (
            "reports_invalid",
            "contexts_invalid",
            "identities_invalid",
            "identities_valid",
            "local_exceptions_invalid",
            "served_exceptions_invalid",
            "scanner_check_mappings_invalid",
            "scanner_check_mappings_project_invalid",
            "scanner_check_mappings_served_invalid",
        ),
        check_documents,
    ),
    (("kept_assertion_applicability",), check_kept_assertion_applicability),
    (("kept_bundles",), check_kept_bundles),
    (("kept_identities",), check_kept_identities),
    (("kept_inputs",), check_kept_inputs),
    (("kept_plans",), check_kept_plans),
    (("arguments_left_out",), check_arguments_left_out),
    (("arguments_that_refer_to_a_resource",), check_arguments_that_refer_to_a_resource),
    (("plan_stage_recounts",), check_plan_stage_recounts),
    (("replan_recounts",), check_replan_recounts),
    (("kept_sent_documents",), check_kept_sent_documents),
    (("scan_documents_invalid",), check_scan_documents_invalid),
    (("sent_document_splits",), check_sent_document_splits),
    (("kept_build_metadata",), check_kept_build_metadata),
    (("evaluation_inputs",), check_evaluation_inputs),
    (("unit_records",), check_unit_records),
    (("kept_attestations",), check_kept_attestations),
    (("kept_files",), check_kept_files),
    (("served_exceptions_kept",), check_served_exceptions_kept),
    (("scanner_evidence",), check_scanner_evidence),
    (("scanner_evidence",), check_runtime_scanner_evidence),
    (("canonical",), check_canonical),
    (("assertions_invalid",), check_assertions_invalid),
    (("redaction_problems", "evaluation_input_redaction"), check_redaction_problems),
    (("vulnerability_findings", "vulnerability_exceptions"), check_vulnerability_scans),
    (("attached_build_records", "attached_build_records_invalid"), check_attached_build_records),
    (
        ("scanner_check_mapping_descriptors", "scanner_check_mapping_descriptors_invalid"),
        check_scanner_check_mapping_descriptors,
    ),
    (("run_statements", "run_statements_valid", "run_statements_invalid"), check_run_statements),
    (("run_statement_reissues",), check_run_statement_reissues),
    (("run_lists_valid", "run_lists_invalid", "run_list_reissues", "run_list_chains"), check_run_lists),
    (("audit_packages", "audit_packages_valid", "audit_packages_invalid"), check_audit_packages),
    (("audit_package_archives",), check_audit_package_archives),
    (("unsigned_audit_package_archives", "unsigned_audit_package_statements"), check_unsigned_audit_packages),
    (("audit_package_reissues",), check_audit_package_reissues),
    (
        ("audit_package_runs", "audit_package_with_cited_files", "audit_packages_with_given_files"),
        check_audit_package_runs,
    ),
    (("audit_packages_with_run_lists",), check_audit_package_populations),
    (("audit_package_population_tables", "audit_package_period_reports"), check_audit_package_tables),
    (("csv_files",), check_csv_files),
    (("admission",), check_admission),
    (
        ("opa_output", "evaluation_fields", "policy_result_differences", "input_event_ties", "served_input_parts"),
        check_policy_results,
    ),
    (("identity_resolution",), check_identity_resolution),
    (("external_scans",), check_external_scans),
    (("attestations", "buildx"), check_attestations_and_build_metadata),
    (("sent_documents_valid", "sent_documents_invalid"), check_sent_documents),
    (("subjects",), check_subject_keys),
    (("apply_job_timing",), check_apply_job_timing),
    (("assertion_origins",), check_assertion_origins),
    (("assertion_applicability",), check_assertion_applicability),
    (("scanner_results_not_required",), check_scanner_results_not_required),
    (("values_only_a_server_supplies",), check_values_only_a_server_supplies),
    (("scanner_verdicts",), check_scanner_verdicts),
    (
        ("runtime_evaluation_files", "runtime_evaluation_files_invalid", "numbered_files"),
        check_runtime_evaluation_files,
    ),
    (("runtime_resolution_files", "runtime_resolution_files_invalid"), check_runtime_resolution_files),
)
# Folders no case of its own reproduces, each with the checked folder whose cases read it.
READ_THROUGH: dict[str, str] = {
    "assertions": "assertion_applicability",
    "contexts": "contexts_invalid",
    "events": "assertion_origins",
    "identities": "identities_valid",
    "records": "records_valid",
    "run_lists": "run_lists_valid",
    "scanner_check_mappings": "scanner_check_mapping_descriptors",
    "scanner_observations": "scanner_verdicts",
    "scanner_reports": "scanner_verdicts",
    "served_exceptions": "served_exceptions_kept",
    "signing_keys": "run_statements",
}
# Folders only a program that writes, signs, compiles or evaluates reads, never a verifier of a record.
PRODUCER_ONLY_FOLDERS = frozenset(
    {
        "compiler", "display_words", "evaluation", "opa",
        "raw_plans", "raw_states", "redaction", "run_digest_keys", "saved_plans",
        "scanner_run_fills",
    }
)  # fmt: skip


def installed_copy_refusal(module_file: str, purelib: str) -> str | None:
    """The refusal when ``module_file`` is not under ``purelib``, the interpreter's installed packages, else None."""
    if Path(module_file).resolve().is_relative_to(Path(purelib).resolve()):
        return None
    return "the contract is not the installed wheel"


def unlisted_folders(folders: set[str]) -> list[str]:
    """The folders of the vector root that are checked, read through a checked folder, or producer-only: none of
    them; sorted."""
    checked = {folder for folders_of, _ in CHECKS for folder in folders_of}
    return sorted(folders - checked - set(READ_THROUGH) - PRODUCER_ONLY_FOLDERS)


def main() -> int:
    refusal = installed_copy_refusal(iltero_schemas.__file__, sysconfig.get_paths()["purelib"])
    if refusal is not None:
        print(refusal, file=sys.stderr)
        return 1
    folders = {node.name for node in VECTORS.iterdir() if node.is_dir() and node.name != "__pycache__"}
    left_out = unlisted_folders(folders)
    if left_out:
        for folder in left_out:
            print(
                f"vector folder {folder} is neither checked nor listed as read through or producer-only",
                file=sys.stderr,
            )
        return 1
    try:
        for _, check in CHECKS:
            check()
    except NotReproducedError as refused:
        print(refused, file=sys.stderr)
        return 1
    for note in NOTES:
        print(note)
    print(f"the installed wheel reproduces the vectors of {len(CHECKS)} checks")
    return 0


if __name__ == "__main__":
    sys.exit(main())
