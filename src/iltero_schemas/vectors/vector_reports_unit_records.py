"""The verification reports of the vectors that compare a record with the other records of its unit: the records
written after its earlier stages, records that disagree, and whether every record the run statement accepts for the
unit is required and given. Each source is described in ``vector_reports``."""

from __future__ import annotations

from collections.abc import Mapping
from typing import Any

from iltero_schemas.models.common.report_unit_records import MAX_UNIT_RECORDS
from iltero_schemas.vectors.unit_record_cases import earlier_record_variant

__all__ = ["OTHER_PROJECT_DIRECTORY", "UNIT_RECORDS_REPORT_VECTORS"]

# A change to a record's subject that makes it disagree with the records that keep the sample's project directory.
OTHER_PROJECT_DIRECTORY = {"/subject/project_directory": "another/directory"}

UNIT_RECORDS_REPORT_VECTORS: Mapping[str, Mapping[str, Any]] = {
    "image/verification_report_tracked_run_deploy_with_the_records_written_after_its_earlier_stages.json": {
        "every_accepted_record_required": False,
        "record": {"vector": "image/tracked_run_deploy_rolled_out.json"},
        "run_statement": {"vector": "image/tracked_run_deploy_rolled_out.json"},
        "other_records": [
            {"vector": "image/tracked_run_deploy_rolled_out.json", "last_stage": "pre_deploy", "set": {}},
            {"vector": "image/tracked_run_deploy_rolled_out.json", "last_stage": "post_deploy", "set": {}},
        ],
    },
    "image/verification_report_tracked_run_deploy_with_its_earlier_records_given_the_other_way_round.json": {
        "every_accepted_record_required": False,
        "record": {"vector": "image/tracked_run_deploy_rolled_out.json"},
        "run_statement": {"vector": "image/tracked_run_deploy_rolled_out.json"},
        "other_records": [
            {"vector": "image/tracked_run_deploy_rolled_out.json", "last_stage": "post_deploy", "set": {}},
            {"vector": "image/tracked_run_deploy_rolled_out.json", "last_stage": "pre_deploy", "set": {}},
        ],
    },
    "image/verification_report_tracked_run_deploy_with_an_earlier_record_that_holds_a_stage_differently.json": {
        "every_accepted_record_required": False,
        "record": {"vector": "image/tracked_run_deploy_rolled_out.json"},
        "run_statement": {"vector": "image/tracked_run_deploy_rolled_out.json"},
        "other_records": [
            {
                "vector": "image/tracked_run_deploy_rolled_out.json",
                "last_stage": "pre_deploy",
                "set": {"/stages/pre_deploy/observed_at": "2027-01-01T00:00:00.000Z"},
            },
        ],
    },
    "image/verification_report_tracked_run_deploy_with_another_record_of_its_last_stage_that_differs.json": {
        "every_accepted_record_required": False,
        "record": {"vector": "image/tracked_run_deploy_rolled_out.json"},
        "run_statement": {"vector": "image/tracked_run_deploy_rolled_out.json"},
        "other_records": [
            {
                "vector": "image/tracked_run_deploy_rolled_out.json",
                "last_stage": "post_verify",
                "set": {
                    "/stages/post_verify/observed_at": "2026-11-10T09:05:31.000Z",
                    "/stages/post_verify/reference_time/value": "2026-11-10T09:05:31.000Z",
                },
            },
        ],
    },
    "image/verification_report_tracked_run_deploy_with_an_earlier_record_whose_evidence_entry_differs.json": {
        "every_accepted_record_required": False,
        "record": {"vector": "image/tracked_run_deploy_rolled_out.json"},
        "run_statement": {"vector": "image/tracked_run_deploy_rolled_out.json"},
        "other_records": [
            {
                "vector": "image/tracked_run_deploy_rolled_out.json",
                "last_stage": "pre_deploy",
                "set": {"/evidence_refs/0/collector/version": "9.9.9"},
            },
        ],
    },
    "image/verification_report_tracked_run_deploy_with_an_earlier_record_that_keeps_an_evidence_entry_it_lacks.json": {
        "every_accepted_record_required": False,
        "record": {"vector": "image/tracked_run_deploy_rolled_out.json"},
        "run_statement": {"vector": "image/tracked_run_deploy_rolled_out.json"},
        "other_records": [
            {
                "vector": "image/tracked_run_deploy_rolled_out.json",
                "last_stage": "pre_deploy",
                "set": {
                    "/evidence_refs/-": {
                        "canonicalization": None,
                        "collected_at": "2026-11-10T09:03:00.000Z",
                        "collector": {"tool": "iltero", "version": "0.1.0"},
                        "digest": "sha256:" + "5" * 64,
                        "media_type": "application/json",
                        "path": "zzz/added.json",
                        "redaction_policy": None,
                        "ref_id": "added.json",
                        "size_bytes": 2,
                        "source": None,
                    }
                },
            },
        ],
    },
    "image/verification_report_tracked_run_deploy_with_an_earlier_record_whose_project_directory_differs.json": {
        "every_accepted_record_required": False,
        "record": {"vector": "image/tracked_run_deploy_rolled_out.json"},
        "run_statement": {"vector": "image/tracked_run_deploy_rolled_out.json"},
        "other_records": [
            {
                "vector": "image/tracked_run_deploy_rolled_out.json",
                "last_stage": "pre_deploy",
                "set": {"/subject/project_directory": "another/directory"},
            },
        ],
    },
    "image/verification_report_tracked_run_deploy_with_an_earlier_record_that_names_another_change_part.json": {
        "every_accepted_record_required": False,
        "record": {"vector": "image/tracked_run_deploy_rolled_out.json"},
        "run_statement": {"vector": "image/tracked_run_deploy_rolled_out.json"},
        "other_records": [
            {
                "vector": "image/tracked_run_deploy_rolled_out.json",
                "last_stage": "post_deploy",
                "set": {"/change/digest": "sha256:" + "1" * 64},
            },
        ],
    },
    "image/verification_report_local_run_deploy_with_an_earlier_record_whose_project_directory_differs.json": {
        "every_accepted_record_required": False,
        "record": {"vector": "image/local_run_deploy_rolled_out.json"},
        "other_records": [
            {
                "vector": "image/local_run_deploy_rolled_out.json",
                "last_stage": "pre_deploy",
                "set": OTHER_PROJECT_DIRECTORY,
            }
        ],
    },
    "image/verification_report_tracked_run_deploy_without_its_run_statement_with_an_earlier_record_that_differs.json": {
        "every_accepted_record_required": False,
        "record": {"vector": "image/tracked_run_deploy_rolled_out.json"},
        "other_records": [
            {
                "vector": "image/tracked_run_deploy_rolled_out.json",
                "last_stage": "pre_deploy",
                "set": {"/stages/pre_deploy/observed_at": "2027-01-01T00:00:00.000Z"},
            },
        ],
    },
    "image/verification_report_tracked_run_deploy_disagreeing_with_a_record_its_run_statement_counts.json": {
        "every_accepted_record_required": False,
        "record": {"run_statement_case": "image/statement_counting_an_earlier_record_the_deploy_record_disagrees_with"},
        "other_records": [
            {
                "vector": "image/tracked_run_deploy_rolled_out.json",
                "last_stage": "pre_deploy",
                "set": OTHER_PROJECT_DIRECTORY,
            }
        ],
    },
    "image/verification_report_tracked_run_deploy_with_every_accepted_record_of_its_unit_given.json": {
        "record": {"run_statement_case": "image/statement_listing_the_earlier_records_the_deploy_record_follows"},
        "every_accepted_record_required": True,
        "other_records": [
            {"vector": "image/tracked_run_deploy_rolled_out.json", "last_stage": "pre_deploy", "set": {}},
            {"vector": "image/tracked_run_deploy_rolled_out.json", "last_stage": "post_deploy", "set": {}},
        ],
    },
    "image/verification_report_tracked_run_deploy_with_an_accepted_record_of_its_unit_not_given.json": {
        "record": {"run_statement_case": "image/statement_listing_the_earlier_records_the_deploy_record_follows"},
        "every_accepted_record_required": True,
        "other_records": [
            {"vector": "image/tracked_run_deploy_rolled_out.json", "last_stage": "pre_deploy", "set": {}}
        ],
    },
    "image/verification_report_tracked_run_deploy_with_no_other_accepted_record_of_its_unit_given.json": {
        "record": {"run_statement_case": "image/statement_listing_the_earlier_records_the_deploy_record_follows"},
        "every_accepted_record_required": True,
    },
    "image/verification_report_tracked_run_deploy_with_a_wrong_file_given_for_an_accepted_record.json": {
        "record": {"run_statement_case": "image/statement_listing_the_earlier_records_the_deploy_record_follows"},
        "every_accepted_record_required": True,
        "other_records": [
            {"vector": "image/tracked_run_deploy_rolled_out.json", "last_stage": "pre_deploy", "set": {}}
        ],
        "records_given_with_a_wrong_file": [
            {"vector": "image/tracked_run_deploy_rolled_out.json", "last_stage": "post_deploy", "set": {}}
        ],
    },
    "image/verification_report_tracked_run_deploy_without_requiring_every_accepted_record_of_its_unit.json": {
        "every_accepted_record_required": False,
        "record": {"run_statement_case": "image/statement_listing_the_earlier_records_the_deploy_record_follows"},
        "other_records": [
            {"vector": "image/tracked_run_deploy_rolled_out.json", "last_stage": "pre_deploy", "set": {}}
        ],
    },
    "image/verification_report_tracked_run_deploy_disagreeing_and_missing_an_accepted_record.json": {
        "record": {"run_statement_case": "image/statement_counting_an_earlier_record_the_deploy_record_disagrees_with"},
        "every_accepted_record_required": True,
        "other_records": [
            {
                "vector": "image/tracked_run_deploy_rolled_out.json",
                "last_stage": "pre_deploy",
                "set": OTHER_PROJECT_DIRECTORY,
            }
        ],
    },
    "image/verification_report_local_run_deploy_requiring_every_accepted_record_with_no_run_statement.json": {
        "record": {"vector": "image/local_run_deploy_rolled_out.json"},
        "every_accepted_record_required": True,
    },
    "image/verification_report_tracked_run_deploy_with_more_accepted_records_of_its_unit_than_a_verifier_reads.json": {
        "record": {"run_statement_case": "image/statement_listing_more_accepted_records_than_a_verifier_reads"},
        "every_accepted_record_required": True,
        "other_records": [
            {"vector": "image/tracked_run_deploy_rolled_out.json", "last_stage": "pre_deploy", "set": {}},
            {"vector": "image/tracked_run_deploy_rolled_out.json", "last_stage": "post_deploy", "set": {}},
            *(earlier_record_variant(number) for number in range(1, MAX_UNIT_RECORDS - 1)),
        ],
        "records_not_read": [
            earlier_record_variant(number) for number in range(MAX_UNIT_RECORDS - 1, MAX_UNIT_RECORDS + 2)
        ],
    },
}
