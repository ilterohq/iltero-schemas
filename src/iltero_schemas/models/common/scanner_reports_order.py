"""The order a verifier takes the results of the ``scanner_reports`` property in: the first that holds for a record is
its result (``models.common.report_results.scanner_reports_result``)."""

from __future__ import annotations

from iltero_schemas.models.common.verification_states import VerificationState

__all__ = ["SCANNER_REPORTS_RESULT_ORDER"]

# The results a verifier gives the ``scanner_reports`` property
# (``models.common.report_results.scanner_reports_result``), the first that holds in this order.
# kept_files_do_not_give_the_verdicts: a scanner evaluation, or the vulnerability findings of an image, does not follow
# from the files its stage kept. other_scanner_named: a report of a scanner the Iltero CLI ran names a release, platform
# or digest the scanner pin does not give (``models.common.pinned_scanner``). unknown_scanner_pin: a stage names a
# scanner pin that neither this release of the contract nor an earlier one shipped, and no verified run statement holds
# it. scanner_requirement_not_met: a group of scanners the stage requires gave only gaps for a check and subject.
# scanner_requirement_not_met_for_a_platform_image: no scanner of a group the stage requires read a platform image of
# the image. run_opened_locally: an image deploy of a run the tool opened, so no server accepted a build whose scans it
# reads. scanner_filters_stated_by_record: a kept Trivy report of an image the pipeline ran, which does not show the
# settings it ran with. vulnerability_database_stated_by_record: a kept report of an image in a run the tool opened,
# whose databases no server served. Both come before ran_by_pipeline, so a report of a local image shows them.
# ran_by_pipeline: a kept report the pipeline ran, the pipeline's word. ran_under_another_scanner_pin: a stage relies on
# scanner runs made under another scanner pin than the one this package ships, so they were not compared with it; only
# the record, or a run statement that holds the pin, says which release ran. ran_by_iltero_cli: every kept report the
# Iltero CLI ran, the record's word, each naming the pinned release. report_of_deployed_resources: a runtime check's
# evaluations are decided from a report of the deployed resources that the pipeline's job produced, which only the
# record says. empty_reading: the pipeline said the scanner wrote no report, so the record keeps the empty list in its
# place. not_in_activity: the record's activity reads no scanner report. no_scanner_report: no stage read a scanner
# report and none requires one; in a run the server opened, only that server confirms its stages required none.
SCANNER_REPORTS_RESULT_ORDER: tuple[tuple[VerificationState, str], ...] = (
    ("failed", "kept_files_do_not_give_the_verdicts"),
    ("failed", "other_scanner_named"),
    ("failed", "unknown_scanner_pin"),
    ("not_performed", "scanner_requirement_not_met"),
    ("not_performed", "scanner_requirement_not_met_for_a_platform_image"),
    ("not_performed", "run_opened_locally"),
    ("claimed_by_record", "scanner_filters_stated_by_record"),
    ("claimed_by_record", "vulnerability_database_stated_by_record"),
    ("claimed_by_record", "ran_by_pipeline"),
    ("claimed_by_record", "ran_under_another_scanner_pin"),
    ("claimed_by_record", "ran_by_iltero_cli"),
    ("claimed_by_record", "report_of_deployed_resources"),
    ("claimed_by_record", "empty_reading"),
    ("not_assessed", "not_in_activity"),
    ("not_assessed", "no_scanner_report"),
)
