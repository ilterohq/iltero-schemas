"""Test reports: what each says about the image the pipeline ties it to, and its counts."""

from __future__ import annotations

from typing import Any

import pytest
from pydantic import ValidationError

from iltero_schemas.models.image.build_reports import TestCounts, TestReport

DIGEST = "sha256:" + "1" * 64
TEST: dict[str, Any] = {
    "format": "junit",
    "file_digest": DIGEST,
    "image_digest": DIGEST,
    "counts": {"tests": 10, "failures": 1, "errors": 1, "skipped": 2},
}


def test_a_junit_report_names_the_image_the_pipeline_ties_it_to() -> None:
    assert TestReport.model_validate(TEST).image_digest == DIGEST


@pytest.mark.parametrize(
    ("field", "value"), [("format", "grype_json"), ("format", "trivy_json"), ("image_digest_source", "pipeline")]
)
def test_a_report_of_a_scanner_or_naming_how_its_image_is_known_is_refused(field: str, value: str) -> None:
    with pytest.raises(ValidationError, match="Input should be 'junit'|Extra inputs are not permitted"):
        TestReport.model_validate({**TEST, field: value})


def test_a_reports_failed_errored_and_skipped_tests_are_among_its_tests() -> None:
    TestCounts.model_validate({"tests": 3, "failures": 1, "errors": 1, "skipped": 1})
    with pytest.raises(ValidationError, match="among the tests the report lists"):
        TestCounts.model_validate({"tests": 3, "failures": 2, "errors": 1, "skipped": 1})


def test_a_count_is_at_most_what_the_evaluator_reads_exactly() -> None:
    with pytest.raises(ValidationError, match="less than or equal to"):
        TestCounts.model_validate({"tests": 2**53, "failures": 0, "errors": 0, "skipped": 0})
