"""The test reports a build was given, as an evaluation input carries them.

A pipeline runs its own tests; the Iltero CLI reads the JUnit reports they wrote and never runs them. Each report
becomes a typed entry that names the image it is about. A JUnit report names no image, so only the pipeline ties it to
one. An assertion reads these entries; the counts are the report's own word.

The vulnerability scans of a build are not reports of this kind: the record names them in ``vulnerability_scans``
(``models.image.vulnerability_scans``), and an evaluation input carries what they found in ``vulnerability_findings``.
"""

from __future__ import annotations

from collections.abc import Mapping
from types import MappingProxyType
from typing import Annotated, ClassVar, Literal

from pydantic import Field, model_validator

from iltero_schemas.models.common.base import StrictModel
from iltero_schemas.models.common.fields import Count, Digest

__all__ = ["MAX_REPORTS", "REPORT_MEDIA_TYPES_OF", "ReportFormat", "TestCounts", "TestReport", "TestReports"]

# More test reports than a build is given.
MAX_REPORTS = 64
# The report formats a reader exists for: JUnit XML test reports.
ReportFormat = Literal["junit"]
# The file types each report format is kept as.
REPORT_MEDIA_TYPES_OF: Mapping[str, frozenset[str]] = MappingProxyType(
    {"junit": frozenset({"application/xml", "text/xml"})}
)


class TestCounts(StrictModel):
    """How many test cases the report lists, and how they ended."""

    # Not a test class, though its name starts with "Test".
    __test__: ClassVar[bool] = False

    tests: Count
    """How many test cases the report lists."""
    failures: Count
    """How many of the listed test cases failed."""
    errors: Count
    """How many of the listed test cases ended in an error."""
    skipped: Count
    """How many of the listed test cases were skipped."""

    @model_validator(mode="after")
    def _within_the_tests(self) -> TestCounts:
        if self.failures + self.errors + self.skipped > self.tests:
            raise ValueError("failures, errors and skipped tests are among the tests the report lists")
        return self


class TestReport(StrictModel):
    """One test report: its file's digest, the image the pipeline says it is about, and its counts."""

    # Not a test class, though its name starts with "Test".
    __test__: ClassVar[bool] = False

    format: Literal["junit"]
    """Always ``junit``: the report is a JUnit XML test report."""
    file_digest: Digest
    """The digest of the report file."""
    image_digest: Digest
    """The digest of the image the pipeline says the report is about; the report file itself names no image."""
    counts: TestCounts
    """The report's own counts of its test cases and how they ended; failures, errors and skipped tests together are
    at most the number of tests."""


TestReports = Annotated[list[TestReport], Field(max_length=MAX_REPORTS)]
