"""Reading the Prowler report the pipeline gave: its limits, strict JSON, and the empty list, which is no report."""

from __future__ import annotations

import json

import pytest

from iltero_schemas.models.iac.scanner_reports import prowler_given
from iltero_schemas.models.iac.scanner_reports.common import ReportError
from iltero_schemas.models.iac.scanner_reports.prowler import read_prowler
from iltero_schemas.models.iac.scanner_reports.prowler_given import read_given_prowler_report
from iltero_schemas.vectors.prowler_report_cases import MAPPED_CHECKS, source_of
from tests.conftest import VECTORS

FOLDER = VECTORS / "scanner_reports" / "iac" / "prowler"
REPORT = json.loads((FOLDER / "report.json").read_bytes())


def test_a_given_report_over_the_byte_cap_is_refused_before_it_is_parsed(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(prowler_given, "MAX_GIVEN_BYTES", 8)
    with pytest.raises(ReportError, match="larger than documents of its kind may be"):
        read_given_prowler_report(b"[" + b" " * 8 + b"]")


def test_a_given_report_over_the_value_cap_or_with_data_after_it_is_refused(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(prowler_given, "MAX_GIVEN_VALUES", 4)
    with pytest.raises(ReportError, match="holds more values"):
        read_given_prowler_report(b"[1,2,3,4,5]")
    monkeypatch.undo()
    with pytest.raises(ReportError, match="nothing after it"):
        read_given_prowler_report(b"[][]")
    assert read_given_prowler_report((FOLDER / "report.json").read_bytes()) == REPORT


@pytest.mark.parametrize("data", [b"", b"  \n"], ids=["zero bytes", "whitespace"])
def test_a_given_report_of_zero_bytes_or_whitespace_is_refused(data: bytes) -> None:
    with pytest.raises(ReportError, match="the prowler report cannot be read"):
        read_given_prowler_report(data)


@pytest.mark.parametrize("data", [b"[]", b"[ ]", b"[]\n"], ids=["bare", "spaced", "newline"])
def test_a_given_report_that_parses_to_an_empty_list_is_refused(data: bytes) -> None:
    with pytest.raises(ReportError, match="the prowler report holds no finding: a scan that wrote no report is given"):
        read_given_prowler_report(data)


@pytest.mark.parametrize("data", [b"null", b"{}", b"0"], ids=["null", "an object", "a number"])
def test_a_given_report_of_null_or_an_object_is_not_a_list_of_findings(data: bytes) -> None:
    document = read_given_prowler_report(data)
    with pytest.raises(ReportError):
        read_prowler(document, MAPPED_CHECKS, source_of(document, MAPPED_CHECKS))
