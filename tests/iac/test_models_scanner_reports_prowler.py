"""Reading a Prowler report of the resources as deployed, and keeping it: what each rule refuses, what it counts and
leaves out, and that a kept report reads the same as the whole report."""

from __future__ import annotations

import copy
import json
from typing import Any

import pytest

from iltero_schemas.canonical.common.encoding import digest_of
from iltero_schemas.models.iac.scanner_observations import ScannerObservations
from iltero_schemas.models.iac.scanner_reports import prowler
from iltero_schemas.models.iac.scanner_reports.common import ReportError
from iltero_schemas.models.iac.scanner_reports.prowler import (
    ACCOUNT_OR_REGION_FORMS,
    MAX_FINDINGS,
    is_account_or_region_form,
    kept_prowler,
    read_prowler,
)
from iltero_schemas.models.iac.scanner_reports.prowler_given import (
    MAX_GIVEN_BYTES,
    MAX_GIVEN_VALUES,
)
from iltero_schemas.models.iac.scanner_reports.readers import SCANNER_REPORT_READERS, kept_report
from iltero_schemas.vectors.prowler_report_cases import MAPPED_CHECKS, case_report, outcome, source_of
from tests.conftest import VECTORS

FOLDER = VECTORS / "scanner_reports" / "iac" / "prowler"
REPORT: Any = json.loads((FOLDER / "report.json").read_bytes())
CASES: list[dict[str, Any]] = json.loads((FOLDER / "cases.json").read_text(encoding="utf-8"))
BY_NAME = {case["name"]: case for case in CASES}
NAMES = [case["name"] for case in CASES]
ACCEPTED = [case["name"] for case in CASES if case["observations_refused"] is None]
# What a kept finding may hold, by the path of each value.
KEPT_PATHS = {
    "class_uid",
    "status_code",
    "status",
    "status_id",
    "time",
    "metadata/event_code",
    "metadata/product/uid",
    "metadata/product/version",
    "cloud/provider",
    "cloud/account/uid",
    "resources/uid",
    "resources/region",
}


def _read(report: Any, mapped: list[str] | None = None) -> ScannerObservations:
    return read_prowler(
        report,
        MAPPED_CHECKS if mapped is None else mapped,
        source_of(report, MAPPED_CHECKS if mapped is None else mapped),
    )


def _paths(value: Any, prefix: str = "") -> set[str]:
    if isinstance(value, dict):
        return {path for key, item in value.items() for path in _paths(item, f"{prefix}{key}/")}
    if isinstance(value, list):
        return {path for item in value for path in _paths(item, prefix)}
    return {prefix.rstrip("/")}


def test_the_captured_report_reads_into_the_observations_vector() -> None:
    expected = json.loads((FOLDER / "observations.json").read_bytes())
    assert _read(REPORT).model_dump(mode="json", by_alias=True) == expected


def test_the_captured_report_reads_one_result_for_each_finding_with_its_resource_as_the_address() -> None:
    observed = _read(REPORT)
    assert [(r.tool_status, r.decision, r.plan_address, r.unresolved_reason) for r in observed.results] == [
        ("FAIL", "fail", None, None),
        ("PASS", "pass", None, None),
        ("PASS", "pass", None, None),
    ]
    assert {r.scanner_address for r in observed.results} == {finding["resources"][0]["uid"] for finding in REPORT}
    assert (observed.kept_plan_digest, observed.input_kinds, observed.tool_version) == (
        None,
        ["deployed_resources"],
        "5.53.0",
    )
    assert observed.tool_parsing_errors is None and observed.results_not_listed is None


def test_every_case_gives_what_its_file_says() -> None:
    for case in CASES:
        written = {key: case[key] for key in ("observations", "observations_refused", "reading", "reading_refused")}
        assert json.loads(json.dumps(outcome(case_report(case), case["mapped_checks"]))) == written, case["name"]


def test_the_kept_report_is_the_kept_vector_and_holds_nothing_else_of_a_finding() -> None:
    kept = kept_prowler(REPORT, MAPPED_CHECKS)
    assert kept == json.loads((FOLDER / "kept.json").read_bytes())
    assert kept_prowler(kept, MAPPED_CHECKS) == kept
    assert kept_report("prowler", REPORT, MAPPED_CHECKS) == kept
    assert _paths(kept) == KEPT_PATHS
    assert "parameters" not in json.dumps(kept) and "endpoint" not in json.dumps(kept)


@pytest.mark.parametrize("name", ACCEPTED)
def test_a_kept_report_reads_the_same_observations_and_reading_as_the_whole_report(name: str) -> None:
    case = BY_NAME[name]
    report = case_report(case)
    kept = kept_prowler(report, case["mapped_checks"])
    reader = SCANNER_REPORT_READERS["prowler"]
    source = source_of(report, case["mapped_checks"])
    assert reader.read(kept, case["mapped_checks"], source) == reader.read(report, case["mapped_checks"], source)
    assert outcome(kept, case["mapped_checks"])["reading"] == case["reading"]


def test_a_kept_report_of_a_finding_that_names_its_organization_and_account_keeps_neither() -> None:
    kept = kept_prowler(case_report(BY_NAME["a_finding_that_names_its_account_and_organization"]), MAPPED_CHECKS)
    assert kept == kept_prowler(REPORT, MAPPED_CHECKS)
    assert "Example" not in json.dumps(kept) and "o-example" not in json.dumps(kept)


def test_a_value_of_the_wrong_kind_is_kept_as_its_truth_and_a_marker_as_written() -> None:
    hidden = {"__redacted": True, "reason": "declared_sensitive", "present": True, "type": "string"}
    report = [{"class_uid": 2004.5, "status_code": hidden, "resources": "text", "cloud": ["x"], "metadata": 7}]
    assert kept_prowler(report, MAPPED_CHECKS) == [
        {"class_uid": True, "status_code": hidden, "resources": True, "cloud": True, "metadata": True}
    ]
    assert kept_prowler("not a list", MAPPED_CHECKS) is True
    assert kept_prowler(hidden, MAPPED_CHECKS) == hidden


REFUSED = [
    "a_finding_of_a_mapped_check_without_its_outcome",
    "a_finding_of_a_mapped_check_without_its_cloud",
    "a_finding_of_a_mapped_check_without_its_resources",
    "a_report_that_is_not_a_list",
    "a_report_with_no_finding",
    "a_finding_of_another_class",
    "a_class_that_is_not_a_whole_number",
    "a_finding_of_another_product",
    "findings_of_two_versions",
    "a_finding_with_no_version",
    "a_version_that_is_an_object",
    "a_version_hidden_by_redaction",
    "a_time_that_is_a_list",
    "a_time_that_is_an_object",
    "a_time_hidden_by_redaction",
    "findings_with_two_times",
    "a_time_that_is_text",
    "a_time_that_is_true",
    "a_time_before_1970",
    "a_time_after_the_year_9999",
    "one_check_twice_for_one_resource",
    "a_resource_of_another_region",
    "a_finding_muted_by_its_status",
    "a_finding_muted_by_its_status_id",
    "a_finding_that_says_nothing_of_its_status",
    "a_finding_whose_status_is_not_one_prowler_writes",
    "a_status_id_that_is_a_decimal",
    "a_status_hidden_by_redaction",
    "a_status_id_hidden_by_redaction",
    "a_finding_of_an_unmapped_check_about_a_resource_of_another_region",
    "a_finding_about_an_account_in_another_region",
    "resources_hidden_by_redaction",
]
# The one refused report whose kept form is read: the kept form of a finding of a check the mapping does not name holds
# no resource, so it holds no resource of another region either.
REFUSED_ONLY_WHOLE = {"a_finding_of_an_unmapped_check_about_a_resource_of_another_region"}


@pytest.mark.parametrize("name", REFUSED)
def test_a_report_the_reader_cannot_read_as_a_whole_is_refused_and_the_message_names_no_value(name: str) -> None:
    case = BY_NAME[name]
    with pytest.raises(ReportError) as refused:
        read_prowler(case_report(case), case["mapped_checks"], source_of(REPORT, MAPPED_CHECKS))
    assert str(refused.value) == case["observations_refused"]
    assert not any(character.isdigit() for character in str(refused.value).replace("9999", "").replace("1970", ""))


def test_every_case_that_is_not_refused_is_one_of_the_cases_that_read() -> None:
    assert set(NAMES) - set(REFUSED) == set(ACCEPTED)


@pytest.mark.parametrize("name", ["a_finding_muted_by_its_status", "a_finding_muted_by_its_status_id"])
def test_a_finding_a_mute_list_silenced_is_refused_by_its_status_not_its_status_code(name: str) -> None:
    report = case_report(BY_NAME[name])
    assert report[1]["status_code"] == "PASS"
    with pytest.raises(ReportError, match="a mute list silenced or that does not say"):
        _read(report)


def test_a_status_code_that_says_muted_alone_is_no_decision_and_no_refusal() -> None:
    observed = _read(case_report(BY_NAME["a_finding_muted_by_its_status_code_alone"]))
    assert [(r.tool_status, r.decision, r.suppressed) for r in observed.results if r.tool_status == "MUTED"] == [
        ("MUTED", None, False)
    ]


def test_a_finding_that_needs_a_person_is_no_decision() -> None:
    observed = _read(case_report(BY_NAME["a_finding_that_needs_a_person"]))
    assert [(r.tool_status, r.decision, r.suppressed) for r in observed.results if r.tool_status == "MANUAL"] == [
        ("MANUAL", None, False)
    ]


def test_a_finding_of_a_check_the_mapping_does_not_name_is_counted_and_left_out() -> None:
    observed = _read(case_report(BY_NAME["a_finding_of_a_check_the_mapping_does_not_name"]))
    assert (observed.results_of_unmapped_checks, len(observed.results)) == (1, 2)
    assert observed.read_in_full


def test_every_finding_of_a_mapping_that_names_none_of_its_checks_is_counted_and_left_out() -> None:
    observed = _read(REPORT, [])
    assert (observed.results_of_unmapped_checks, observed.results) == (3, [])


def test_a_finding_of_an_unmapped_check_is_still_refused_when_it_is_not_marked_unmuted() -> None:
    report = copy.deepcopy(REPORT)
    report[1]["metadata"]["event_code"] = "another_check"
    report[1]["status"] = "Suppressed"
    with pytest.raises(ReportError, match="a mute list silenced or that does not say"):
        _read(report)


def test_a_finding_about_an_account_is_counted_and_left_out() -> None:
    observed = _read(case_report(BY_NAME["a_finding_about_an_account"]))
    assert (observed.results_about_an_account_or_region, len(observed.results)) == (1, 2)
    assert observed.read_in_full


@pytest.mark.parametrize(
    "name",
    [
        "a_resource_that_only_looks_like_an_account",
        "a_finding_about_an_iam_role",
        "a_finding_about_a_log_group",
    ],
)
def test_a_resource_that_is_not_the_form_prowler_writes_for_an_account_is_a_result(name: str) -> None:
    observed = _read(case_report(BY_NAME[name]))
    assert (observed.results_about_an_account_or_region, len(observed.results)) == (0, 3)


def test_an_identifier_is_a_form_for_an_account_or_region_only_when_all_six_parts_match() -> None:
    def arn(service: str, region: str, account: str, resource: str, partition: str = "aws") -> str:
        return ":".join(["arn", partition, service, region, account, resource])

    account = REPORT[0]["cloud"]["account"]["uid"]
    assert is_account_or_region_form(arn("s3", "us-east-1", account, "account"))
    assert is_account_or_region_form(arn("iam", "", account, "mfa", partition="aws-cn"))
    for near_miss in (
        arn("s3", "us-east-1", account, "account/x"),
        arn("s3", "us-east-1", account, "buckets"),
        arn("rds", "us-east-1", account, "log-group"),
        arn("s3", "us-east-1", "", "account"),
        arn("s3", "everywhere", account, "account"),
        arn("s3", "us-east-1", account, "account", partition="other"),
        "not an arn",
    ):
        assert not is_account_or_region_form(near_miss)
    assert ("s3", "account") in ACCOUNT_OR_REGION_FORMS


def test_a_finding_about_a_resource_of_another_account_is_refused() -> None:
    other = "9" * 12
    report = copy.deepcopy(REPORT)
    report[0]["resources"][0]["uid"] = ":".join(["arn", "aws", "rds", "us-east-1", other, "db:x"])
    with pytest.raises(ReportError, match="another account or region"):
        _read(report)


def test_a_resource_that_names_no_account_or_region_is_read_as_global() -> None:
    report = copy.deepcopy(REPORT)
    report[0]["resources"][0]["uid"] = ":".join(["arn", "aws", "iam", "", "", "role/x"])
    assert len(_read(report).results) == 3


@pytest.mark.parametrize(
    ("name", "counts"),
    [
        ("a_finding_that_is_not_an_object", (1, 0)),
        ("a_finding_with_two_resources", (1, 0)),
        ("a_finding_with_no_resource", (1, 0)),
        ("a_resource_that_is_no_arn", (1, 0)),
        ("a_finding_that_names_no_account", (1, 0)),
        ("a_status_code_hidden_by_redaction", (0, 1)),
    ],
)
def test_a_finding_the_reader_cannot_read_is_malformed_or_redacted_and_left_out(
    name: str, counts: tuple[int, int]
) -> None:
    observed = _read(case_report(BY_NAME[name]))
    assert (observed.malformed_results, observed.redacted_results) == counts
    assert len(observed.results) == 2 and not observed.read_in_full


def test_a_finding_of_another_cloud_is_about_another_input() -> None:
    observed = _read(case_report(BY_NAME["a_finding_of_another_cloud"]))
    assert (observed.results_about_other_inputs, len(observed.results)) == (1, 2)


def test_a_report_of_more_findings_than_the_cap_is_refused_before_any_finding_is_read(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(prowler, "MAX_FINDINGS", 2)
    with pytest.raises(ReportError, match="more than 2 findings"):
        _read([1, 2, 3])


def test_the_caps_leave_room_above_the_captured_report() -> None:
    assert MAX_GIVEN_BYTES >= 4 * (FOLDER / "report.json").stat().st_size
    assert MAX_GIVEN_VALUES >= 4 * 3 * 4_500
    assert MAX_FINDINGS >= 4 * len(REPORT)


def test_a_time_is_read_up_to_the_last_second_of_the_year_9999_and_refused_after_it() -> None:
    report = copy.deepcopy(REPORT)
    for finding in report:
        finding["time"] = prowler.MAX_TIME
    assert _read(report).tool_version == "5.53.0"
    for finding in report:
        finding["time"] = prowler.MAX_TIME + 1
    with pytest.raises(ReportError, match="time is not a whole number of seconds in range"):
        _read(report)


@pytest.mark.parametrize("name", sorted(set(REFUSED) - REFUSED_ONLY_WHOLE))
def test_the_kept_form_of_a_refused_report_is_refused_the_same_way(name: str) -> None:
    case = BY_NAME[name]
    kept = kept_prowler(case_report(case), case["mapped_checks"])
    with pytest.raises(ReportError) as refused:
        read_prowler(kept, case["mapped_checks"], source_of(REPORT, MAPPED_CHECKS))
    assert str(refused.value) == case["observations_refused"] or name == "a_report_with_no_finding"


def test_a_resource_of_another_region_in_a_finding_of_an_unmapped_check_is_refused_whole_and_not_kept() -> None:
    case = BY_NAME["a_finding_of_an_unmapped_check_about_a_resource_of_another_region"]
    kept = kept_prowler(case_report(case), case["mapped_checks"])
    assert "eu-west-1" in json.dumps(case_report(case)) and "eu-west-1" not in json.dumps(kept)
    assert _read(kept).results_of_unmapped_checks == 1


def test_a_finding_of_an_unmapped_check_keeps_nothing_of_its_account_or_resource() -> None:
    report = copy.deepcopy(REPORT)
    report[1]["metadata"]["event_code"] = "another_check"
    kept: Any = kept_prowler(report, MAPPED_CHECKS)
    assert set(kept[1]) == {"class_uid", "status", "status_id", "time", "metadata"}
    assert set(kept[1]["metadata"]) == {"event_code", "product"}


def test_a_finding_about_an_account_form_of_another_account_is_refused() -> None:
    other = "9" * 12
    report = copy.deepcopy(REPORT)
    report[1]["resources"][0]["uid"] = ":".join(["arn", "aws", "s3", "us-east-1", other, "account"])
    with pytest.raises(ReportError, match="another account or region"):
        _read(report)
    report[1]["metadata"]["event_code"] = "another_check"
    with pytest.raises(ReportError, match="another account or region"):
        _read(report)


@pytest.mark.parametrize(
    "name",
    [
        "a_resource_that_is_empty_text",
        "a_resource_with_a_control_character",
        "a_resource_longer_than_an_arn_may_be",
        "a_resource_that_is_no_arn",
    ],
)
def test_a_resource_that_is_not_an_arn_in_plain_text_of_a_valid_length_is_malformed_and_never_named(name: str) -> None:
    case = BY_NAME[name]
    assert case["observations"]["malformed_results"] == 1
    assert len(case["reading"]["resource_identifiers"]) == 2


def _listed(name: str) -> list[tuple[str, str, str | None]]:
    observed = _read(case_report(BY_NAME[name]))
    return [(f.rule_id, f.account, f.region) for f in observed.failures_about_an_account_or_region]


def test_a_failing_account_form_of_a_mapped_check_is_listed() -> None:
    account = REPORT[0]["cloud"]["account"]["uid"]
    assert _listed("a_failing_finding_about_an_account_in_a_region") == [(MAPPED_CHECKS[0], account, "us-east-1")]


def test_a_passing_or_manual_account_form_is_counted_not_listed() -> None:
    for name in ("a_finding_about_an_account", "a_finding_about_an_account_that_needs_a_person"):
        observed = _read(case_report(BY_NAME[name]))
        assert (observed.results_about_an_account_or_region, observed.failures_about_an_account_or_region) == (1, [])


def test_an_account_form_of_an_unmapped_check_is_not_listed() -> None:
    observed = _read(case_report(BY_NAME["a_failing_finding_about_an_account_of_an_unmapped_check"]))
    assert (observed.results_of_unmapped_checks, observed.failures_about_an_account_or_region) == (1, [])


def test_a_form_with_no_region_lists_a_null_region() -> None:
    account = REPORT[0]["cloud"]["account"]["uid"]
    assert _listed("a_failing_finding_about_an_account_with_no_region") == [(MAPPED_CHECKS[0], account, None)]


def test_a_finding_that_names_no_account_is_malformed() -> None:
    observed = _read(case_report(BY_NAME["a_finding_that_names_no_account"]))
    assert (observed.malformed_results, observed.failures_about_an_account_or_region) == (1, [])
    assert not observed.read_in_full


@pytest.mark.parametrize("field", ["status_code", "cloud", "resources"])
def test_a_kept_mapped_finding_without_its_outcome_cloud_or_resources_is_refused(field: str) -> None:
    report = copy.deepcopy(REPORT)
    del report[1][field]
    with pytest.raises(ReportError, match="a mapped check without its outcome, cloud or resources"):
        _read(report)


def test_a_report_kept_with_a_narrower_list_is_refused() -> None:
    """A report kept for no check of the stage's list holds none of the three fields of its findings."""
    narrower = kept_prowler(REPORT, [])
    with pytest.raises(ReportError, match="a mapped check without its outcome, cloud or resources"):
        _read(narrower)


def test_a_report_kept_with_a_wider_list_differs_from_the_stages_kept_form() -> None:
    """Kept with a list that names a check the stage's list leaves out, a report holds the outcome, cloud and resources
    of that check's findings, which the stage's own kept form drops: the two kept forms differ."""
    report = case_report(BY_NAME["a_finding_of_a_check_the_mapping_does_not_name"])
    other_check = report[1]["metadata"]["event_code"]
    assert kept_prowler(report, [*MAPPED_CHECKS, other_check]) != kept_prowler(report, MAPPED_CHECKS)


def test_the_same_report_kept_in_two_runs_has_one_report_digest() -> None:
    """The digest holds no run's key, id or time: the vector's own digest, written before any run, is the one every run
    gets."""
    expected = json.loads((FOLDER / "observations.json").read_bytes())["report_digest"]
    first, second = _read(copy.deepcopy(REPORT)), _read(copy.deepcopy(REPORT))
    assert first.report_digest == second.report_digest == expected == digest_of(kept_prowler(REPORT, MAPPED_CHECKS))


def test_an_empty_report_is_kept_as_an_empty_list_whatever_the_checks() -> None:
    for checks in ([], MAPPED_CHECKS, ["no_such_check"]):
        assert kept_prowler([], checks) == []


def test_observations_of_an_empty_report_are_still_refused() -> None:
    with pytest.raises(ReportError):
        read_prowler([], MAPPED_CHECKS, source_of([], MAPPED_CHECKS))
