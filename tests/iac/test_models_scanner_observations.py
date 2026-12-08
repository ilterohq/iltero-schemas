"""``ScannerObservations``: what a stage read from one scanner's report, and the readers that make it."""

from __future__ import annotations

import copy
import json
from typing import Any

import pytest
from pydantic import ValidationError

from iltero_schemas.models.iac.scanner_observations import (
    MAX_EVALUATED_KEYS,
    TOOL_INPUT_KINDS,
    ScannerObservations,
    input_kind_of,
)
from iltero_schemas.models.iac.scanner_reports.checkov import read_checkov
from iltero_schemas.models.iac.scanner_reports.common import ReportError, Source
from iltero_schemas.models.iac.scanner_reports.trivy import read_trivy
from iltero_schemas.models.iac.scanner_tools import IAC_SCANNER_TOOLS
from tests.conftest import VECTORS

OBSERVED: dict[str, Any] = json.loads(
    (VECTORS / "scanner_observations" / "iac" / "rds_checkov.json").read_text(encoding="utf-8")
)
SOURCE = Source(
    report_digest="sha256:" + "a" * 64,
    kept_plan_digest="sha256:" + "b" * 64,
    rules_digest=None,
    configuration_digest=None,
    ran_by="pipeline",
    input_kind=None,
)


def _changed(path: str, value: Any) -> dict[str, Any]:
    document = copy.deepcopy(OBSERVED)
    node: Any = document
    *parents, last = path.split(".")
    for part in parents:
        node = node[int(part)] if part.isdigit() else node[part]
    node[int(last) if last.isdigit() else last] = value
    return document


def test_every_tool_names_what_it_read_in_its_own_words() -> None:
    assert set(TOOL_INPUT_KINDS) == set(IAC_SCANNER_TOOLS)
    assert input_kind_of("checkov", "terraform_plan") == "plan"
    assert input_kind_of("trivy", "terraformplan") == "plan"
    assert input_kind_of("checkov", "terraform") is None
    assert input_kind_of("trivy", "dockerfile") is None


@pytest.mark.parametrize(
    ("path", "value", "message"),
    [
        ("results.0.decision", "pass", "the one checkov's word for it names"),
        ("results.0.input_kind", "deployed_resources", "resolves against no plan and names no other"),
        ("results.0.plan_address", None, "names why it resolves to none"),
        ("results.0.unresolved_reason", "ambiguous", "names why it resolves to none"),
        ("results.0.evaluated_keys", ["b", "a"], "evaluated_keys is sorted"),
        ("input_kinds", ["plan", "plan"], "input_kinds is sorted"),
        ("ran_by", "the_scanner_vendor", "Input should be"),
        ("results.0.title", "Ensure", "Extra inputs are not permitted"),
    ],
)
def test_observations_outside_the_rules_are_refused(path: str, value: Any, message: str) -> None:
    with pytest.raises(ValidationError, match=message):
        ScannerObservations.model_validate(_changed(path, value))


def test_a_result_with_no_address_resolves_to_none_for_that_reason() -> None:
    document = _changed("results.0.scanner_address", None)
    with pytest.raises(ValidationError, match="resolves to no address exactly when the tool wrote none"):
        ScannerObservations.model_validate(document)


def test_a_suppressed_result_is_no_decision() -> None:
    with pytest.raises(ValidationError, match="a suppressed result is no decision"):
        ScannerObservations.model_validate(_changed("results.0.suppressed", True))


def test_results_are_sorted_each_check_of_an_address_once() -> None:
    document = copy.deepcopy(OBSERVED)
    document["results"] = [document["results"][1], document["results"][0], *document["results"][2:]]
    with pytest.raises(ValidationError, match="results are sorted by check"):
        ScannerObservations.model_validate(document)


def _checkov(*results: dict[str, Any], version: str = "3.3.8") -> dict[str, Any]:
    return {
        "check_type": "terraform_plan",
        "summary": {"checkov_version": version, "parsing_errors": 0, "passed": 0, "failed": len(results), "skipped": 0},
        "results": {"passed_checks": [], "failed_checks": list(results), "skipped_checks": []},
    }


def _failed(address: str, rule: str = "CKV_AWS_16") -> dict[str, Any]:
    return {"check_id": rule, "resource_address": address, "check_result": {"result": "FAILED", "evaluated_keys": []}}


def test_a_result_the_reader_cannot_read_is_counted_as_malformed_and_left_out() -> None:
    observed = read_checkov(_checkov(_failed("aws_db_instance.a"), {"check_id": 7}), ["aws_db_instance.a"], SOURCE)
    assert (observed.malformed_results, observed.redacted_results) == (1, 0)
    assert [r.plan_address for r in observed.results] == ["aws_db_instance.a"]


def test_checkov_giving_one_check_twice_for_one_address_covers_more_than_one_plan() -> None:
    report = _checkov(_failed("aws_db_instance.a"), _failed("aws_db_instance.a"))
    with pytest.raises(ReportError, match="covers more than one plan"):
        read_checkov(report, ["aws_db_instance.a"], SOURCE)


def test_a_result_about_the_configuration_never_hides_one_about_the_plan() -> None:
    """Checkov run over a folder holding the plan and its source reports both; each is kept on its own."""
    configuration = {**_checkov(_failed("aws_db_instance.a")), "check_type": "terraform"}
    passed = {**_failed("aws_db_instance.a"), "check_result": {"result": "PASSED", "evaluated_keys": []}}
    plan = _checkov(_failed("aws_db_instance.a"))
    plan["results"]["passed_checks"], plan["results"]["failed_checks"] = [passed], []
    plan["summary"].update(passed=1, failed=0)
    observed = read_checkov([configuration, plan], ["aws_db_instance.a"], SOURCE)
    assert [(r.input_kind, r.decision) for r in observed.results] == [("plan", "pass")]
    assert (observed.written_configuration_results, observed.malformed_results) == (1, 0)


def _trivy(*statuses: str) -> dict[str, Any]:
    entries = [
        {"ID": "AWS-0080", "Status": status, "CauseMetadata": {"Resource": "aws_db_instance.a"}} for status in statuses
    ]
    return {"Trivy": {"Version": "0.72.0"}, "Results": [{"Type": "terraformplan", "Misconfigurations": entries}]}


def test_trivy_repeating_one_check_for_one_address_keeps_the_failure() -> None:
    """Trivy writes resources made by count under one address, so a check repeats for it."""
    observed = read_trivy(_trivy("PASS", "FAIL"), ["aws_db_instance.a"], SOURCE)
    assert [r.decision for r in observed.results] == ["fail"]


def test_a_finding_trivy_reports_as_excepted_is_suppressed() -> None:
    (result,) = read_trivy(_trivy("EXCEPTION"), ["aws_db_instance.a"], SOURCE).results
    assert (result.suppressed, result.decision) == (True, None)


def test_a_checkov_result_whose_word_disagrees_with_its_list_is_malformed() -> None:
    lying = {**_failed("aws_db_instance.a"), "check_result": {"result": "PASSED", "evaluated_keys": []}}
    observed = read_checkov(_checkov(lying), ["aws_db_instance.a"], SOURCE)
    assert (observed.malformed_results, observed.results) == (1, [])


def test_an_address_that_is_not_text_is_malformed_not_missing() -> None:
    observed = read_checkov(_checkov({**_failed("aws_db_instance.a"), "resource_address": ["x"]}), [], SOURCE)
    assert (observed.malformed_results, observed.results) == (1, [])


def test_the_tools_own_count_of_files_it_could_not_parse_is_kept() -> None:
    report = _checkov(_failed("aws_db_instance.a"))
    report["summary"]["parsing_errors"] = 2
    assert read_checkov(report, ["aws_db_instance.a"], SOURCE).tool_parsing_errors == 2
    assert read_trivy(_trivy("FAIL"), ["aws_db_instance.a"], SOURCE).tool_parsing_errors is None


def test_a_report_with_no_version_of_its_tool_is_refused() -> None:
    with pytest.raises(ReportError, match="names one version of the tool"):
        read_checkov({"check_type": "terraform_plan", "summary": {}, "results": {}}, [], SOURCE)
    with pytest.raises(ReportError, match="names no version of the tool"):
        read_trivy({"Results": []}, [], SOURCE)


def test_a_report_that_is_not_the_tools_shape_is_refused() -> None:
    with pytest.raises(ReportError):
        read_checkov([], [], SOURCE)
    with pytest.raises(ReportError):
        read_trivy([], [], SOURCE)


def test_a_result_of_an_input_no_scanner_checks_entry_reads_is_counted_and_left_out() -> None:
    report = {"Trivy": {"Version": "0.72.0"}, "Results": [{"Type": "dockerfile", "Misconfigurations": [{"ID": "X"}]}]}
    observed = read_trivy(report, [], SOURCE)
    assert (observed.results_about_other_inputs, observed.malformed_results, observed.results) == (1, 0, [])
    assert not observed.read_in_full


def test_the_observations_name_the_report_and_the_plan_they_were_read_from() -> None:
    observed = read_checkov(_checkov(_failed("aws_db_instance.a")), ["aws_db_instance.a"], SOURCE)
    assert (observed.report_digest, observed.kept_plan_digest, observed.ran_by) == (
        SOURCE.report_digest,
        SOURCE.kept_plan_digest,
        "pipeline",
    )


@pytest.mark.parametrize(
    "summary",
    ["not an object", {"checkov_version": ["3.3.8"]}, {"checkov_version": 3}],
)
def test_a_checkov_report_with_a_summary_of_the_wrong_shape_is_refused_not_raised(summary: Any) -> None:
    report = {"check_type": "terraform_plan", "summary": summary, "results": {}}
    with pytest.raises(ReportError, match="names one version of the tool|one that is not an object"):
        read_checkov(report, [], SOURCE)


def test_trivy_results_about_the_configuration_are_counted_and_left_out() -> None:
    report = _trivy("FAIL")
    report["Results"].append(
        {"Type": "terraform", "Misconfigurations": _trivy("FAIL")["Results"][0]["Misconfigurations"]}
    )
    observed = read_trivy(report, ["aws_db_instance.a"], SOURCE)
    assert [(r.input_kind, r.decision) for r in observed.results] == [("plan", "fail")]
    assert observed.written_configuration_results == 1


def _counted(report: dict[str, Any], **counts: int) -> dict[str, Any]:
    counted = copy.deepcopy(report)
    counted["summary"].update(counts)
    return counted


def test_a_checkov_report_counts_the_results_its_summary_counts_but_it_does_not_list() -> None:
    # Checkov run with --quiet lists only failures while its summary still counts the passes and skips.
    observed = read_checkov(_counted(_checkov(_failed("aws_db_instance.a")), passed=2, skipped=1), [], SOURCE)
    assert observed.results_not_listed == 3 and not observed.read_in_full


def test_a_checkov_report_that_lists_every_result_it_counts_is_read_in_full() -> None:
    observed = read_checkov(_checkov(_failed("aws_db_instance.a")), ["aws_db_instance.a"], SOURCE)
    assert observed.results_not_listed == 0 and observed.read_in_full


@pytest.mark.parametrize(
    ("counts", "outcome"),
    [({"failed": 0}, "failed"), ({"failed": 0, "passed": 1}, "failed")],
    ids=["fewer_failures", "a_surplus_of_passes_beside"],
)
def test_a_checkov_summary_that_counts_fewer_results_than_a_list_holds_is_refused(
    counts: dict[str, int], outcome: str
) -> None:
    """Each list is compared with its own count, so a surplus in one never hides a shortfall in another."""
    with pytest.raises(ReportError, match=f"counts fewer {outcome} results than the report lists"):
        read_checkov(_counted(_checkov(_failed("aws_db_instance.a")), **counts), [], SOURCE)


def test_a_tool_that_writes_no_counts_says_nothing_of_results_not_listed() -> None:
    assert read_trivy(_trivy("FAIL"), ["aws_db_instance.a"], SOURCE).results_not_listed is None


def test_results_not_listed_are_summed_over_every_framework_one_the_reader_only_counts_too() -> None:
    plan = _counted(_checkov(_failed("aws_db_instance.a")), passed=2)
    configuration = {**_counted(_checkov(_failed("aws_db_instance.a")), skipped=1), "check_type": "terraform"}
    observed = read_checkov([configuration, plan], ["aws_db_instance.a"], SOURCE)
    assert (observed.results_not_listed, observed.written_configuration_results) == (3, 1)


@pytest.mark.parametrize(
    ("tool", "counts"),
    [
        ("checkov", {"results_not_listed": None}),
        ("checkov", {"tool_parsing_errors": None}),
        ("trivy", {"results_not_listed": 0}),
        ("trivy", {"tool_parsing_errors": 0}),
    ],
    ids=["checkov_results_not_listed", "checkov_parsing_errors", "trivy_results_not_listed", "trivy_parsing_errors"],
)
def test_the_counts_a_tool_writes_are_null_exactly_when_it_writes_none(tool: str, counts: dict[str, Any]) -> None:
    observed = (
        read_checkov(_checkov(_failed("aws_db_instance.a")), [], SOURCE)
        if tool == "checkov"
        else read_trivy(_trivy("FAIL"), [], SOURCE)
    ).model_dump(mode="json", by_alias=True)
    with pytest.raises(ValidationError, match="given exactly when the tool writes counts"):
        ScannerObservations.model_validate({**observed, **counts})


CLI_RAN = "name the configuration a scanner ran with exactly when the Iltero CLI ran it"


def test_observations_of_a_scanner_the_iltero_cli_ran_name_its_configuration_and_no_downloaded_checks() -> None:
    configuration = "sha256:" + "d" * 64
    ran = {**OBSERVED, "ran_by": "iltero_cli", "configuration_digest": configuration, "rules_digest": None}
    ScannerObservations.model_validate(ran)
    for changes in ({"configuration_digest": None}, {"rules_digest": "sha256:" + "e" * 64}):
        with pytest.raises(ValidationError, match=CLI_RAN):
            ScannerObservations.model_validate({**ran, **changes})


def test_observations_of_a_scanner_the_pipeline_ran_name_no_configuration() -> None:
    with pytest.raises(ValidationError, match=CLI_RAN):
        ScannerObservations.model_validate({**OBSERVED, "configuration_digest": "sha256:" + "d" * 64})


@pytest.mark.parametrize("kinds", [[], ["deployed_resources", "plan"]], ids=["none", "two"])
def test_observations_of_a_scanner_the_iltero_cli_ran_name_the_one_input_it_gave_the_scanner(kinds: list[str]) -> None:
    ran = {**OBSERVED, "ran_by": "iltero_cli", "configuration_digest": "sha256:" + "d" * 64, "rules_digest": None}
    with pytest.raises(ValidationError, match="name the one input it gave the scanner"):
        ScannerObservations.model_validate({**ran, "input_kinds": kinds, "results": []})


HIDDEN: dict[str, Any] = {"__redacted": True, "reason": "declared_sensitive", "present": True, "type": "string"}
HIDDEN_NULL: dict[str, Any] = {**HIDDEN, "present": False, "type": "null"}
DB = "aws_db_instance.a"
# Markers that do not hide text that was there: each shows the value was not text the tool writes. A hidden null is
# one too, though at an address it reads as no address.
NOT_TEXT_MARKERS = [{**HIDDEN, "type": kind} for kind in ("boolean", "number", "object", "array", "null")] + [
    {**HIDDEN, "present": False},
    HIDDEN_NULL,
]


def _with(**values: Any) -> dict[str, Any]:
    """A Checkov failure about ``DB`` with ``values`` set: a key of the result, ``result`` or ``evaluated_keys`` of its
    outcome."""
    entry = _failed(DB)
    for name, value in values.items():
        (entry["check_result"] if name in ("result", "evaluated_keys") else entry)[name] = value
    return entry


def _counts(report: dict[str, Any]) -> tuple[int, int, int, int]:
    """The malformed, redacted and other-input counts of the observations of ``report``, and how many results they
    hold."""
    observed = read_checkov(report, [DB], SOURCE)
    return (
        observed.malformed_results,
        observed.redacted_results,
        observed.results_about_other_inputs,
        len(observed.results),
    )


@pytest.mark.parametrize(
    "values",
    [
        {"check_id": HIDDEN},
        {"result": HIDDEN},
        {"resource_address": HIDDEN},
        {"connected_node": {"resource_address": HIDDEN}},
        {"evaluated_keys": ["a", HIDDEN]},
    ],
    ids=["rule_id", "status", "address", "connected_address", "evaluated_key"],
)
def test_a_result_whose_only_unreadable_value_is_a_redaction_marker_is_redacted(values: dict[str, Any]) -> None:
    assert _counts(_checkov(_with(**values))) == (0, 1, 0, 0)


def test_a_result_whose_word_for_what_it_read_is_a_redaction_marker_is_redacted() -> None:
    assert _counts({**_checkov(_failed(DB)), "check_type": HIDDEN}) == (0, 1, 0, 0)
    finding = {"ID": "AWS-0080", "Status": "FAIL"}
    report = {"Trivy": {"Version": "0.72.0"}, "Results": [{"Type": HIDDEN, "Misconfigurations": [finding]}]}
    observed = read_trivy(report, [], SOURCE)
    assert (observed.malformed_results, observed.redacted_results) == (0, 1)


@pytest.mark.parametrize(
    "marker", NOT_TEXT_MARKERS, ids=[f"{m['type']}_present_{m['present']}" for m in NOT_TEXT_MARKERS]
)
@pytest.mark.parametrize("place", ["check_id", "result", "evaluated_keys", "check_type"])
def test_a_marker_that_does_not_hide_text_makes_its_result_malformed(place: str, marker: dict[str, Any]) -> None:
    if place == "check_type":
        report = {**_checkov(_failed(DB)), "check_type": marker}
    else:
        report = _checkov(_with(**{place: [marker] if place == "evaluated_keys" else marker}))
    assert _counts(report) == (1, 0, 0, 0)


@pytest.mark.parametrize("place", ["resource_address", "connected_node"])
@pytest.mark.parametrize(
    "marker", NOT_TEXT_MARKERS, ids=[f"{m['type']}_present_{m['present']}" for m in NOT_TEXT_MARKERS]
)
def test_an_address_marker_other_than_hidden_text_or_a_hidden_null_is_malformed(
    place: str, marker: dict[str, Any]
) -> None:
    value = {"resource_address": marker} if place == "connected_node" else marker
    expected = (0, 0, 0, 1) if marker == HIDDEN_NULL else (1, 0, 0, 0)
    assert _counts(_checkov(_with(**{place: value}))) == expected


def test_a_hidden_null_address_reads_as_no_address() -> None:
    entry = {**_with(resource_address=HIDDEN_NULL), "resource": None}
    (result,) = read_checkov(_checkov(entry), [DB], SOURCE).results
    assert (result.scanner_address, result.unresolved_reason) == (None, "no_address")


@pytest.mark.parametrize("address", [0, False, [], {}], ids=["zero", "false", "empty_list", "empty_object"])
def test_a_resource_address_that_is_not_text_is_malformed_not_given_way_to_the_resource(address: Any) -> None:
    assert _counts(_checkov(_with(resource_address=address, resource=DB))) == (1, 0, 0, 0)
    assert _counts(_checkov(_with(resource_address=None, resource=DB))) == (0, 0, 0, 1)


@pytest.mark.parametrize(
    "values",
    [
        {"check_id": HIDDEN, "resource_address": True},
        {"check_id": True, "evaluated_keys": [HIDDEN]},
        {"result": HIDDEN, "evaluated_keys": [3]},
        {"check_id": HIDDEN, "result": ""},
    ],
    ids=["address_of_the_wrong_type", "rule_id_of_the_wrong_type", "key_of_the_wrong_type", "empty_status"],
)
def test_a_malformed_value_makes_a_result_malformed_whatever_else_is_redacted(values: dict[str, Any]) -> None:
    assert _counts(_checkov(_with(**values))) == (1, 0, 0, 0)


@pytest.mark.parametrize("word", ["secrets", "dockerfile"])
def test_a_result_whose_word_names_an_input_no_scanner_checks_entry_reads_is_about_another_input(word: str) -> None:
    for entry in (_failed(DB), _with(check_id=HIDDEN), _with(check_id=True)):
        assert _counts({**_checkov(entry), "check_type": word}) == (0, 0, 1, 0)
    assert not read_checkov({**_checkov(_failed(DB)), "check_type": word}, [DB], SOURCE).read_in_full


def test_trivy_results_about_inputs_no_scanner_checks_entry_reads_are_about_other_inputs() -> None:
    finding = {"ID": "AWS-0080", "Status": "FAIL"}
    results = [{"Type": word, "Misconfigurations": [finding]} for word in ("dockerfile", "kubernetes")]
    observed = read_trivy({"Trivy": {"Version": "0.72.0"}, "Results": results}, [], SOURCE)
    assert (observed.results_about_other_inputs, observed.malformed_results) == (2, 0)


@pytest.mark.parametrize(
    "word", ["", "control\tcharacter", 7, ["terraform_plan"]], ids=["empty", "control", "number", "list"]
)
def test_a_word_for_what_was_read_that_is_not_text_or_is_refused_is_malformed(word: Any) -> None:
    assert _counts({**_checkov(_failed(DB)), "check_type": word}) == (1, 0, 0, 0)


def test_the_checkov_word_for_the_configuration_as_written_is_still_counted_apart() -> None:
    observed = read_checkov({**_checkov(_failed(DB)), "check_type": "terraform"}, [DB], SOURCE)
    assert (observed.written_configuration_results, observed.results_about_other_inputs) == (1, 0)


@pytest.mark.parametrize("values", [{"check_id": "CKV AWS 16"}, {"result": ""}], ids=["rule_id", "status"])
def test_a_value_the_results_fields_refuse_is_malformed(values: dict[str, Any]) -> None:
    assert _counts(_checkov(_with(**values))) == (1, 0, 0, 0)


def test_a_redacted_status_is_not_read_as_disagreeing_with_its_list() -> None:
    assert _counts(_checkov(_with(result=HIDDEN))) == (0, 1, 0, 0)


def test_more_evaluated_keys_than_the_limit_is_malformed_each_redacted_key_counted_as_one() -> None:
    keys = [f"key_{index:02d}" for index in range(MAX_EVALUATED_KEYS)]
    assert _counts(_checkov(_with(evaluated_keys=keys))) == (0, 0, 0, 1)
    assert _counts(_checkov(_with(evaluated_keys=[*keys, keys[0]]))) == (0, 0, 0, 1)
    assert _counts(_checkov(_with(evaluated_keys=[*keys, "key_99"]))) == (1, 0, 0, 0)
    assert _counts(_checkov(_with(evaluated_keys=[*keys[1:], HIDDEN]))) == (0, 1, 0, 0)
    assert _counts(_checkov(_with(evaluated_keys=[*keys, HIDDEN]))) == (1, 0, 0, 0)


def test_a_long_list_of_evaluated_keys_is_malformed_once_it_passes_the_limit() -> None:
    keys: list[Any] = [f"key_{index}" for index in range(200_000)]
    assert _counts(_checkov(_with(evaluated_keys=keys))) == (1, 0, 0, 0)
    assert _counts(_checkov(_with(evaluated_keys=[HIDDEN] * 200_000))) == (1, 0, 0, 0)


def test_a_result_with_a_redacted_or_malformed_value_leaves_the_report_not_read_in_full() -> None:
    assert read_checkov(_checkov(_failed(DB)), [DB], SOURCE).read_in_full
    for values in ({"check_id": HIDDEN}, {"check_id": True}):
        assert not read_checkov(_checkov(_failed(DB), _with(**values)), [DB], SOURCE).read_in_full


PROWLER_OBSERVED: dict[str, Any] = json.loads(
    (VECTORS / "scanner_reports" / "iac" / "prowler" / "observations.json").read_text(encoding="utf-8")
)


def test_prowler_words_for_what_it_read_name_the_resources_as_deployed() -> None:
    assert input_kind_of("prowler", "aws") == "deployed_resources"
    assert input_kind_of("prowler", "azure") is None


def test_observations_of_a_scanner_of_the_resources_as_deployed_name_no_plan() -> None:
    ScannerObservations.model_validate(PROWLER_OBSERVED)
    with pytest.raises(ValidationError, match="exactly when the scanner reads the plan"):
        ScannerObservations.model_validate({**PROWLER_OBSERVED, "kept_plan_digest": "sha256:" + "b" * 64})


def test_observations_of_a_scanner_of_the_plan_name_the_kept_plan() -> None:
    with pytest.raises(ValidationError, match="exactly when the scanner reads the plan"):
        ScannerObservations.model_validate({**OBSERVED, "kept_plan_digest": None})


@pytest.mark.parametrize("count", ["results_about_an_account_or_region", "results_of_unmapped_checks"])
def test_observations_of_a_scanner_of_the_plan_leave_no_result_out_for_the_account_the_region_or_the_mapping(
    count: str,
) -> None:
    with pytest.raises(ValidationError, match="leaves no result out for the account, the region or the mapping"):
        ScannerObservations.model_validate({**OBSERVED, count: 1})


@pytest.mark.parametrize("count", ["results_about_an_account_or_region", "results_of_unmapped_checks"])
def test_a_result_left_out_for_its_account_region_or_check_does_not_make_a_report_unread(count: str) -> None:
    observed = ScannerObservations.model_validate({**PROWLER_OBSERVED, count: 2})
    assert observed.read_in_full


@pytest.mark.parametrize(
    ("changes", "message"),
    [
        ({"scanner_address": None}, "names the resource it is about"),
        ({"plan_address": "aws_db_instance.a"}, "resolves against no plan and names no other"),
        ({"unresolved_reason": "not_in_plan"}, "resolves against no plan and names no other"),
        ({"connected_scanner_address": "aws_db_instance.b"}, "resolves against no plan and names no other"),
    ],
)
def test_a_result_about_the_resources_as_deployed_names_its_resource_and_resolves_against_no_plan(
    changes: dict[str, Any], message: str
) -> None:
    document = copy.deepcopy(PROWLER_OBSERVED)
    document["results"][0].update(changes)
    with pytest.raises(ValidationError, match=message):
        ScannerObservations.model_validate(document)


def test_a_scanner_of_the_plan_has_no_result_about_the_resources_as_deployed() -> None:
    document = _changed("results.0.input_kind", "deployed_resources")
    document["input_kinds"] = ["deployed_resources", "plan"]
    result = document["results"][0]
    result.update(plan_address=None, unresolved_reason=None, connected_scanner_address=None, scanner_address="x")
    with pytest.raises(ValidationError, match="of an input kind checkov does not read"):
        ScannerObservations.model_validate(document)


def test_a_result_is_of_an_input_kind_the_observations_name() -> None:
    with pytest.raises(ValidationError, match="a result is of an input kind the observations name"):
        ScannerObservations.model_validate({**OBSERVED, "input_kinds": []})


def _failure(account: str = "a" * 3, region: str | None = "us-east-1", rule: str = "check_a") -> dict[str, Any]:
    return {"rule_id": rule, "account": account, "region": region}


def _with_failures(*failures: dict[str, Any], counted: int = 9) -> dict[str, Any]:
    return {
        **PROWLER_OBSERVED,
        "results_about_an_account_or_region": counted,
        "failures_about_an_account_or_region": list(failures),
    }


def test_failures_about_an_account_or_region_are_empty_for_a_plan_scanner() -> None:
    assert OBSERVED["failures_about_an_account_or_region"] == []
    with pytest.raises(ValidationError, match="no more failures about an account or a region are listed"):
        ScannerObservations.model_validate({**OBSERVED, "failures_about_an_account_or_region": [_failure()]})


def test_failures_about_an_account_or_region_are_sorted_once_with_a_null_region_first() -> None:
    ordered = [_failure(region=None), _failure(region="eu-west-1"), _failure(region="us-east-1")]
    assert ScannerObservations.model_validate(_with_failures(*ordered))
    for refused in (
        [ordered[1], ordered[0]],
        [ordered[0], ordered[0]],
        [_failure(account="b" * 3), _failure(account="a" * 3)],
        [_failure(rule="check_b"), _failure(rule="check_a")],
    ):
        with pytest.raises(ValidationError, match="sorted by check, account and region, each once"):
            ScannerObservations.model_validate(_with_failures(*refused))


def test_failures_about_an_account_or_region_never_outnumber_the_results_about_an_account_or_region() -> None:
    two = [_failure(region=None), _failure()]
    assert ScannerObservations.model_validate(_with_failures(*two, counted=2))
    with pytest.raises(ValidationError, match="no more failures about an account or a region are listed than results"):
        ScannerObservations.model_validate(_with_failures(*two, counted=1))


def test_read_in_full_ignores_failures_about_an_account_or_region() -> None:
    assert ScannerObservations.model_validate(_with_failures(_failure(), counted=1)).read_in_full
