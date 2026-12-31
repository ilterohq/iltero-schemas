"""What a reader makes of the report a runtime check kept: the reading, the mapped checks, the resources and the
evaluations that follow from it."""

from __future__ import annotations

import copy
import dataclasses
import json
from collections.abc import Callable
from typing import Any

import pytest
from pydantic import ValidationError

from iltero_schemas.assertions.paths import SHIPPED_DOCUMENTS
from iltero_schemas.ast.document import load_document
from iltero_schemas.canonical import canonical_bytes, digest, digest_of
from iltero_schemas.change_types.common.kept_file_problems import only_runtime_files_not_given
from iltero_schemas.change_types.common.registry import ACTIVITIES
from iltero_schemas.change_types.iac.runtime_check import IAC_RUNTIME_CHECK, IacRuntimeCheck
from iltero_schemas.models.common.assertion import Stage
from iltero_schemas.models.common.car import CAR, SKIP_INTEGRITY_CHECKS
from iltero_schemas.models.common.numbered_files import FileNotGiven
from iltero_schemas.models.common.redaction import ExemptedPath
from iltero_schemas.models.iac import runtime_scanner_problems as runtime_scanner_problems_module
from iltero_schemas.models.iac.identity_resolution import read_identity_named
from iltero_schemas.models.iac.resolved_resources import ResolvedResources
from iltero_schemas.models.iac.runtime_evaluation_files import evaluation_file_path
from iltero_schemas.models.iac.runtime_resolution_files import resolution_file_path
from iltero_schemas.models.iac.runtime_resolution_reading import read_resolutions, reading_names_problems
from iltero_schemas.models.iac.runtime_resolutions import read_kept_documents
from iltero_schemas.models.iac.runtime_scanner_problems import (
    _check_decided,
    _SharedFacts,
    reading_resource_problems,
    runtime_scanner_problems,
)
from iltero_schemas.models.iac.scanner_check_mapping import ScannerCheckMapping
from iltero_schemas.models.iac.scanner_reports.common import ReportError
from iltero_schemas.models.iac.scanner_reports.prowler import read_prowler
from iltero_schemas.models.iac.scanner_reports.prowler_reading import ProwlerReading, prowler_reading
from iltero_schemas.models.iac.scanner_result_problems import _assertion_problems as _plan_assertion_problems
from iltero_schemas.models.iac.scanner_result_problems import _StageReading
from iltero_schemas.models.iac.scanner_scope import PlanScope
from iltero_schemas.models.iac.stage_files import check_stage_files
from iltero_schemas.redaction.iac.sent_documents import kept_document_redaction_problems
from iltero_schemas.scanner_check_mappings.iac.shipped import SHIPPED_MAPPING
from iltero_schemas.scanners import SCANNER_PIN_DIGEST
from iltero_schemas.vectors.kept_files import kept_files_of
from iltero_schemas.vectors.plans import set_pointer
from iltero_schemas.vectors.prowler_report_cases import case_report, source_of
from iltero_schemas.vectors.reader_files import reader_kept_files
from tests.common.scanner_reports import scanner_report_problems_of
from tests.conftest import ACCOUNT, VECTORS
from tests.iac.runtime_records import keep_events, read_evaluations, resolutions_of, with_events, with_resolutions

TRACKED = "iac/tracked_run_runtime_check"
LOCAL = "iac/local_run_runtime_check"
NO_SCANNER_CHECK = "iac/tracked_run_runtime_check_assertion_without_a_scanner_check"


def _record(name: str) -> dict[str, Any]:
    document: dict[str, Any] = json.loads((VECTORS / "records" / f"{name}.json").read_text(encoding="utf-8"))
    return document


def _problems(document: dict[str, Any], files: dict[str, bytes] | None = None) -> list[tuple[str, str]]:
    name = TRACKED if document["run"]["opened_by"] == "server" else LOCAL
    kept = dict(kept_files_of(name)) if files is None else files
    car = CAR.model_validate(document, context={SKIP_INTEGRITY_CHECKS: True})
    assert isinstance(car.change, IacRuntimeCheck)
    return runtime_scanner_problems(car, car.change, reader_kept_files(document, kept))


@pytest.mark.parametrize("name", [TRACKED, LOCAL])
def test_the_reading_is_the_kept_report(name: str) -> None:
    document = _record(name)
    stage = document["stages"]["runtime"]
    assert [report["report_digest"] for report in stage["scanners"]["reports"]] == [
        stage["redaction"]["input"]["digest"]
    ]
    assert _problems(document) == []


@pytest.mark.parametrize("name", [TRACKED, LOCAL])
def test_a_record_the_kept_report_gives_has_the_report_of_deployed_resources_result(name: str) -> None:
    document = _record(name)
    car = CAR.model_validate(document)
    files = reader_kept_files(document, dict(kept_files_of(name)))
    assert dict(IAC_RUNTIME_CHECK.scanner_reports_results(car, scanner_report_problems_of(car, files))) == {
        ("claimed_by_record", "report_of_deployed_resources"): None
    }


def test_read_at_is_the_string_the_report_gives() -> None:
    document = _record(TRACKED)
    document["change"]["read_at"] = "2026-12-04T21:06:50.000Z"
    assert ("change.read_at", "is not the time the kept report names for its findings") in _problems(document)


def test_reading_covers_is_what_the_mapped_findings_name() -> None:
    wider = _record(TRACKED)
    wider["change"]["reading_covers"][0]["regions"].append("us-west-2")
    assert [where for where, _ in _problems(wider)] == ["change.reading_covers"]
    narrower = _record(TRACKED)
    narrower["change"]["reading_covers"][0]["regions"] = []
    assert (
        "change.reading_covers",
        "the accounts and regions a reading covered include those of each resource it named",
    ) in _problems(narrower)


def test_a_resolution_file_not_given_beside_a_tampered_mapping_is_a_problem_that_is_not_only_a_file_not_given() -> None:
    document = _record(TRACKED)
    files = dict(kept_files_of(TRACKED))
    used = document["stages"]["runtime"]["scanners"]["scanner_check_mappings"][0]
    mapping = json.loads(files[used["copy_path"]])
    for entry in mapping["spec"]["assertion_mappings"]:
        entry["scanner_checks"] = [checks for checks in entry["scanner_checks"] if checks["tool"] != "prowler"]
    files[used["copy_path"]] = canonical_bytes(mapping)
    del files[resolution_file_path(document["unit"], 1)]
    problems = _problems(document, files)
    assert any(isinstance(what, FileNotGiven) for _, what in problems)
    assert problems[-1][0] == "stages.runtime.scanners.scanner_check_mappings.0"
    assert not only_runtime_files_not_given(problems)


def test_a_resolution_file_not_given_does_not_hide_a_reading_time_the_report_does_not_give() -> None:
    document = _record(TRACKED)
    files = dict(kept_files_of(TRACKED))
    del files[resolution_file_path(document["unit"], 1)]
    document["change"]["read_at"] = "2026-12-04T21:06:50.000Z"
    problems = _problems(document, files)
    assert ("change.read_at", "is not the time the kept report names for its findings") in problems
    assert not only_runtime_files_not_given(problems)


def test_the_mapped_list_comes_from_the_kept_mappings() -> None:
    document = _record(TRACKED)
    files = dict(kept_files_of(TRACKED))
    used = document["stages"]["runtime"]["scanners"]["scanner_check_mappings"][0]
    mapping = json.loads(files[used["copy_path"]])
    for entry in mapping["spec"]["assertion_mappings"]:
        entry["scanner_checks"] = [checks for checks in entry["scanner_checks"] if checks["tool"] != "prowler"]
    files[used["copy_path"]] = canonical_bytes(mapping)
    problems = _problems(document, files)
    assert problems and problems[0][0] == "stages.runtime.scanners.scanner_check_mappings.0"


def _edited(name: str, edit: Callable[[list[dict[str, Any]]], None]) -> list[tuple[str, str]]:
    """The problems of the sample ``name`` after ``edit`` changes its evaluations, written again as its files."""
    document = with_events(name)
    edit(document["events"])
    document, files = keep_events(document, dict(kept_files_of(name)))
    return _problems(document, files)


def test_a_removed_fail_event_is_refused() -> None:
    def remove(events: list[dict[str, Any]]) -> None:
        events[:] = [e for e in events if e["evaluation"]["status"] != "fail"]

    assert any("does not count the resources the files' evaluations" in what for _, what in _edited(TRACKED, remove))


def test_a_changed_status_is_refused() -> None:
    def change(events: list[dict[str, Any]]) -> None:
        fail = next(e for e in events if e["evaluation"]["status"] == "fail")
        fail["evaluation"]["status"] = "pass"

    with pytest.raises(ValidationError, match="an evaluation fails exactly when a check failed"):
        _edited(TRACKED, change)


def test_an_event_about_an_unresolved_identity_is_refused() -> None:
    def rename(events: list[dict[str, Any]]) -> None:
        cloud = next(i for i in events[0]["subject"]["identities"] if i["scheme"] == "aws_arn")
        cloud["value"] = cloud["value"].replace("passes", "unmanaged").replace("fails", "unmanaged")
        evaluator = events[0]["provenance"]["evaluator"]
        evaluator["result_addresses"] = [cloud["value"]]

    problems = _edited(TRACKED, rename)
    assert any("about a resource a resolution of the record names" in what for _, what in problems)


def test_a_resolution_changed_to_another_resource_than_its_evaluation_names_is_refused() -> None:
    document = _record(TRACKED)
    files = dict(kept_files_of(TRACKED))
    entries = resolutions_of(document, files)
    other = ":".join(["arn", "aws", "rds", "us-east-1", ACCOUNT, "db:never-named"])
    entries[0] = entries[0].model_copy(update={"identity": read_identity_named("aws", other)})
    document, files = with_resolutions(document, files, entries)
    problems = _problems(document, files)
    assert any(
        where.startswith("resolutions.")
        and what == "is not what resolving its identity against the applied identities documents gives"
        for where, what in problems
    )


def test_a_resolution_left_out_beside_the_count_of_resources_in_scope_is_refused() -> None:
    document = _record(TRACKED)
    document["change"]["resolutions"]["count"] = 1
    document["change"]["resolutions"]["files"][0]["count"] = 1
    with pytest.raises(ValidationError, match="counts the resources that resolve to its unit"):
        CAR.model_validate(document, context={SKIP_INTEGRITY_CHECKS: True})


def test_another_reading_digest_is_refused() -> None:
    document = _record(TRACKED)
    other = "sha256:" + "1" * 64
    document["stages"]["runtime"]["scanners"]["reports"][0]["report_digest"] = other
    document["stages"]["runtime"]["redaction"]["input"]["digest"] = other
    with pytest.raises(
        ValidationError, match="the prowler report the runtime stage kept is an entry of the evidence register"
    ):
        CAR.model_validate(document, context={SKIP_INTEGRITY_CHECKS: True})


def test_an_account_failure_the_report_does_not_give_is_listed() -> None:
    document = _record(TRACKED)
    files = dict(kept_files_of(TRACKED))
    path = document["stages"]["runtime"]["scanners"]["reports"][0]["observations"]
    observed = json.loads(files[path])
    observed["results_about_an_account_or_region"] = 1
    observed["failures_about_an_account_or_region"] = [
        {"rule_id": "rds_instance_storage_encrypted", "account": ACCOUNT, "region": None}
    ]
    files[path] = canonical_bytes(observed)
    ref = next(r for r in document["evidence_refs"] if r["path"] == path)
    ref["digest"], ref["size_bytes"] = digest(files[path]), len(files[path])
    assert _problems(document, files) == [
        ("stages.runtime.scanners.reports.0", "names observations that are not the ones its report gives")
    ]


def test_a_report_kept_with_a_wider_list_than_the_stages_is_listed() -> None:
    document = _record(TRACKED)
    files = dict(kept_files_of(TRACKED))
    scanners = document["stages"]["runtime"]["scanners"]
    report = scanners["reports"][0]
    path = next(r["path"] for r in document["evidence_refs"] if r["digest"] == report["report_digest"])
    kept = json.loads(files[path])
    # A finding of a check the stage's mapping does not name, kept with the parts only a mapped check keeps.
    wider = copy.deepcopy(kept[0])
    wider["metadata"]["event_code"] = "another_check"
    kept.append(wider)
    files[path] = canonical_bytes(kept)
    new = digest(files[path])
    old = report["report_digest"]
    obs_path = report["observations"]
    observed = json.loads(files[obs_path])
    observed["report_digest"] = new
    files[obs_path] = canonical_bytes(observed)
    text = json.dumps(document).replace(old, new)
    document = json.loads(text)
    for ref in document["evidence_refs"]:
        if ref["path"] in (path, obs_path):
            ref["digest"], ref["size_bytes"] = digest(files[ref["path"]]), len(files[ref["path"]])
    document["events"] = json.loads(json.dumps(with_events(TRACKED)["events"]).replace(old, new))
    document, files = with_resolutions(document, files, resolutions_of(document, files))
    document, files = keep_events(document, files)
    assert (
        "stages.runtime.scanners.reports.0",
        "keeps more of its scanner's report than the contract keeps",
    ) in _problems(document, files)


def test_the_runtime_stage_keeps_a_scanners_block() -> None:
    document = _record(TRACKED)
    document["stages"]["runtime"]["scanners"] = None
    with pytest.raises(ValidationError, match="kept the prowler report"):
        CAR.model_validate(document)


def test_a_runtime_report_the_cli_ran_is_refused() -> None:
    document = _record(LOCAL)
    document["stages"]["runtime"]["scanners"]["reports"][0].update(
        ran_by="iltero_cli",
        scanner_digest="sha256:" + "e" * 64,
        scanner_platform="darwin-aarch64",
        outbound_network="blocked",
        configuration_digest="sha256:" + "f" * 64,
    )
    document["stages"]["runtime"]["scanners"]["scanner_pin_digest"] = SCANNER_PIN_DIGEST
    with pytest.raises(ValidationError, match="keeps only a scanner report the pipeline ran"):
        CAR.model_validate(document, context={SKIP_INTEGRITY_CHECKS: True})


def test_a_runtime_stage_names_no_redacted_plan_requirement_or_exceptions_file() -> None:
    for field, value, message in (
        ("redacted_plan", "units/database/runtime/x", "names a redacted plan exactly when"),
        (
            "scanner_requirements",
            [{"any_of": ["prowler"], "source": "command_line"}],
            "keeps exactly one scanner report and names no",
        ),
    ):
        document = _record(LOCAL)
        document["stages"]["runtime"]["scanners"][field] = value
        with pytest.raises(ValidationError, match=message):
            CAR.model_validate(document, context={SKIP_INTEGRITY_CHECKS: True})


def test_a_runtime_stage_keeps_one_report() -> None:
    document = _record(LOCAL)
    scanners = document["stages"]["runtime"]["scanners"]
    scanners["reports"].append(copy.deepcopy(scanners["reports"][0]))
    with pytest.raises(ValidationError, match="one report per tool per stage"):
        CAR.model_validate(document, context={SKIP_INTEGRITY_CHECKS: True})


def test_every_activity_but_the_runtime_check_lists_no_pipeline_stage() -> None:
    for name, activity in ACTIVITIES.items():
        expected = frozenset({Stage.RUNTIME}) if name == "iac_runtime_check" else frozenset()
        assert activity.stages_whose_reports_only_the_pipeline_runs == expected


def test_a_runtime_check_applies_no_project_exceptions() -> None:
    assert IAC_RUNTIME_CHECK.stages_that_apply_project_exceptions == frozenset()
    assert ACTIVITIES["iac_change"].stages_that_apply_project_exceptions == frozenset({Stage.PLAN})


EVIDENCE = VECTORS / "scanner_evidence" / "iac"
CASES = [
    (name, case)
    for name in (TRACKED.removeprefix("iac/"), LOCAL.removeprefix("iac/"))
    for case in json.loads((EVIDENCE / name / "cases.json").read_text(encoding="utf-8"))
]


@pytest.mark.parametrize(("name", "case"), CASES, ids=[f"{name}:{case['name']}" for name, case in CASES])
def test_what_does_not_follow_from_the_report_a_runtime_check_kept_is_listed_as_the_vector_says(
    name: str, case: dict[str, Any]
) -> None:
    # A case changes the record of its folder unless it names another record of the vectors.
    vector = f"iac/{case.get('vector', name)}"
    document = _record(vector)
    files = dict(kept_files_of(vector))
    for pointer, value in case.get("set_record", {}).items():
        set_pointer(document, pointer, copy.deepcopy(value))
    for path, pointer, value in case.get("edit_file", []):
        edited = json.loads(files[path])
        set_pointer(edited, pointer, copy.deepcopy(value))
        files[path] = canonical_bytes(edited)
        for ref in document["evidence_refs"]:
            if ref["path"] == path:
                ref["digest"], ref["size_bytes"] = digest(files[path]), len(files[path])
    assert [list(problem) for problem in _problems(document, files)] == case["problems"]


def test_the_same_raw_report_kept_in_a_tracked_and_a_local_run_has_one_report_digest() -> None:
    digests = {
        _record(name)["stages"]["runtime"]["scanners"]["reports"][0]["report_digest"] for name in (TRACKED, LOCAL)
    }
    assert len(digests) == 1


def test_a_tracked_runtime_record_names_its_given_report_by_keyed_digest() -> None:
    for name, keyed in ((TRACKED, True), (LOCAL, False)):
        document = _record(name)
        digest_of_report = document["stages"]["runtime"]["scanners"]["reports"][0]["report_digest"]
        sources = [ref["source"] for ref in document["evidence_refs"] if ref["digest"] == digest_of_report]
        assert len(sources) == 1 and (sources[0]["digest"] is not None) == keyed
        assert not keyed or sources[0]["digest"].startswith("hmac-sha256:")


def test_a_tracked_runtime_record_keeps_a_report_the_pipeline_ran() -> None:
    car = CAR.model_validate(_record(TRACKED))
    assert car.run.opened_by == "server"
    assert {report.ran_by for report in car.stages[Stage.RUNTIME].scanners.reports} == {"pipeline"}  # type: ignore[union-attr]


def test_a_tracked_change_still_keeps_only_reports_the_cli_ran() -> None:
    document = json.loads(
        (VECTORS / "records/iac/tracked_run_scanned_with_the_served_mapping.json").read_text(encoding="utf-8")
    )
    assert {report["ran_by"] for report in document["stages"]["plan"]["scanners"]["reports"]} == {"iltero_cli"}
    document["stages"]["plan"]["scanners"]["reports"][0].update(
        ran_by="pipeline",
        scanner_digest=None,
        scanner_platform=None,
        outbound_network=None,
        configuration_digest=None,
        python_version=None,
    )
    reports = document["stages"]["plan"]["scanners"]["reports"]
    if not any(report["scanner_digest"] for report in reports):
        document["stages"]["plan"]["scanners"]["scanner_pin_digest"] = None
    with pytest.raises(ValidationError, match="keeps only scanner reports the Iltero CLI ran"):
        CAR.model_validate(document, context={SKIP_INTEGRITY_CHECKS: True})


def test_a_runtime_kept_report_is_checked_for_redaction() -> None:
    document = _record(TRACKED)
    files = dict(kept_files_of(TRACKED))
    car = CAR.model_validate(document)
    assert kept_document_redaction_problems(car, reader_kept_files(document, files)) == []
    report = document["stages"]["runtime"]["scanners"]["reports"][0]["report_digest"]
    entry = next(index for index, ref in enumerate(document["evidence_refs"]) if ref["digest"] == report)
    kept = json.loads(files[document["evidence_refs"][entry]["path"]])
    kept[0]["password"] = "x"  # noqa: S105
    files[document["evidence_refs"][entry]["path"]] = canonical_bytes(kept)
    problems = kept_document_redaction_problems(car, reader_kept_files(document, files))
    assert problems == [(f"evidence_refs.{entry}", "holds a value or a key the record's redaction policy would hide")]


def test_a_tracked_runtime_stage_exempts_no_path_from_its_redaction_policy() -> None:
    car = CAR.model_validate(_record(TRACKED))
    stage = car.stages[Stage.RUNTIME]
    exempted = stage.redaction.model_copy(
        update={"exempted": [ExemptedPath.model_validate({"path": ["a"], "reason": "it is public"})]}
    )
    changed = car.model_copy(update={"stages": {Stage.RUNTIME: stage.model_copy(update={"redaction": exempted})}})
    with pytest.raises(ValueError, match="exempts no path from its redaction policy"):
        check_stage_files(changed, None)


def test_a_tracked_runtime_stage_listing_a_resource_the_unit_does_not_select_names_no_subject() -> None:
    def add(events: list[dict[str, Any]]) -> None:
        nothing = copy.deepcopy(events[0])
        nothing["evaluation"].update(status="not_applicable", status_reason="no_subject_in_scope")
        nothing["subject"] = {"identities": [], "key": None, "kind": "resource"}
        events.append(nothing)

    # An evaluation with no subject is listed before the evaluations of the assertion's resources.
    problems = _edited(NO_SCANNER_CHECK, add)
    assert any("for each resource of the unit its target selects" in what for _, what in problems)


def test_a_resolution_also_listed_as_resolving_to_no_unit_is_never_accepted() -> None:
    document = _record(TRACKED)
    files = dict(kept_files_of(TRACKED))
    car = CAR.model_validate(document)
    assert isinstance(car.change, IacRuntimeCheck)
    kept = reader_kept_files(document, files)
    resolved = read_resolutions(car, car.change, kept)
    assert resolved.files_read == "complete"
    reading = json.loads(
        files[next(r["path"] for r in document["evidence_refs"] if r["ref_id"] == "runtime/unresolved-resources.json")]
    )
    values = [r.identity.value for r in resolved.resolutions] + [r["identity"]["value"] for r in reading["resources"]]
    named = [read_identity_named("aws", value) for value in values]
    documents = read_kept_documents(car, car.change, kept)
    assert (
        reading_names_problems(car, car.change, documents.unresolved, documents.applied, named, resolved.resolutions)
        == []
    )
    unresolved_ref = next(r for r in document["evidence_refs"] if r["ref_id"] == "runtime/unresolved-resources.json")
    unresolved = json.loads(files[unresolved_ref["path"]])
    unresolved["resources"].append(
        {
            "identity": resolved.resolutions[0].identity.model_dump(mode="json"),
            "resolution": {"outcome": "unresolved", "reason": "not_in_any_applied_identities_served"},
        }
    )
    unresolved["resources"].sort(key=lambda each: each["identity"]["value"])
    data = canonical_bytes(unresolved)
    identities = {**kept.identities, digest(data): data}
    change = car.change.model_copy(update={"unresolved_resources_digest": digest(data)})
    changed = dataclasses.replace(kept, identities=identities)
    refs = [
        ref.model_copy(update={"digest": digest(data), "size_bytes": len(data)})
        if ref.ref_id == "runtime/unresolved-resources.json"
        else ref
        for ref in car.evidence_refs
    ]
    car = car.model_copy(update={"evidence_refs": refs})
    documents = read_kept_documents(car, change, changed)
    problems = reading_names_problems(car, change, documents.unresolved, documents.applied, named, resolved.resolutions)
    assert ("change.resolutions", "is not where resolving a resource the reading names puts it") in problems


def test_the_reading_refuses_no_report_that_its_observations_read() -> None:
    """The branch that refused a reading of a report the observations read is gone: both read the same findings."""
    cases = json.loads((VECTORS / "scanner_reports" / "iac" / "prowler" / "cases.json").read_text(encoding="utf-8"))
    read = 0
    for case in cases:
        report = case_report(case)
        try:
            read_prowler(report, case["mapped_checks"], source_of(report, case["mapped_checks"]))
        except ReportError:
            continue
        prowler_reading(report, case["mapped_checks"])
        read += 1
    assert read > 10


def test_a_runtime_stage_with_no_scanners_block_never_reaches_the_reader() -> None:
    """``runtime_scanner_problems`` takes the block as there; the record's model refuses a stage without one unless
    its reading is empty."""
    document = _record(LOCAL)
    document["stages"]["runtime"]["scanners"] = None
    with pytest.raises(ValidationError, match="keeps the one report of the deployed resources it read"):
        CAR.model_validate(document, context={SKIP_INTEGRITY_CHECKS: True})


def test_an_evaluation_that_stands_on_a_scanner_cannot_be_not_evaluated_for_want_of_a_subject() -> None:
    """The reader does not check that the evaluations of a run the tool opened name no evaluator: the model refuses
    one that does."""
    document = with_events(LOCAL)
    tracked = with_events(TRACKED)["events"][0]["provenance"]
    provenance = document["events"][0]["provenance"]
    provenance.update(
        evaluator=tracked["evaluator"],
        scanner_checks=tracked["scanner_checks"],
        compiled_digest=None,
        compiler=None,
        input_digest=tracked["input_digest"],
    )
    with pytest.raises(ValidationError, match="an evaluation from a scanner's results is one of"):
        keep_events(document, dict(kept_files_of(LOCAL)))


def test_a_name_in_the_reading_that_is_no_identifier_of_its_provider_is_listed() -> None:
    document = _record(TRACKED)
    car = CAR.model_validate(document)
    assert isinstance(car.change, IacRuntimeCheck)
    reading = ProwlerReading.model_validate(
        {
            "read_at": document["change"]["read_at"],
            "covers": document["change"]["reading_covers"][0],
            "resource_identifiers": ["not an identifier"],
        }
    )
    kept = reader_kept_files(document, dict(kept_files_of(TRACKED)))
    documents = read_kept_documents(car, car.change, kept)
    assert reading_resource_problems(
        car,
        car.change,
        documents.unresolved,
        documents.applied,
        reading,
        read_resolutions(car, car.change, kept).resolutions,
    ) == [("the reading", "names a resource that is no identifier of its cloud provider")]


def test_scanner_check_mappings_that_name_no_check_of_the_reports_scanner_for_the_runtime_stage_are_listed(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    document = _record(TRACKED)
    files = reader_kept_files(document, dict(kept_files_of(TRACKED)))
    car = CAR.model_validate(document)
    assert isinstance(car.change, IacRuntimeCheck)
    scanners = car.stages[Stage.RUNTIME].scanners
    assert scanners is not None
    served = ScannerCheckMapping.model_validate(next(iter(files.scanner_check_mappings.values())))
    edited = served.model_dump(mode="json", by_alias=True)
    entries = edited["spec"]["assertion_mappings"]
    for entry in entries:
        entry["scanner_checks"] = [checks for checks in entry["scanner_checks"] if checks["tool"] != "prowler"]
    edited["spec"]["assertion_mappings"] = [entry for entry in entries if entry["scanner_checks"]]
    without = ScannerCheckMapping.model_validate(edited)
    monkeypatch.setattr(runtime_scanner_problems_module, "kept_mappings", lambda *_: [without])
    assert runtime_scanner_problems(car, car.change, files) == [
        ("stages.runtime.scanners", "keeps scanner check mappings that name no check of prowler for the runtime stage")
    ]


def _assertion_document(stages: list[str]) -> dict[str, Any]:
    """The starter that a deployed RDS instance has storage encryption on, evaluated at ``stages`` alone."""
    document = load_document(
        SHIPPED_DOCUMENTS["ILT.IAC.RESOURCE.AWS.RDS.DEPLOYED_STORAGE_ENCRYPTED"].read_text(encoding="utf-8")
    )
    document["spec"]["evidence"]["stages"] = stages
    return document


def test_an_assertion_a_mapping_maps_at_runtime_that_is_not_evaluated_at_runtime_is_listed() -> None:
    document = _record(TRACKED)
    car = CAR.model_validate(document)
    assert isinstance(car.change, IacRuntimeCheck)
    plan_only = _assertion_document(["plan"])
    named = digest_of(plan_only)
    kept = reader_kept_files(document, dict(kept_files_of(TRACKED)))
    first = read_evaluations(car, car.change, kept).events[0]
    event = first.model_copy(update={"assertion": first.assertion.model_copy(update={"digest": named})})
    files = dataclasses.replace(kept, assertions={named: plan_only})
    mapping = SHIPPED_MAPPING
    entry = next(each for each in mapping.spec.assertion_mappings if each.assertion.id == event.assertion.id)
    checks = next(each for each in entry.scanner_checks if each.tool == "prowler")
    report = json.loads((VECTORS / "scanner_reports" / "iac" / "prowler" / "report.json").read_bytes())
    mapped = ["rds_instance_storage_encrypted"]
    reading = prowler_reading(report, mapped)
    observed = read_prowler(report, mapped, source_of(report, mapped))
    shared = _SharedFacts(car, car.change, reading, files, {}, observed, None, ResolvedResources(()))
    check = _check_decided(shared, entry, checks, event)
    check.see(0, event)
    problems = check.problems(all_seen=True)
    assert problems == [("stages.runtime.scanners", "maps an assertion at a stage it is not evaluated at")]


def test_an_assertion_a_mapping_maps_at_plan_that_is_not_evaluated_at_plan_is_listed() -> None:
    document = _record("iac/local_run_scanned")
    car = CAR.model_validate(document)
    event = next(each for each in car.events_if_listed if each.assertion.id.endswith("RDS.STORAGE_ENCRYPTED"))
    runtime_only = _assertion_document(["runtime"])
    runtime_only["metadata"]["id"] = event.assertion.id
    named = digest_of(runtime_only)
    event = event.model_copy(update={"assertion": event.assertion.model_copy(update={"digest": named})})
    kept = reader_kept_files(document, dict(kept_files_of("iac/local_run_scanned")))
    files = dataclasses.replace(kept, assertions={named: runtime_only})
    entry = next(each for each in SHIPPED_MAPPING.spec.assertion_mappings if each.assertion.id == event.assertion.id)
    reading = _StageReading(
        stage=Stage.PLAN,
        where="stages.plan.scanners",
        by_digest={},
        observations={},
        not_run=frozenset({"checkov", "trivy"}),
        kept=PlanScope(unknown_paths={}, configures={}, in_scope={}),
        not_given=frozenset(),
    )
    problems: list[tuple[str, str]] = []
    _plan_assertion_problems(reading, entry, [(0, event)], files, set(), problems)
    assert ("stages.plan.scanners", "maps an assertion at a stage it is not evaluated at") in problems


def test_no_scanners_block_is_a_problem_unless_the_reading_is_empty() -> None:
    name = "iac/tracked_run_runtime_check_empty_reading"
    empty = _record(name)
    car = CAR.model_validate(empty)
    assert isinstance(car.change, IacRuntimeCheck)
    files = reader_kept_files(empty, dict(kept_files_of(name)))
    assert runtime_scanner_problems(car, car.change, files) == []
    other_reading = "sha256:" + "1" * 64
    document, kept = keep_events(with_events(name), dict(kept_files_of(name)))
    # The evaluation files name the other reading, as the body that lists them and the register that names them say.
    path = evaluation_file_path(document["unit"], 1)
    written = json.loads(kept[path])
    written["reading_digest"] = other_reading
    kept[path] = canonical_bytes(written)
    document["change"]["evaluations"]["files"][0]["digest"] = digest(kept[path])
    for ref in document["evidence_refs"]:
        if ref["path"] == path:
            ref["digest"], ref["size_bytes"] = digest(kept[path]), len(kept[path])
    car = CAR.model_validate(document, context={SKIP_INTEGRITY_CHECKS: True})
    stage = car.stages[Stage.RUNTIME]
    redaction = stage.redaction.model_copy(
        update={"input": stage.redaction.input.model_copy(update={"digest": other_reading})}
    )
    other = car.model_copy(update={"stages": {Stage.RUNTIME: stage.model_copy(update={"redaction": redaction})}})
    assert isinstance(other.change, IacRuntimeCheck)
    assert runtime_scanner_problems(other, other.change, reader_kept_files(document, kept)) == [
        ("stages.runtime.scanners", "is missing although the reading is not empty")
    ]


def test_a_runtime_evaluation_that_names_the_policy_engine_is_refused_from_the_record_alone() -> None:
    document = _record(TRACKED)
    document["change"]["evaluations"]["checks"][0]["scanner"]["engine"] = "opa"
    with pytest.raises(ValidationError, match="Input should be 'checkov', 'prowler' or 'trivy'"):
        CAR.model_validate(document, context={SKIP_INTEGRITY_CHECKS: True})


def test_a_runtime_stage_that_names_a_policy_engine_as_its_evaluator_is_refused_from_the_record_alone() -> None:
    document = _record(TRACKED)
    reference = _record("iac/local_run_scanned")["stages"]["plan"]["execution"]
    assert reference["evaluator"] is not None
    document["stages"]["runtime"]["execution"].update(evaluator=reference["evaluator"], reason=None, detail=None)
    with pytest.raises(ValidationError, match="the runtime stage ran no policy engine, so it names no evaluator"):
        CAR.model_validate(document, context={SKIP_INTEGRITY_CHECKS: True})
