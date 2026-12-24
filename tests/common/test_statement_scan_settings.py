"""Comparing what a stage of a record says it was held to for its scanners with its run statement
(``statement.scan_settings``): scanner groups, vulnerability databases, the age limit and the scanner pin, a scanner
report written before the stage's token, and the gate that keeps an image stage from keeping scanner reports without
these comparisons."""

from __future__ import annotations

import copy
import dataclasses
from collections.abc import Callable
from typing import Any

import pytest

from iltero_schemas.canonical import digest_of
from iltero_schemas.change_types import ACTIVITIES
from iltero_schemas.change_types.image.build import ImageBuild
from iltero_schemas.change_types.image.deploy import ImageDeploy
from iltero_schemas.models.common.assertion import Stage
from iltero_schemas.models.common.car import CAR, SKIP_INTEGRITY_CHECKS
from iltero_schemas.models.common.scanners import RecordedScannerRequirement
from iltero_schemas.statement import differences, scan_settings
from iltero_schemas.vectors.record_cases import case_document, valid_case
from iltero_schemas.vectors.vector_scan_settings import served_scan_settings
from tests.image.cited_scan_records import scanned_deploy
from tests.image.vulnerability_scan_records import scanned_build
from tests.statements import IMAGE_DEPLOY, Edit, compare_with_statement, differences_of, sets_in_predicate

OTHER = "sha256:" + "0" * 63 + "1"
IMAGE_BUILD_RECORD = "image/tracked_run_build.json"


@pytest.mark.parametrize(
    ("issued", "differs"),
    [("2026-11-26T00:23:12.281723Z", False), ("2026-11-26T00:23:12.281724Z", True), ("2026-11-26T00:10:00Z", False)],
    ids=["exactly the allowance before", "a microsecond more", "after the token"],
)
def test_a_scanner_report_written_before_the_token_was_issued_beyond_the_runners_clock_allowance_differs(
    issued: str, differs: bool
) -> None:
    car = scanned_build(tracked=True)
    found = compare_with_statement(
        sets_in_predicate(["units", 0, "stages", 0, "token_issued_at"], issued), IMAGE_BUILD_RECORD, car
    ).differences
    before = [d for d in found if d.reason == "scanner_report_written_before_token_issued"]
    assert [d.problem for d in before] == (
        [
            "A scanner report of a tracked stage was written before the run's token was issued, allowing 300 seconds "
            "for the runner's clock: run the scan again in this stage."
        ]
        if differs
        else []
    )


@pytest.mark.parametrize(
    ("ended", "differs"),
    [
        ("2026-11-26T00:13:15.077684Z", False),
        ("2026-11-26T00:13:15.077683Z", True),
        ("2026-11-26T00:30:00Z", False),
    ],
    ids=["exactly the allowance after", "a microsecond more", "before the run ended"],
)
def test_a_scanner_report_written_after_the_run_ended_beyond_the_runners_clock_allowance_differs(
    ended: str, differs: bool
) -> None:
    car = scanned_build(tracked=True)
    kept_until = ended.replace("2026", "2027")  # the statement keeps records 365 days after the run ended

    def end_the_run(_subjects: list[dict[str, Any]], predicate: dict[str, Any]) -> None:
        predicate["run"]["ended_at"] = ended
        predicate["retention"]["ends_at"] = kept_until

    found = compare_with_statement(end_the_run, IMAGE_BUILD_RECORD, car).differences
    late = [d for d in found if d.reason == "scanner_report_written_after_run_ended"]
    assert [d.problem for d in late] == (
        [
            "A scanner report of a tracked stage was written after the run ended, allowing 300 seconds for the "
            "runner's clock, so it cannot be a report of this run's stage."
        ]
        if differs
        else []
    )


def test_a_scanner_report_is_compared_with_the_token_only_at_a_stage_that_keeps_scanner_reports(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    edit = sets_in_predicate(["units", 0, "stages", 0, "token_issued_at"], "2026-11-26T00:30:00Z")
    car = scanned_build(tracked=True)
    found = compare_with_statement(edit, IMAGE_BUILD_RECORD, car).differences
    assert "scanner_report_written_before_token_issued" in [d.reason for d in found]
    keeping_none = dataclasses.replace(ACTIVITIES["image_build"], stages_that_keep_scanner_reports=frozenset())
    monkeypatch.setattr(scan_settings, "ACTIVITIES", {**ACTIVITIES, "image_build": keeping_none})
    found = compare_with_statement(edit, IMAGE_BUILD_RECORD, car).differences
    assert "scanner_report_written_before_token_issued" not in [d.reason for d in found]


# An image stage keeps scanner reports only where comparing its record with the run statement finds each of these
# differences: what a stage's vulnerability scans are measured against must be what the server served. Each edits the
# settings of a statement that names what the scanned record names, so the record no longer matches them.
# An edit of a statement's predicate: its settings, and, for an image deploy, the accepted build the deploy's databases
# and scanner pin are compared with.
SettingsEdit = Callable[[dict[str, Any]], None]


def _set(field: str, value: Callable[[Any], Any]) -> SettingsEdit:
    def edit(predicate: dict[str, Any]) -> None:
        predicate["settings"][field] = value(predicate["settings"][field])

    return edit


def _first_database(part: str, value: Any) -> SettingsEdit:
    """Set ``part`` of the first database the deploy's accepted build cites, or else of the first the settings name."""

    def edit(predicate: dict[str, Any]) -> None:
        build = predicate["units"][0]["accepted_build"]
        databases = (
            build["vulnerability_scans"][0]["scans"][0]["databases"]
            if build is not None
            else predicate["settings"]["vulnerability_databases"]
        )
        databases[0][part] = value

    return edit


def _other_pin(predicate: dict[str, Any]) -> None:
    build = predicate["units"][0]["accepted_build"]
    (build if build is not None else predicate["settings"])["scanner_pin_digest"] = OTHER


OTHER_SCAN_SETTINGS: tuple[tuple[str, SettingsEdit], ...] = (
    ("other scanner groups", _set("scanner_requirements", lambda groups: [] if groups else [{"any_of": ["trivy"]}])),
    ("another age limit", _set("vulnerability_database_age_limit", lambda limit: {**limit, "days": limit["days"] + 1})),
    (
        "another vulnerability database registry",
        _first_database("registry", "https://grype.anchore.io/databases/v6/another.tar.zst"),
    ),
    ("another vulnerability database digest", _first_database("digest", OTHER)),
    ("another vulnerability database size", _first_database("size_bytes", 1)),
    ("another vulnerability database schema version", _first_database("schema_version", "0")),
    ("another vulnerability database build time", _first_database("built", "2026-01-01T00:00:00Z")),
    ("another scanner pin digest", _other_pin),
)
# The differences a comparison of scan settings finds.
SCAN_SETTINGS_DIFFERENCES = {
    "scanner_requirements_differ",
    "vulnerability_database_differs",
    "vulnerability_database_age_limit_differs",
    "scanner_pin_differs",
}


def _served(car: CAR, edit: SettingsEdit | None = None) -> Edit:
    """An edit that sets the statement's settings to what the server held ``car``'s scanners to, and an image deploy's
    accepted build to the one ``car`` names, changed by ``edit``."""

    def statement_edit(_subjects: list[dict[str, Any]], predicate: dict[str, Any]) -> None:
        predicate["settings"].update(copy.deepcopy(served_scan_settings(car)))
        if isinstance(car.change, ImageDeploy) and car.change.build is not None:
            predicate["units"][0]["accepted_build"] = car.change.build.model_dump(mode="json")
        if edit is not None:
            edit(predicate)

    return statement_edit


def _scanned() -> dict[str, tuple[str, CAR]]:
    return {
        "build's plan stage": (IMAGE_BUILD_RECORD, scanned_build(tracked=True)),
        "deploy's pre-deploy stage": (IMAGE_DEPLOY, scanned_deploy()),
    }


def _comparisons_missing_for_kept_scans() -> list[str]:
    """Each comparison of a scanned build or deploy with its run statement that is missing, in words."""
    return [
        f"no difference is listed for an image {stage} held to {what} than the run's settings"
        for stage, (name, car) in _scanned().items()
        for what, edit in OTHER_SCAN_SETTINGS
        if differences_of(_served(car, edit), name, car) == differences_of(_served(car), name, car)
    ]


def _image_activities_keeping_scanner_reports() -> list[str]:
    return [
        activity.name
        for activity in (ACTIVITIES["image_build"], ACTIVITIES["image_deploy"])
        if activity.stages_that_keep_scanner_reports
    ]


def test_an_image_stage_keeps_scanner_reports_only_where_the_run_statement_compares_what_the_server_served() -> None:
    keeping = _image_activities_keeping_scanner_reports()
    assert keeping == ["image_build", "image_deploy"]
    missing = _comparisons_missing_for_kept_scans()
    assert missing == [], f"{', '.join(keeping)} keeps scanner reports without these comparisons: " + "; ".join(missing)


def test_image_activities_keeping_scanner_reports_without_the_comparisons_are_refused_by_the_gate(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(differences, "scan_settings_differences", lambda _car, _stage, _settings, _build: [])
    match = "image_build, image_deploy keeps scanner reports without these comparisons: no diff"
    with pytest.raises(AssertionError, match=match):
        test_an_image_stage_keeps_scanner_reports_only_where_the_run_statement_compares_what_the_server_served()


@pytest.mark.parametrize("stage", list(_scanned()))
def test_a_scanned_image_record_held_to_what_the_server_served_has_no_scan_settings_difference(stage: str) -> None:
    name, car = _scanned()[stage]
    assert SCAN_SETTINGS_DIFFERENCES.isdisjoint(differences_of(_served(car), name, car))


@pytest.mark.parametrize(("what", "edit"), OTHER_SCAN_SETTINGS, ids=[what for what, _ in OTHER_SCAN_SETTINGS])
@pytest.mark.parametrize("stage", list(_scanned()))
def test_each_other_scan_setting_than_the_scanned_record_names_is_one_difference_with_its_sentence(
    stage: str, what: str, edit: SettingsEdit
) -> None:
    name, car = _scanned()[stage]
    found = [
        d
        for d in compare_with_statement(_served(car, edit), name, car).differences
        if d.reason in SCAN_SETTINGS_DIFFERENCES
    ]
    named = car.stages[Stage.PLAN if "plan" in stage else Stage.PRE_DEPLOY].stage.value
    assert len(found) == 1
    assert found[0].problem.startswith(f"the {named} stage")
    if "database" in what and "age limit" not in what:
        part = what.removeprefix("another vulnerability database ")
        where = "the accepted build" if "deploy" in stage else "the run's settings"
        assert found[0].problem.endswith(f"whose {part} differs from the one in {where}")


def test_a_database_the_run_settings_do_not_name_differs() -> None:
    car = scanned_build(tracked=True)
    found = compare_with_statement(
        _served(car, _set("vulnerability_databases", lambda served: served[1:])), IMAGE_BUILD_RECORD, car
    )
    problems = [d.problem for d in found.differences if d.reason == "vulnerability_database_differs"]
    assert problems and problems[0].endswith("that is not in the run's settings")


def test_a_stated_build_time_of_the_same_instant_written_otherwise_is_the_one_served() -> None:
    car = scanned_build(tracked=True)
    built = served_scan_settings(car)["vulnerability_databases"][0]["built"]
    same_instant = built.replace("Z", ".000Z") if "." not in built else built.rstrip("0Z").rstrip(".") + "Z"
    edit = _first_database("built", same_instant)
    assert "vulnerability_database_differs" not in differences_of(_served(car, edit), IMAGE_BUILD_RECORD, car)


def test_an_iac_plan_stage_names_its_scanner_groups_and_one_that_names_no_scanners_names_none() -> None:
    assert "scanner_requirements_differ" not in differences_of(lambda _s, _p: None)
    groups = sets_in_predicate(["settings", "scanner_requirements"], [{"any_of": ["checkov"]}])
    assert differences_of(groups) == ["scanner_requirements_differ"]


def _listing(car: CAR) -> Edit:
    """An edit that makes ``car`` the record that counts at the unit's latest stage and its subject, with the reply of
    its pre-deploy stage issued at that stage's reference time."""
    record = digest_of(car.model_dump(mode="json", by_alias=True))

    def edit(subjects: list[dict[str, Any]], predicate: dict[str, Any]) -> None:
        subjects[0]["digest"]["sha256"] = record.removeprefix("sha256:")
        predicate["units"][0]["stages"][-1]["accepted_records"][-1]["digest"] = record
        for stage in predicate["units"][0]["stages"]:
            if stage["stage"] == Stage.PRE_DEPLOY.value:
                stage["reply"]["issued_at"] = car.stages[Stage.PRE_DEPLOY].reference_time.value

    return edit


def test_a_statement_naming_no_accepted_build_differs_from_a_deploy_whose_build_cites_scans() -> None:
    car = scanned_deploy()

    def no_build(subjects: list[dict[str, Any]], predicate: dict[str, Any]) -> None:
        _listing(car)(subjects, predicate)
        _served(car)(subjects, predicate)
        predicate["units"][0]["accepted_build"] = None

    assert differences_of(no_build, IMAGE_DEPLOY, car) == [
        "vulnerability_database_differs",
        "vulnerability_database_differs",
        "scanner_pin_differs",
        "another_build",
    ]


def test_a_statement_naming_no_accepted_build_differs_from_a_deploy_naming_one_by_its_build_only() -> None:
    assert differences_of(sets_in_predicate(["units", 0, "accepted_build"], None), IMAGE_DEPLOY) == ["another_build"]


def test_a_statement_naming_an_accepted_build_differs_from_a_deploy_naming_none_by_its_build_and_its_approvals() -> (
    None
):
    # The deploy naming no accepted build keeps the unknown marker for its commit review, so its approval says the
    # server could not tell whether its approver is an author, which the deploy the statement signs does not.
    no_build = valid_case("image", "image_deploy_of_a_run_the_server_opened_with_no_accepted_build")
    car = CAR.model_validate(case_document(no_build), context={SKIP_INTEGRITY_CHECKS: True})
    assert differences_of(_listing(car), IMAGE_DEPLOY, car) == ["served_part_differs", "another_build"]


def test_where_a_scanner_group_came_from_does_not_change_the_comparison_with_the_run_statement() -> None:
    car = scanned_build(tracked=True)
    change = car.change
    assert isinstance(change, ImageBuild)
    assert change.vulnerability_scans is not None
    groups = [
        RecordedScannerRequirement(any_of=group.any_of, source="project_file")
        for group in change.vulnerability_scans.scanner_requirements
    ]
    assert {group.source for group in change.vulnerability_scans.scanner_requirements} == {"server"}
    scans = change.vulnerability_scans.model_copy(update={"scanner_requirements": groups})
    other = car.model_copy(update={"change": change.model_copy(update={"vulnerability_scans": scans})})
    assert differences_of(_served(car), IMAGE_BUILD_RECORD, car) == differences_of(
        _served(other), IMAGE_BUILD_RECORD, other
    )
    assert "scanner_requirements_differ" not in differences_of(_served(other), IMAGE_BUILD_RECORD, other)


IAC_SCANNED = "iac/tracked_run_scanned_with_the_served_mapping.json"
IAC_NOT_SCANNED = "iac/tracked_run_deployed.json"


def test_a_change_made_with_an_iac_tool_whose_scanners_ran_under_the_stated_pin_does_not_differ() -> None:
    assert differences_of(lambda _subjects, _predicate: None, IAC_SCANNED) == []


def test_a_change_made_with_an_iac_tool_whose_scanners_ran_under_another_pin_than_the_stated_one_differs() -> None:
    assert differences_of(sets_in_predicate(["settings", "scanner_pin_digest"], OTHER), IAC_SCANNED) == [
        "scanner_pin_differs"
    ]


def test_a_change_made_with_an_iac_tool_whose_scanners_ran_under_a_pin_differs_from_a_statement_naming_none() -> None:
    assert differences_of(sets_in_predicate(["settings", "scanner_pin_digest"], None), IAC_SCANNED) == [
        "scanner_pin_differs"
    ]


def test_a_change_made_with_an_iac_tool_with_no_scanner_the_cli_ran_states_no_pin() -> None:
    assert differences_of(sets_in_predicate(["settings", "scanner_pin_digest"], OTHER), IAC_NOT_SCANNED) == []


def test_a_statement_naming_a_scanner_pin_does_not_differ_from_a_stage_whose_scanners_the_cli_ran_none_of() -> None:
    """The comparison runs one way, from what the record names: a run whose scanners the pipeline ran states no pin,
    and the server holds every run to the pin of its settings, so the settings name one whatever the record keeps."""
    assert differences_of(sets_in_predicate(["settings", "scanner_pin_digest"], OTHER), IAC_NOT_SCANNED) == []
