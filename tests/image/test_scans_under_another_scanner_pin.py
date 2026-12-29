"""Image records whose scans ran under another scanner pin than the one this package ships: their scanner runs are not
compared with the shipped pin, and the ``scanner_reports`` result says so, for a build, a scan of an external image and
a deploy that cites either."""

from __future__ import annotations

import json
from typing import Any

import pytest

from iltero_schemas.canonical.common.encoding import canonical_bytes, digest
from iltero_schemas.change_types import ImageDeploy
from iltero_schemas.models.common import pinned_scanner
from iltero_schemas.models.common.car import CAR
from iltero_schemas.models.common.kept_files import KeptFiles
from iltero_schemas.models.common.pinned_scanner import pinned_scanner_problems, stages_under_another_scanner_pin
from iltero_schemas.models.common.report_results import scanner_reports_result
from iltero_schemas.models.common.run_statement import RunStatement
from iltero_schemas.scanners import SCANNER_PIN_DIGEST
from iltero_schemas.statement import RecordComparison, VerifiedRunStatement, compare_record
from iltero_schemas.vectors.kept_files import kept_files_by_digest, kept_files_of
from iltero_schemas.vectors.reader_files import reader_kept_files
from iltero_schemas.vectors.vector_run_statements import vector_run_statement_predicate
from iltero_schemas.vectors.vector_signing_keys import SERVER_KEY_ID
from iltero_schemas.verifier.statement_results import held_by_run_statement, pins_held_by_statement, scanner_pin_held
from tests.common.scanner_reports import record_results_of, scanner_report_problems_of, scanner_reports_result_of
from tests.conftest import VECTORS
from tests.image.cited_scan_records import scanned_deploy
from tests.image.vulnerability_scan_records import scanned_build, scans_document
from tests.statements import KEYS, record_of, statement_document, statement_of

OTHER_PIN = "sha256:" + "d" * 64
A_THIRD_PIN = "sha256:" + "e" * 64
BUILD = "image/tracked_run_build_scanned_by_both_scanners.json"
EXTERNAL_SCAN = "image/tracked_run_external_scan.json"
DEPLOY = "image/tracked_run_deploy_accepted_by_its_digest_with_a_scan.json"
DEPLOY_OF_A_BUILD = "image/tracked_run_deploy_rolled_out.json"
# Each record vector with the stage that names the pin.
RECORDS = [(BUILD, "plan"), (EXTERNAL_SCAN, "plan"), (DEPLOY, "pre_deploy")]
# What a reader says of each record under a pin that is not unknown. The build's image holds no package a scanner reads,
# so no scanner met its required group, which comes first.
UNDER_ANOTHER = ("claimed_by_record", "ran_under_another_scanner_pin")
SAID_OF = [
    (BUILD, ("not_performed", "scanner_requirement_not_met_for_a_platform_image")),
    (EXTERNAL_SCAN, UNDER_ANOTHER),
    (DEPLOY, UNDER_ANOTHER),
]


def _under(pin: str, car: CAR) -> CAR:
    """``car`` with its scans naming the scanner pin ``pin`` and a first run no shipped run gives the digest of."""
    change: Any = car.change
    if isinstance(car.change, ImageDeploy):
        accepted = change.accepted_external_image
        scan = accepted.scan.model_copy(update={"scanner_pin_digest": pin})
        platform_image = scan.vulnerability_scans[0]
        first = platform_image.scans[0]
        details = first.run_details.model_copy(update={"configuration_digest": A_THIRD_PIN})
        scans = [first.model_copy(update={"run_details": details}), *platform_image.scans[1:]]
        images = [platform_image.model_copy(update={"scans": scans}), *scan.vulnerability_scans[1:]]
        scan = scan.model_copy(update={"vulnerability_scans": images})
        update: dict[str, Any] = {"accepted_external_image": accepted.model_copy(update={"scan": scan})}
    else:
        block = change.vulnerability_scans
        first = block.scans[0]
        details = first.run_details.model_copy(update={"configuration_digest": A_THIRD_PIN})
        scans = [first.model_copy(update={"run_details": details}), *block.scans[1:]]
        update = {"vulnerability_scans": block.model_copy(update={"scanner_pin_digest": pin, "scans": scans})}
    return car.model_copy(update={"change": change.model_copy(update=update)})


def _files(name: str) -> KeptFiles:
    document = json.loads((VECTORS / "records" / name).read_text(encoding="utf-8"))
    return reader_kept_files(document, kept_files_of(name.removesuffix(".json")))


def _statement(name: str, car: CAR, signed: str) -> RunStatement:
    """The statement of ``car``, the record vector ``name`` changed, that signs ``signed`` for its unit: in its
    settings, or, for a deploy, in the external image it says the server accepted."""
    record_digest = digest(canonical_bytes(car.model_dump(mode="json", by_alias=True)))
    subjects = [{"name": car.unit, "digest": {"sha256": record_digest.removeprefix("sha256:")}}]
    predicate = vector_run_statement_predicate(car, record_digest, kept_files_by_digest(name))
    accepted = predicate["units"][0]["accepted_external_image"]
    stated = predicate["settings"] if accepted is None else accepted["scan"]
    stated["scanner_pin_digest"] = signed
    return RunStatement.model_validate(statement_document(subjects, predicate))


def _compared(name: str, signed: str) -> tuple[CAR, RunStatement, RecordComparison]:
    """The record vector ``name`` with its scans naming ``OTHER_PIN``, its statement signing ``signed``, and how they
    compare."""
    car = _under(OTHER_PIN, record_of(name)[0])
    statement = _statement(name, car, signed)
    verified = VerifiedRunStatement(statement, b"", "sha256:" + "0" * 64, KEYS[SERVER_KEY_ID])
    comparison = compare_record(car, verified, KEYS, _files(name))
    assert comparison.listed_as == "subject"
    return car, statement, comparison


@pytest.mark.parametrize(("name", "stage"), RECORDS)
def test_scans_under_another_pin_are_not_compared_with_the_shipped_one(name: str, stage: str) -> None:
    car, _ = record_of(name)
    shipped = stages_under_another_scanner_pin(car)
    assert (shipped, pinned_scanner_problems(car)) == ([], [])
    other = _under(OTHER_PIN, car)
    assert stages_under_another_scanner_pin(other) == [(stage, OTHER_PIN)]
    assert pinned_scanner_problems(other) == []


@pytest.mark.parametrize(("name", "stage"), RECORDS)
def test_scans_under_a_pin_no_release_shipped_give_unknown_scanner_pin(name: str, stage: str) -> None:
    result = scanner_reports_result_of(_under(OTHER_PIN, record_of(name)[0]), _files(name))
    assert (result.state, result.reason) == ("failed", "unknown_scanner_pin")
    assert result.detail is not None and OTHER_PIN in result.detail and f"the {stage} stage" in result.detail


@pytest.mark.parametrize(("name", "said"), SAID_OF)
def test_scans_under_a_pin_an_earlier_release_shipped_are_not_failed(
    name: str, said: tuple[str, str], monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(pinned_scanner, "EARLIER_SCANNER_PIN_DIGESTS", frozenset({OTHER_PIN}))
    result = scanner_reports_result_of(_under(OTHER_PIN, record_of(name)[0]), _files(name))
    assert (result.state, result.reason) == said


def test_a_build_that_met_its_required_group_under_an_earlier_pin_says_its_runs_were_not_compared() -> None:
    scans = scans_document(True)
    for scan in scans["scans"]:
        scan.update(scan_read=True, reasons=[])
    car = _under(OTHER_PIN, scanned_build(tracked=True, scans=scans, outcomes=False))
    result = scanner_reports_result(car, [], held_pins=frozenset({OTHER_PIN}))
    assert (result.state, result.reason) == UNDER_ANOTHER
    assert result.detail == (
        f"the plan stage relies on scanner runs made under the scanner pin {OTHER_PIN}, not the one Iltero ships, so "
        "the scanner release and how it was run were not compared with it"
    )
    assert scanner_pin_held(result, car) == result


@pytest.mark.parametrize(("name", "said"), SAID_OF)
def test_a_run_statement_that_signs_the_pin_never_says_the_runs_name_the_shipped_release(
    name: str, said: tuple[str, str]
) -> None:
    car, statement, comparison = _compared(name, OTHER_PIN)
    assert comparison.differences == []
    kept = _files(name)
    found = record_results_of(car, kept, finished=False)
    assert (found["scanner_reports"].state, found["scanner_reports"].reason) == ("failed", "unknown_scanner_pin")
    problems = scanner_report_problems_of(car, kept)
    held = held_by_run_statement(car, kept, found, statement, comparison, problems)["scanner_reports"]
    assert (held.state, held.reason) == said


@pytest.mark.parametrize("name", [name for name, _ in RECORDS])
def test_a_run_statement_that_signs_another_pin_differs_from_the_record(name: str) -> None:
    car, statement, comparison = _compared(name, A_THIRD_PIN)
    assert "scanner_pin_differs" in [found.reason for found in comparison.differences]
    assert pins_held_by_statement(car, statement) == frozenset()


def test_the_pin_a_deploys_statement_holds_is_the_accepted_external_images_and_never_the_settings() -> None:
    car, statement, _ = _compared(DEPLOY, A_THIRD_PIN)
    settings = statement.predicate.settings.model_copy(update={"scanner_pin_digest": OTHER_PIN})
    predicate = statement.predicate.model_copy(update={"settings": settings})
    assert pins_held_by_statement(car, statement.model_copy(update={"predicate": predicate})) == frozenset()


def test_the_pin_a_statement_holds_for_a_deploy_of_a_build_is_the_accepted_builds() -> None:
    car = scanned_deploy()
    change: Any = car.change
    build = change.build.model_copy(update={"scanner_pin_digest": OTHER_PIN})
    car = car.model_copy(update={"change": change.model_copy(update={"build": build})})
    assert stages_under_another_scanner_pin(car) == [("pre_deploy", OTHER_PIN)]
    statement = statement_of(DEPLOY_OF_A_BUILD)
    held = []
    for signed in (OTHER_PIN, A_THIRD_PIN):
        accepted = build.model_copy(update={"scanner_pin_digest": signed})
        unit = statement.predicate.units[0].model_copy(update={"unit": car.unit, "accepted_build": accepted})
        predicate = statement.predicate.model_copy(update={"units": [unit]})
        held.append(pins_held_by_statement(car, statement.model_copy(update={"predicate": predicate})))
    assert held == [frozenset({OTHER_PIN}), frozenset()]


def test_scans_that_kept_no_report_name_no_scanner_run_so_their_pin_is_not_said_to_be_one_a_scanner_ran_under() -> None:
    car = _under(OTHER_PIN, record_of(BUILD)[0])
    change: Any = car.change
    scans = [scan.model_copy(update={"run_details": None}) for scan in change.vulnerability_scans.scans]
    block = change.vulnerability_scans.model_copy(update={"scans": scans})
    car = car.model_copy(update={"change": change.model_copy(update={"vulnerability_scans": block})})
    assert stages_under_another_scanner_pin(car) == []


def test_a_scan_of_a_local_run_names_no_pin_and_the_iltero_clis_runs_are_compared_with_the_shipped_one() -> None:
    car = scanned_build()
    change: Any = car.change
    assert change.vulnerability_scans.scanner_pin_digest is None
    assert stages_under_another_scanner_pin(car) == []
    tracked = scanned_build(tracked=True)
    body: Any = tracked.change
    scans = body.vulnerability_scans
    first = scans.scans[0]
    details = first.run_details.model_copy(update={"configuration_digest": A_THIRD_PIN})
    changed = [first.model_copy(update={"run_details": details}), *scans.scans[1:]]
    block = scans.model_copy(update={"scanner_pin_digest": None, "scans": changed})
    local = car.model_copy(update={"change": body.model_copy(update={"vulnerability_scans": block})})
    assert [where for where, _ in pinned_scanner_problems(local)] == [
        "change.vulnerability_scans.scans.0.run_details.configuration_digest"
    ]


def test_scans_under_the_shipped_pin_that_name_another_run_still_fail_with_other_scanner_named() -> None:
    car = _under(SCANNER_PIN_DIGEST, record_of(BUILD)[0])
    result = scanner_reports_result(car, [], held_pins=frozenset())
    assert (result.state, result.reason) == ("failed", "other_scanner_named")
