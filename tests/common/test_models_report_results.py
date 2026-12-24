"""The ``scanner_reports`` result and the exception results a verifier takes from a record's activity, in the common
order."""

from __future__ import annotations

import dataclasses
import json
from types import MappingProxyType

import pytest

from iltero_schemas.change_types import ACTIVITIES
from iltero_schemas.models.common import report_results
from iltero_schemas.models.common.assertion import Stage
from iltero_schemas.models.common.car import CAR
from iltero_schemas.models.common.kept_files import KeptFiles
from iltero_schemas.models.common.report_results import NO_PINS_HELD, exception_results, scanner_reports_result
from iltero_schemas.models.common.verification_states import VerificationState
from iltero_schemas.vectors.kept_files import kept_files_of
from iltero_schemas.vectors.reader_files import reader_kept_files
from tests.common.scanner_reports import scanner_reports_result_of
from tests.conftest import VECTORS

BUILD = "image/local_run_build.json"


def _vector(name: str) -> tuple[CAR, KeptFiles]:
    document = json.loads((VECTORS / "records" / name).read_text(encoding="utf-8"))
    return CAR.model_validate(document), reader_kept_files(document, kept_files_of(name))


@pytest.mark.parametrize(
    ("keeps", "reason"), [(frozenset(), "not_in_activity"), (frozenset({Stage.PLAN}), "no_scanner_report")]
)
def test_an_activity_that_gives_no_scanner_reports_result_is_not_in_activity_only_when_it_keeps_no_report(
    keeps: frozenset[Stage], reason: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    car, kept = _vector(BUILD)
    silent = dataclasses.replace(
        ACTIVITIES["image_build"],
        scanner_reports_results=lambda _car, _problems: MappingProxyType({}),
        stages_that_keep_scanner_reports=keeps,
    )
    monkeypatch.setattr(report_results, "ACTIVITIES", {**ACTIVITIES, "image_build": silent})
    found = scanner_reports_result_of(car, kept)
    assert (found.state, found.reason, found.detail) == ("not_assessed", reason, None)


def test_the_first_result_of_the_common_order_is_taken_with_its_detail(monkeypatch: pytest.MonkeyPatch) -> None:
    car, kept = _vector(BUILD)
    held: dict[tuple[VerificationState, str], str | None] = {
        ("claimed_by_record", "ran_by_pipeline"): None,
        ("not_performed", "run_opened_locally"): "first",
    }
    loud = dataclasses.replace(ACTIVITIES["image_build"], scanner_reports_results=lambda _car, _problems: held)
    monkeypatch.setattr(report_results, "ACTIVITIES", {**ACTIVITIES, "image_build": loud})
    found = scanner_reports_result_of(car, kept)
    assert (found.state, found.reason, found.detail) == ("not_performed", "run_opened_locally", "first")


def test_an_image_build_applies_no_exception_and_an_image_deploy_only_those_the_server_served() -> None:
    assert exception_results(*_vector(BUILD), approved_by_the_run_starter=None) == {
        ("not_assessed", "not_in_activity"): None
    }
    deploy = exception_results(*_vector("image/tracked_run_deploy_rolled_out.json"), approved_by_the_run_starter=None)
    assert deploy == {("claimed_by_record", "served_exceptions_not_relied_on"): None}
    assert exception_results(*_vector("image/local_run_deploy_rolled_out.json"), approved_by_the_run_starter=None) == {}


def test_the_scanner_reports_result_rests_on_the_problems_given_and_opens_no_file() -> None:
    car, _ = _vector(BUILD)
    problems = [("events.0.provenance.input_digest", "is not the digest of the part the kept scan gives")]
    found = scanner_reports_result(car, problems, held_pins=NO_PINS_HELD)
    assert (found.state, found.reason) == ("failed", "kept_files_do_not_give_the_verdicts")
    assert found.detail is not None and "events.0.provenance.input_digest" in found.detail
    assert scanner_reports_result(car, [], held_pins=NO_PINS_HELD).state != "failed"
