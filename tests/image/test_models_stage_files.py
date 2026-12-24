"""The files the plan stage of an image build or scan sends the server with its record, in the order it sends them, and
which of them are within the limits."""

from __future__ import annotations

import copy
import json
from collections.abc import Callable
from typing import Any

import pytest

from iltero_schemas.change_types import ImageBuild
from iltero_schemas.models.common.assertion import Stage
from iltero_schemas.models.common.car import CAR, SKIP_INTEGRITY_CHECKS
from iltero_schemas.models.image.sent_document_limits import MOST_FILES_AN_IMAGE_STAGE_SENDS, sent_document_limits
from iltero_schemas.models.image.stage_files import sent_documents, sent_documents_within_limits
from tests.conftest import VECTORS
from tests.image.vulnerability_scan_records import ANOTHER_PLATFORM_IMAGE, scanned_build

INDEX = "plan/image-index.json"
MANIFEST = "plan/scans/manifest.json"
COUNTS = "plan/scans/packages.json"
GRYPE = "plan/scans/grype.json"
TRIVY = "plan/scans/trivy.json"
IN_ORDER = (INDEX, MANIFEST, COUNTS, GRYPE, TRIVY)


def _with_size(car: CAR, ref_id: str, size: int) -> CAR:
    refs = [r.model_copy(update={"size_bytes": size}) if r.ref_id == ref_id else r for r in car.evidence_refs]
    return car.model_copy(update={"evidence_refs": refs})


def _tracked() -> CAR:
    return scanned_build(tracked=True, index=True)


def test_a_tracked_stage_sends_its_index_then_each_manifest_and_counts_document_then_each_report() -> None:
    entries = sent_documents(_tracked(), Stage.PLAN)
    assert [ref.ref_id for _name, ref in entries] == list(IN_ORDER)
    assert [name for name, _ref in entries] == [
        "image_index",
        "platform_manifest",
        "package_counts",
        "image_scanner_report",
        "image_scanner_report",
    ]


def test_a_manifest_that_both_scans_name_is_sent_once() -> None:
    car = _tracked()
    assert isinstance(car.change, ImageBuild) and car.change.vulnerability_scans is not None
    named = [scan.platform_manifest_evidence_ref for scan in car.change.vulnerability_scans.scans]
    assert named == [MANIFEST, MANIFEST]
    assert [ref.ref_id for _n, ref in sent_documents(car, Stage.PLAN)].count(MANIFEST) == 1


def test_a_run_the_tool_opened_sends_no_file() -> None:
    car = scanned_build(tracked=False, index=True)
    assert sent_documents(car, Stage.PLAN) == []
    assert sent_documents_within_limits(car, Stage.PLAN) == ((), ())


def test_a_stage_that_sends_no_scanner_document_has_none_over_a_limit() -> None:
    assert sent_documents_within_limits(_tracked(), Stage.POST_DEPLOY) == ((), ())


def test_a_deploy_sends_no_scanner_document() -> None:
    deploy = CAR.model_validate(
        json.loads((VECTORS / "records" / "image" / "tracked_run_deploy_rolled_out.json").read_text(encoding="utf-8")),
        context={SKIP_INTEGRITY_CHECKS: True},
    )
    assert all(sent_documents(deploy, stage) == [] for stage in deploy.stages)


def test_every_file_of_a_stage_is_within_its_limits_when_none_is_larger() -> None:
    sent, over = sent_documents_within_limits(_tracked(), Stage.PLAN)
    assert (sent, over) == (IN_ORDER, ())
    assert len(sent) <= MOST_FILES_AN_IMAGE_STAGE_SENDS


@pytest.mark.parametrize("ref_id", IN_ORDER)
def test_each_file_at_the_limit_of_its_kind_is_within_it_and_one_byte_over_is_not(ref_id: str) -> None:
    car = _tracked()
    limits = sent_document_limits("image_build", Stage.PLAN)
    name = next(name for name, ref in sent_documents(car, Stage.PLAN) if ref.ref_id == ref_id)
    limit = limits.documents[name].max_bytes
    # The other files are small, so only the limit of the file's own kind decides.
    at_sent, at_over = sent_documents_within_limits(_with_size(car, ref_id, limit), Stage.PLAN)
    assert ref_id in at_sent
    assert at_over == ()
    over_sent, over_over = sent_documents_within_limits(_with_size(car, ref_id, limit + 1), Stage.PLAN)
    assert ref_id in over_over and ref_id not in over_sent


def _at_the_limits(car: CAR, last: int) -> CAR:
    """``car`` with each file but the last as large as its kind may be, and the last of ``last`` bytes."""
    limits = sent_document_limits("image_build", Stage.PLAN)
    sized = car
    for name, ref in sent_documents(car, Stage.PLAN)[:-1]:
        sized = _with_size(sized, ref.ref_id, limits.documents[name].max_bytes)
    return _with_size(sized, TRIVY, last)


def test_the_stage_total_is_met_at_and_one_byte_over_refuses_the_last_file_sent() -> None:
    limits = sent_document_limits("image_build", Stage.PLAN)
    first = _at_the_limits(_tracked(), 0)
    others = sum(ref.size_bytes for _n, ref in sent_documents(first, Stage.PLAN))
    room = limits.max_stage_bytes - others
    assert 0 < room <= limits.documents["image_scanner_report"].max_bytes
    assert sent_documents_within_limits(_at_the_limits(_tracked(), room), Stage.PLAN) == (IN_ORDER, ())
    sent, over = sent_documents_within_limits(_at_the_limits(_tracked(), room + 1), Stage.PLAN)
    assert (sent, over) == (IN_ORDER[:-1], (TRIVY,))


def test_a_large_report_never_pushes_the_index_or_a_manifest_past_the_total() -> None:
    car = _tracked()
    limits = sent_document_limits("image_build", Stage.PLAN)
    big = limits.documents["image_scanner_report"].max_bytes
    # Both reports are as large as a report may be: the small files, sent first, are all within the total.
    changed = _with_size(_with_size(car, GRYPE, big), TRIVY, big)
    sent, over = sent_documents_within_limits(changed, Stage.PLAN)
    assert sent[:3] == (INDEX, MANIFEST, COUNTS)
    assert set(sent) | set(over) == set(IN_ORDER)


def test_the_scan_of_an_image_another_party_built_sends_its_files_the_same_way() -> None:
    car = CAR.model_validate(
        json.loads((VECTORS / "records" / "image" / "tracked_run_external_scan.json").read_text(encoding="utf-8")),
        context={SKIP_INTEGRITY_CHECKS: True},
    )
    entries = sent_documents(car, Stage.PLAN)
    assert car.change.activity == "external_image_scan"
    kinds = list(sent_document_limits("external_image_scan", Stage.PLAN).documents)
    assert [kinds.index(name) for name, _ in entries] == sorted(kinds.index(name) for name, _ in entries)


def _changed(car: CAR, edit: Callable[[dict[str, Any]], None]) -> CAR:
    """``car`` with its build's document edited by ``edit``, read unchecked as the tests' records are."""
    change = car.change.model_dump(mode="json", by_alias=True)
    edit(change)
    return car.model_copy(update={"change": ImageBuild.model_validate(change)})


def test_a_report_two_scans_name_is_sent_once_and_counted_once_in_the_total() -> None:
    def name_one_report(change: dict[str, Any]) -> None:
        scans = change["vulnerability_scans"]["scans"]
        scans[1]["report_evidence_ref"] = scans[0]["report_evidence_ref"]

    car = _changed(_tracked(), name_one_report)
    assert [ref.ref_id for _n, ref in sent_documents(car, Stage.PLAN)] == [INDEX, MANIFEST, COUNTS, GRYPE]
    # At the largest a report may be, once: the total holds it. Counted twice it would not hold both.
    limits = sent_document_limits("image_build", Stage.PLAN)
    report = limits.documents["image_scanner_report"].max_bytes
    assert 2 * report > limits.max_stage_bytes - 3 * 4 * 1024
    assert sent_documents_within_limits(_with_size(car, GRYPE, report), Stage.PLAN) == (
        (INDEX, MANIFEST, COUNTS, GRYPE),
        (),
    )


def test_a_record_of_two_platform_images_sends_every_manifest_before_any_counts_document_before_any_report() -> None:
    def add_a_platform(change: dict[str, Any]) -> None:
        scans = change["vulnerability_scans"]["scans"]
        for scan in list(scans):
            second = copy.deepcopy(scan)
            second["platform_digest"] = ANOTHER_PLATFORM_IMAGE
            for name in ("report", "platform_manifest", "package_counts"):
                key = f"{name}_evidence_ref"
                if second[key] is not None:
                    second[key] = f"{second[key]}.second"
            scans.append(second)
        scans.sort(key=lambda scan: (scan["platform_digest"], scan["tool"]))

    car = _tracked()
    again = [
        ref.model_copy(update={"ref_id": f"{ref.ref_id}.second"})
        for ref in car.evidence_refs
        if ref.ref_id in (MANIFEST, COUNTS, GRYPE, TRIVY)
    ]
    car = car.model_copy(update={"evidence_refs": [*car.evidence_refs, *again]})
    car = _changed(car, add_a_platform)
    assert [(name, ref.ref_id) for name, ref in sent_documents(car, Stage.PLAN)] == [
        ("image_index", INDEX),
        ("platform_manifest", f"{MANIFEST}.second"),
        ("platform_manifest", MANIFEST),
        ("package_counts", f"{COUNTS}.second"),
        ("package_counts", COUNTS),
        ("image_scanner_report", f"{GRYPE}.second"),
        ("image_scanner_report", f"{TRIVY}.second"),
        ("image_scanner_report", GRYPE),
        ("image_scanner_report", TRIVY),
    ]
