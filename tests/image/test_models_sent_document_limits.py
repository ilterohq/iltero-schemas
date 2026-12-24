"""The limits of the documents a stage that scans a container image sends, chosen by the activity and the stage."""

from __future__ import annotations

import pytest

from iltero_schemas.canonical.common.encoding import canonical_bytes, digest
from iltero_schemas.change_types.common.registry import ACTIVITIES
from iltero_schemas.models.common.assertion import Stage
from iltero_schemas.models.common.change_type import ActivityName
from iltero_schemas.models.common.sent_documents import SentDocumentError, SentDocumentLimits
from iltero_schemas.models.image.naming import IMAGE_INDEX, MAX_INDEX_BYTES, MAX_PLATFORM_DIGESTS
from iltero_schemas.models.image.package_counts import read_package_counts
from iltero_schemas.models.image.platform_manifest import read_platform_manifest
from iltero_schemas.models.image.scanner_reports.readers import read_kept_image_report
from iltero_schemas.models.image.scanner_tools import IMAGE_SCANNER_TOOLS
from iltero_schemas.models.image.sent_document_limits import (
    IMAGE_INDEX_LIMITS,
    KEPT_SCANNER_REPORT_LIMITS,
    MOST_FILES_AN_IMAGE_STAGE_SENDS,
    PACKAGE_COUNTS_LIMITS,
    PLATFORM_MANIFEST_LIMITS,
    sent_document_limits,
)
from iltero_schemas.redaction.common.policy import BUILT_IN_REDACTION_POLICY


def test_a_build_and_the_scan_of_an_image_another_party_built_share_the_limits_of_their_plan_stage() -> None:
    build = sent_document_limits("image_build", Stage.PLAN)
    assert sent_document_limits("external_image_scan", Stage.PLAN) is build
    assert dict(build.documents) == {
        IMAGE_INDEX: IMAGE_INDEX_LIMITS,
        "platform_manifest": PLATFORM_MANIFEST_LIMITS,
        "package_counts": PACKAGE_COUNTS_LIMITS,
        "image_scanner_report": KEPT_SCANNER_REPORT_LIMITS,
    }


def test_the_documents_of_the_plan_stage_are_listed_in_the_order_it_sends_them_the_small_ones_first() -> None:
    kinds = list(sent_document_limits("image_build", Stage.PLAN).documents)
    assert kinds[-1] == "image_scanner_report"
    assert kinds[0] == IMAGE_INDEX


@pytest.mark.parametrize(("activity", "stage"), [("image_build", Stage.POST_DEPLOY), ("image_deploy", Stage.PLAN)])
def test_a_stage_that_sends_no_scanner_document_has_no_limits(activity: str, stage: Stage) -> None:
    with pytest.raises(ValueError, match=f"the {stage.value} stage of an {activity} record sends no scanner document"):
        sent_document_limits(activity, stage)  # type: ignore[arg-type]


def test_an_index_is_limited_in_bytes_by_the_one_limit_an_index_reader_refuses_above() -> None:
    assert IMAGE_INDEX_LIMITS.max_bytes == MAX_INDEX_BYTES


def test_the_most_files_the_stage_sends_follow_from_the_platforms_and_the_scanners() -> None:
    # One index, and for each platform image a report of each scanner, its manifest and its package counts document.
    assert MOST_FILES_AN_IMAGE_STAGE_SENDS == 1 + MAX_PLATFORM_DIGESTS * (len(IMAGE_SCANNER_TOOLS) + 2)


@pytest.mark.parametrize("activity", ["image_build", "external_image_scan"])
def test_the_kinds_of_document_a_stage_has_limits_for_are_the_kinds_its_activity_may_send(
    activity: ActivityName,
) -> None:
    limits = sent_document_limits(activity, Stage.PLAN)
    assert set(limits.documents) == ACTIVITIES[activity].documents_a_stage_may_send[Stage.PLAN]


def _read_with(kind: str, data: bytes) -> object:
    reader = {
        "platform_manifest": read_platform_manifest,
        "package_counts": read_package_counts,
        "image_scanner_report": read_kept_image_report,
    }[kind]
    return reader(data, size_bytes=len(data), named_digest=digest(data), policy=BUILT_IN_REDACTION_POLICY)


@pytest.mark.parametrize(
    ("kind", "limits"),
    [
        ("platform_manifest", PLATFORM_MANIFEST_LIMITS),
        ("package_counts", PACKAGE_COUNTS_LIMITS),
        ("image_scanner_report", KEPT_SCANNER_REPORT_LIMITS),
    ],
)
def test_a_document_of_exactly_its_value_limit_is_counted_within_it_and_one_more_value_is_over_it(
    kind: str, limits: SentDocumentLimits
) -> None:
    # A list of n zeros has n + 1 values: the list itself and each zero. Neither is a document of its kind, but only the
    # one over the limit is refused for its size.
    at = canonical_bytes([0] * (limits.max_values - 1))
    over = canonical_bytes([0] * limits.max_values)
    assert len(over) <= limits.max_bytes
    with pytest.raises(SentDocumentError) as within:
        _read_with(kind, at)
    assert within.value.reason == "not_a_document_of_its_kind" and "more values" not in str(within.value)
    with pytest.raises(SentDocumentError, match="holds more values") as refused:
        _read_with(kind, over)
    assert refused.value.reason == "over_its_limits"
