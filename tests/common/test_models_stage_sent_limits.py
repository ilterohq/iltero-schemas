"""Splitting the files a stage sends into those within its limits and those over one, the same for every change type."""

from __future__ import annotations

import json
from collections.abc import Callable
from typing import Any

import pytest

from iltero_schemas.models.common.assertion import Stage
from iltero_schemas.models.common.change_type import ActivityName
from iltero_schemas.models.common.document_names import DocumentName
from iltero_schemas.models.common.sent_documents import DEFAULT_REFUSAL_REASON, SentDocumentError, SentDocumentLimits
from iltero_schemas.models.common.stage_sent_limits import StageSentLimits, split_by_limits, stage_sent_limits
from iltero_schemas.models.image.package_counts import PackageCountsError
from iltero_schemas.models.image.platform_manifest import PlatformManifestError
from iltero_schemas.models.image.raw_index import ImageIndexError
from iltero_schemas.models.image.scanner_reports.common import ReportError
from tests.conftest import VECTORS

SPLITS = json.loads((VECTORS / "sent_document_splits" / "cases.json").read_text(encoding="utf-8"))

Files = list[tuple[DocumentName, str, int]]
KINDS = StageSentLimits(
    documents={
        "image_index": SentDocumentLimits(max_bytes=10, max_values=5),
        "image_scanner_report": SentDocumentLimits(max_bytes=40, max_values=5),
    },
    max_stage_bytes=50,
)


def test_a_file_at_the_limit_of_its_kind_is_within_it_and_one_byte_over_is_not() -> None:
    assert split_by_limits(KINDS, [("image_index", "a", 10)]) == (("a",), ())
    assert split_by_limits(KINDS, [("image_index", "a", 11)]) == ((), ("a",))


def test_files_that_reach_the_stage_total_are_within_it_and_the_file_that_passes_it_is_not() -> None:
    at: Files = [("image_index", "a", 10), ("image_scanner_report", "b", 40)]
    assert split_by_limits(KINDS, at) == (("a", "b"), ())
    over: Files = [("image_index", "a", 10), ("image_scanner_report", "b", 40), ("image_index", "c", 1)]
    assert split_by_limits(KINDS, over) == (("a", "b"), ("c",))


def test_a_file_over_a_limit_takes_no_room_from_the_files_after_it() -> None:
    files: Files = [("image_index", "a", 11), ("image_scanner_report", "b", 40), ("image_index", "c", 10)]
    assert split_by_limits(KINDS, files) == (("b", "c"), ("a",))


def test_the_files_sent_first_decide_which_is_over_the_total() -> None:
    files: Files = [("image_scanner_report", "big", 40), ("image_index", "index", 10), ("image_index", "other", 10)]
    assert split_by_limits(KINDS, files) == (("big", "index"), ("other",))
    assert split_by_limits(KINDS, list(reversed(files))) == (("other", "index"), ("big",))


def test_no_file_gives_nothing_within_or_over() -> None:
    assert split_by_limits(KINDS, []) == ((), ())


def test_the_limits_a_table_holds_for_a_stage_are_found_and_any_other_stage_is_refused_in_one_sentence() -> None:
    table: dict[tuple[ActivityName, Stage], StageSentLimits] = {("image_build", Stage.PLAN): KINDS}
    assert stage_sent_limits(table, "image_build", Stage.PLAN) is KINDS
    with pytest.raises(ValueError, match="the plan stage of an image_deploy record sends no scanner document"):
        stage_sent_limits(table, "image_deploy", Stage.PLAN)


@pytest.mark.parametrize("case", SPLITS, ids=[case["name"] for case in SPLITS])
def test_the_split_vectors_give_the_files_within_the_limits_and_those_over_one(case: dict[str, Any]) -> None:
    limits = StageSentLimits(
        documents={name: SentDocumentLimits(**each) for name, each in case["limits"]["documents"].items()},
        max_stage_bytes=case["limits"]["max_stage_bytes"],
    )
    files: Files = [(each["kind"], each["key"], each["size_bytes"]) for each in case["files"]]
    assert split_by_limits(limits, files) == (tuple(case["within"]), tuple(case["over"]))


@pytest.mark.parametrize("error", [ReportError, PlatformManifestError, PackageCountsError, ImageIndexError])
def test_the_error_of_a_reader_is_a_sent_document_error_that_without_a_reason_is_not_of_its_kind(
    error: Callable[..., SentDocumentError],
) -> None:
    assert issubclass(error, SentDocumentError)  # type: ignore[arg-type]
    assert error("a sentence").reason == DEFAULT_REFUSAL_REASON == "not_a_document_of_its_kind"
    assert error("a sentence", "holds_a_redacted_value").reason == "holds_a_redacted_value"
