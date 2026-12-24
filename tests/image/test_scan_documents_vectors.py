"""The scan document vectors: each file a stage of an image build or scan sends, and each served database, that a
program must refuse, is refused with the case's sentence and, for a document a stage sends, its reason."""

from __future__ import annotations

from typing import Any

import pytest

from iltero_schemas.vectors.scan_document_cases import CASES, REFUSAL_KEYS, refusal_of


def _names() -> list[str]:
    return [case["name"] for case in CASES]


def test_no_two_cases_share_a_name() -> None:
    assert len(set(_names())) == len(CASES)


@pytest.mark.parametrize("case", CASES, ids=_names())
def test_a_case_is_refused_with_its_sentence_and_reason(case: dict[str, Any]) -> None:
    assert refusal_of(case) == {key: case[key] for key in REFUSAL_KEYS if key in case}


def test_every_check_a_case_names_is_one_a_case_covers_for_a_message_the_contract_gives() -> None:
    assert {case["check"] for case in CASES} == {
        "stage_limits",
        "image_index",
        "platform_manifest",
        "package_counts",
        "kept_report",
        "given_scanner_report",
        "stage_file_not_sent",
        "served_database",
    }
