"""A stage lists each coverage gap once and in one order, so two writers list one stage's gaps the same way."""

from __future__ import annotations

import itertools
import json
from typing import Any, get_args

import pytest
from pydantic import TypeAdapter, ValidationError

from iltero_schemas.models.common.coverage import Coverage
from iltero_schemas.models.common.coverage_gaps import (
    CHECKED_AFTER_DEPLOYMENT,
    COUNT_GAP_KINDS,
    COVERAGE_GAP_KIND_GROUPS,
    IDENTITY_REASONS,
    PROVIDER_SOURCE_GAP_KINDS,
    SCANNER_RESULT_NOT_REQUIRED,
    Gap,
    sorted_coverage_gaps,
)
from tests.conftest import VECTORS

PLAN_COVERAGE: dict[str, Any] = json.loads(
    (VECTORS / "records" / "iac" / "local_run.json").read_text(encoding="utf-8")
)["stages"]["plan"]["coverage"]
GAP: TypeAdapter[Gap] = TypeAdapter(Gap)
SOURCE = "registry.terraform.io/hashicorp"
# One gap or more of each group, in the order a stage lists them. No stage lists them all: only the order is checked.
IN_ORDER: list[dict[str, Any]] = [
    {"kind": "plan_incomplete", "value": False},
    {"kind": "plan_not_applyable", "value": False},
    {"kind": "deferred_changes", "count": 1},
    {"kind": "related_copies_omitted", "count": 1},
    {"kind": "settings_matched_by_inference", "count": 1},
    {"kind": "unresolved_references", "count": 1},
    {"kind": "identity_unnameable", "plan_index": 2},
    {"kind": "identity_redacted", "plan_index": 10},
    {"kind": "provider_has_no_resource_categories", "provider_source": f"{SOURCE}/local", "count": 1},
    {"kind": "provider_has_no_resource_categories", "provider_source": f"{SOURCE}/null", "count": 1},
    {"kind": "provider_source_not_reviewed", "provider_source": "registry.terraform.io/acme/aws", "count": 1},
    {"kind": "not_in_the_reading", "count": 1},
    {"kind": "not_in_the_reading_of_a_selected_type", "count": 1},
    {"kind": "read_before_the_applied_identities", "count": 1},
    {"kind": "read_before_the_applied_identities_of_a_selected_type", "count": 1},
    {"kind": "without_a_cloud_identifier_of_a_selected_type", "count": 1},
    {"kind": "withheld_by_the_server_of_a_selected_type", "count": 1},
    {"kind": "no_applied_identities_for_the_unit"},
    {"kind": "applied_identities_older_than_the_latest_apply"},
    {"kind": "evaluator_crash", "count": 1},
    {"kind": "no_scanner_report", "count": 1},
    {"kind": "timeout", "count": 1},
    {"kind": "evaluator_did_not_decide", "engine": "checkov", "reason": "timeout", "count": 1},
    {"kind": "evaluator_did_not_decide", "engine": "trivy", "reason": "no_scanner_report", "count": 1},
    {"kind": "evaluator_did_not_decide", "engine": "trivy", "reason": "timeout", "count": 1},
    {"kind": "scanner_result_not_required", "count": 1},
    {"kind": "value_only_a_server_supplies", "count": 1},
    {"kind": "state_not_read"},
    {"kind": "checked_after_deployment", "count": 1},
]
CHECKED_AGAINST_COUNTS = {CHECKED_AFTER_DEPLOYMENT, SCANNER_RESULT_NOT_REQUIRED}
REFUSED = "a stage lists each gap once, in the fixed order of their kinds, then by plan index or by name"


def _coverage(*gaps: dict[str, Any]) -> Coverage:
    return Coverage.model_validate({**PLAN_COVERAGE, "gaps": list(gaps)})


def test_every_kind_of_gap_has_one_place_in_the_order() -> None:
    placed = [kind for kinds in COVERAGE_GAP_KIND_GROUPS for kind in kinds]
    literal = [kind for shape in get_args(Gap) for kind in get_args(shape.model_fields["kind"].annotation)]
    assert len(placed) == len(set(placed))
    assert set(placed) == COUNT_GAP_KINDS | set(literal)


def test_the_sample_gaps_cover_every_group() -> None:
    kinds = {gap["kind"] for gap in IN_ORDER}
    assert all(kinds & group for group in COVERAGE_GAP_KIND_GROUPS)


def test_gaps_are_sorted_the_same_whatever_order_they_are_given_in() -> None:
    expected = [GAP.validate_python(gap) for gap in IN_ORDER]
    assert sorted_coverage_gaps(reversed(expected)) == expected


def test_a_stage_listing_two_gaps_out_of_order_is_refused() -> None:
    # The coverage's own checks hold the others to its scope and its counts.
    checked_elsewhere = IDENTITY_REASONS | set(PROVIDER_SOURCE_GAP_KINDS) | CHECKED_AGAINST_COUNTS
    for first, second in itertools.pairwise(gap for gap in IN_ORDER if gap["kind"] not in checked_elsewhere):
        assert [gap.kind for gap in _coverage(first, second).gaps] == [first["kind"], second["kind"]]
        with pytest.raises(ValidationError, match=REFUSED):
            _coverage(second, first)


@pytest.mark.parametrize("gap", [IN_ORDER[0], {"kind": "timeout", "count": 1}], ids=["plan_flag", "count"])
def test_a_stage_listing_a_gap_twice_is_refused(gap: dict[str, Any]) -> None:
    with pytest.raises(ValidationError, match=REFUSED):
        _coverage(gap, gap)


def test_a_stage_listing_one_kind_of_count_twice_with_different_counts_is_refused() -> None:
    with pytest.raises(ValidationError, match=REFUSED):
        _coverage({"kind": "timeout", "count": 1}, {"kind": "timeout", "count": 2})


def test_the_gaps_of_a_record_are_in_order_for_each_stage() -> None:
    late = {"kind": "timeout", "count": 1, "stage": "plan"}
    early = {"kind": "deferred_changes", "count": 1, "stage": "post_deploy"}
    assert len(_coverage(late, early).gaps) == 2
    with pytest.raises(ValidationError, match=REFUSED):
        _coverage(late, {**early, "stage": "plan"})


def test_identity_gaps_are_in_the_plan_s_order_whatever_their_kinds() -> None:
    first, second = (gap for gap in IN_ORDER if gap["kind"] in IDENTITY_REASONS)
    excluded = [{"plan_index": gap["plan_index"], "id": None, "reason": gap["kind"]} for gap in (first, second)]
    coverage = {**PLAN_COVERAGE, "subjects_in_scope": {**PLAN_COVERAGE["subjects_in_scope"], "excluded": excluded}}
    listed = Coverage.model_validate({**coverage, "gaps": [first, second]}).gaps
    assert [gap.kind for gap in listed] == ["identity_unnameable", "identity_redacted"]
    with pytest.raises(ValidationError, match=REFUSED):
        Coverage.model_validate({**coverage, "gaps": [second, first]})
