"""The records of a build the admission vector cases need besides ``records/image/tracked_run_build.json``: the same
build with a check that failed, and the same build whose evidence has gaps.

Each is written again from the build's record and read with every check the record model makes, so it is a record the
contract accepts, never an edit it refuses.
"""

from __future__ import annotations

import copy
from typing import Any

from iltero_schemas.canonical import canonical_bytes, digest, digest_of, required_assertion_digest
from iltero_schemas.models.common.car import CAR
from iltero_schemas.models.common.coverage import Coverage, StageOutcome, stage_outcome
from iltero_schemas.models.common.record_coverage import combine_in_order

# The gap of the record whose evidence has gaps: the plan flag of an IaC change that says its plan is incomplete.
INCOMPLETE_PLAN_GAP = {"kind": "plan_incomplete", "stage": None, "value": False}


def _events_file(events: list[dict[str, Any]]) -> bytes:
    return canonical_bytes({"apiVersion": "iltero.com/v1", "events": events, "kind": "AssuranceEvents"})


def _recount(record: dict[str, Any]) -> None:
    """The plan stage's events file, counts, verdict and evidence status, and the record's, written again from its
    events as they now stand."""
    stage, events = record["stages"]["plan"], record["events"]
    data = _events_file(events)
    stage["events"].update(count=len(events), digest=digest(data))
    for ref in record["evidence_refs"]:
        if ref["path"] == stage["events"]["path"]:
            ref.update(digest=digest(data), size_bytes=len(data))
    coverage = stage["coverage"]
    triples = {(e["assertion"]["id"], e["assertion"]["version"], e["assertion"]["digest"]) for e in events}
    coverage["assertions_required"].update(
        value=len(triples), required_assertion_digest=required_assertion_digest(triples)
    )
    coverage["assertions_evaluated"] = len(triples)
    coverage["evaluations"] = len(events)
    for counts in (coverage["status_counts"], *coverage["evaluator_status_counts"].values()):
        for status in counts:
            counts[status] = sum(1 for event in events if event["evaluation"]["status"] == status)
    outcome = stage_outcome(Coverage.model_validate(coverage))
    stage["verdict"] = outcome.verdict.model_dump(mode="json", by_alias=True)
    stage["evidence_status"] = outcome.evidence_status.model_dump(mode="json", by_alias=True)
    outcomes = {
        name: StageOutcome.model_validate({key: held[key] for key in ("coverage", "verdict", "evidence_status")})
        for name, held in record["stages"].items()
    }
    whole = combine_in_order(record["expected_stages"], outcomes).model_dump(mode="json", by_alias=True)
    record["coverage"], record["verdict"], record["evidence_status"] = (
        whole["coverage"],
        whole["verdict"],
        whole["evidence_status"],
    )
    record["coverage"]["subjects_in_scope"] = copy.deepcopy(coverage["subjects_in_scope"])


def _checked(record: dict[str, Any]) -> bytes:
    """The canonical bytes of ``record``, once it passes every check the record model makes."""
    car = CAR.model_validate(record)
    data = canonical_bytes(record)
    if digest(data) != digest_of(car.model_dump(mode="json", by_alias=True)):
        raise ValueError("the record is not the canonical form of its own model")
    return data


def build_with_a_failed_check(base: dict[str, Any]) -> dict[str, Any]:
    """``base``, a build whose checks all passed, with its first check failed: its event, the stage's counts, its
    verdict (``not_met``) and the record's."""
    record = copy.deepcopy(base)
    evaluation = record["events"][0]["evaluation"]
    evaluation["status"] = "fail"
    evaluation["policy_reason"] = "assert: false; tests exists is false"
    evaluation["observations"]["predicates"][0].update(status="false", matched=0, actual={"count": 0, "type": "array"})
    _recount(record)
    _checked(record)
    return record


def build_with_gaps_in_its_evidence(base: dict[str, Any]) -> dict[str, Any]:
    """``base`` with a gap in its evidence: every check still passed (verdict ``met``), and the evidence has gaps.

    The gap is a stand-in made at the model level. No image build produces one with a verdict of ``met``: a gap an image
    build can have changes its verdict, or needs a second evaluator's decision the vectors keep no scan for. The gap
    used is the plan flag of an IaC change, which the record model accepts in any stage's coverage and an image build
    has no plan to set."""
    record = copy.deepcopy(base)
    record["stages"]["plan"]["coverage"]["gaps"] = [dict(INCOMPLETE_PLAN_GAP)]
    _recount(record)
    _checked(record)
    return record
