"""The digest of the parts a pre-deploy stage was given is the digest its redaction report names for them."""

from __future__ import annotations

import json
from typing import Any

import pytest
from pydantic import ValidationError

from iltero_schemas.change_types.common.pre_deploy_given_parts import (
    pre_deploy_given_parts_digest,
    pre_deploy_given_parts_of,
)
from iltero_schemas.models.common.car import CAR
from iltero_schemas.models.common.change_type import IAC_CHANGE_ACTIVITY, IMAGE_BUILD_ACTIVITY, IMAGE_DEPLOY_ACTIVITY
from iltero_schemas.models.common.kept_input_reader import read_kept_input_document
from iltero_schemas.profiles.stage import pre_deploy_given_parts
from iltero_schemas.redaction.common.apply import redact
from iltero_schemas.redaction.common.policy import BUILT_IN_REDACTION_POLICY
from iltero_schemas.vectors.kept_files import kept_files_by_digest
from tests.conftest import VECTORS

RECORDS = [
    "iac/tracked_run_deployed",
    "iac/tracked_run_deployed_without_server_reply",
    "iac/tracked_run_post_verify",
    "image/tracked_run_deploy_rolled_out",
    "image/local_run_deploy_rolled_out",
]


def _pre_deploy(name: str) -> tuple[CAR, dict[str, Any]]:
    """The record ``name`` and the canonical JSON of the input its first pre-deploy evaluation names."""
    car = CAR.model_validate(json.loads((VECTORS / "records" / f"{name}.json").read_text(encoding="utf-8")))
    event = next(
        e for e in car.events_if_listed if e.evaluation.stage.value == "pre_deploy" and e.provenance.input_digest
    )
    named = event.provenance.input_digest
    assert named is not None
    read = read_kept_input_document(kept_files_by_digest(name)[named], named)
    assert not isinstance(read, str)
    return car, read[1]


def test_the_parts_a_pre_deploy_stage_is_given_are_the_parts_of_its_profile_the_server_or_the_apply_job_gives() -> None:
    assert pre_deploy_given_parts(IAC_CHANGE_ACTIVITY) == {
        "evaluations",
        "approvals",
        "commit_review",
        "verified_source",
        "apply_job_details",
        "apply_job_timing",
    }
    assert pre_deploy_given_parts(IMAGE_DEPLOY_ACTIVITY) == {
        "evaluations",
        "approvals",
        "commit_review",
        "verified_source",
    }
    assert pre_deploy_given_parts(IMAGE_BUILD_ACTIVITY) == frozenset()


@pytest.mark.parametrize("name", RECORDS)
def test_the_digest_is_the_one_the_redaction_report_gives_for_the_parts(name: str) -> None:
    car, document = _pre_deploy(name)
    given_parts = pre_deploy_given_parts_of(document, pre_deploy_given_parts(car.change.activity))
    redacted = redact(given_parts, [], BUILT_IN_REDACTION_POLICY, subject="given_parts", names=())
    assert redacted.tree == given_parts
    assert pre_deploy_given_parts_digest(given_parts) == redacted.report.subject["digest"]
    stage = next(record for key, record in car.stages.items() if key.value == "pre_deploy")
    assert stage.redaction.input.digest == redacted.report.subject["digest"]


def test_a_part_the_stage_did_not_receive_is_digested_as_the_unknown_marker() -> None:
    car, document = _pre_deploy("iac/tracked_run_deployed_without_server_reply")
    given_parts = pre_deploy_given_parts_of(document, pre_deploy_given_parts(car.change.activity))
    assert set(given_parts) == pre_deploy_given_parts(car.change.activity)
    assert given_parts["verified_source"]["__unknown"] is True


@pytest.mark.parametrize(
    ("list_name", "value"),
    [
        ("redacted", [{"path": ["verified_source", "commit"], "reason": "declared_sensitive", "value_change": None}]),
        ("unknown", [["verified_source", "commit"]]),
        ("exempted", [{"path": ["verified_source", "commit"], "reason": "kept on purpose"}]),
    ],
)
def test_a_pre_deploy_stage_whose_redaction_report_lists_a_path_is_refused(list_name: str, value: object) -> None:
    record = json.loads((VECTORS / "records" / "iac" / "tracked_run_deployed.json").read_text(encoding="utf-8"))
    record["stages"]["pre_deploy"]["redaction"][list_name] = value
    with pytest.raises(ValidationError, match="the pre-deploy stage's redaction report hides no value"):
        CAR.model_validate(record)
