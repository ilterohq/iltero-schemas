"""A redacted plan a sample keeps under ``vectors/kept_files/`` (only that folder is read) is what redaction gives the
plan as the tool wrote it. Each kept plan is paired with a written plan under ``vectors/raw_plans`` by the addresses of
its resource changes, which redaction never changes, and the bytes are compared. A kept plan that shows a value
redaction now hides, or hides one it now shows, differs and fails."""

from __future__ import annotations

import json
from collections.abc import Iterator
from typing import Any

from iltero_schemas.canonical import canonical_bytes
from iltero_schemas.models.common.redaction import RedactionPolicyDocument
from iltero_schemas.redaction.common.policy import (
    BUILT_IN_REDACTION_POLICY,
    POLICY_ID,
    RedactionPolicy,
    policy_from_document,
)
from iltero_schemas.redaction.iac.plan import redact_plan
from tests.conftest import VECTORS

KEPT_FILES = VECTORS / "kept_files"

# The thirteen kept plans that no written plan under ``vectors/raw_plans`` can be compared with, named by the sample
# file that holds each and its place among that file's plans. Seven are plans the program that writes the samples took
# from its own fixtures; the others are a shipped written plan edited in places it shows, given one more tag, one more
# object to delete, or one address hidden. A kept plan not listed here must match a shipped written plan.
NO_SHIPPED_WRITTEN_PLAN = [
    "iac/cases/deployment_that_applied_another_plan_fails_the_plan_match_check.json#0",
    "iac/cases/replan_check_beside_apply_job_details_the_server_could_not_supply.json#0",
    "iac/cases/plan_resource_whose_identity_was_redacted.json#0",
    "iac/cases/state_not_read_with_a_deposed_delete_left_unknown.json#0",
    "iac/cases/state_not_read_with_a_replace_unknown_beside_deposed_objects.json#0",
    "iac/local_run_captured_providers.json#0",
    "iac/local_run_captured_providers_opentofu.json#0",
    "iac/local_run_deployed_another_plan_applied.json#1",
    "iac/local_run_postponed_storage_encryption.json#0",
    "iac/local_run_scanned_redacted_result.json#0",
    "iac/local_run_state_not_read_from_a_damaged_apply_log.json#0",
    "iac/local_run_suppressed_with_exception.json#0",
    "iac/local_run_updating_sensitive_values.json#0",
]


def _is_plan(document: Any) -> bool:
    return isinstance(document, dict) and {"planned_values", "resource_changes", "configuration"} <= set(document)


def _addresses(plan: dict[str, Any]) -> tuple[str, ...]:
    return tuple(change["address"] for change in plan["resource_changes"])


def _written_plans() -> dict[str, dict[str, Any]]:
    plans = {
        path.name: json.loads(path.read_text(encoding="utf-8"))
        for path in sorted((VECTORS / "raw_plans").rglob("*.json"))
    }
    return {name: plan for name, plan in plans.items() if _is_plan(plan)}


def _embedded_texts(value: Any) -> Iterator[str]:
    if isinstance(value, dict):
        for key, item in value.items():
            if key == "text" and isinstance(item, str):
                yield item
            else:
                yield from _embedded_texts(item)
    elif isinstance(value, list):
        for item in value:
            yield from _embedded_texts(item)


def _policy_of(texts: list[str]) -> RedactionPolicy:
    """The policy a sample's own policy file gives, or the built-in one when it keeps none."""
    for text in texts:
        try:
            document = json.loads(text)
        except ValueError:
            continue
        if isinstance(document, dict) and document.get("id") == POLICY_ID and "additional_paths" in document:
            return policy_from_document(
                RedactionPolicyDocument.model_validate(
                    {key: document[key] for key in ("id", "version", "additional_paths", "exempt_paths")}
                )
            )
    return BUILT_IN_REDACTION_POLICY


def _kept_plans() -> Iterator[tuple[str, int, dict[str, Any], str, RedactionPolicy]]:
    """Each kept plan: its sample file, its place among that file's plans, the plan, its text and its policy."""
    for path in sorted(KEPT_FILES.rglob("*.json")):
        texts = list(_embedded_texts(json.loads(path.read_text(encoding="utf-8"))))
        policy = _policy_of(texts)
        place = 0
        for text in texts:
            try:
                plan = json.loads(text)
            except ValueError:
                continue
            if _is_plan(plan):
                yield path.relative_to(KEPT_FILES).as_posix(), place, plan, text, policy
                place += 1


def test_a_kept_redacted_plan_is_what_redaction_gives_the_written_plan_it_was_made_from() -> None:
    written = _written_plans()
    given: dict[tuple[str, str], str] = {}
    unpaired, differing = [], []
    for file_name, place, plan, text, policy in _kept_plans():
        same_resources = [name for name, candidate in written.items() if _addresses(candidate) == _addresses(plan)]
        if f"{file_name}#{place}" in NO_SHIPPED_WRITTEN_PLAN:
            continue
        if not same_resources:
            unpaired.append(f"{file_name}#{place}")
            continue
        for name in same_resources:
            if (policy.digest, name) not in given:
                given[(policy.digest, name)] = canonical_bytes(
                    redact_plan("terraform", written[name], policy).tree
                ).decode()
        if text not in {given[(policy.digest, name)] for name in same_resources}:
            differing.append(f"{file_name}#{place}")
    assert unpaired == []
    assert differing == []
