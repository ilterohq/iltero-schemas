"""The redaction vectors ``refresh_vectors.py`` writes: what redaction and its check give for each case of
``vectors/redaction``, ``vectors/redaction_problems`` and
``vectors/evaluation_input_redaction``, and the built-in redaction policy."""

from __future__ import annotations

import json
from collections.abc import Mapping
from pathlib import Path
from typing import Any

from iltero_schemas.canonical import CanonicalizationError, canonical_bytes, canonical_redacted_state_bytes
from iltero_schemas.models.common.redaction import RedactionPolicyDocument
from iltero_schemas.redaction.common.apply import NO_SHOWN_SETTINGS, RedactionError, redact
from iltero_schemas.redaction.common.marks import Mark
from iltero_schemas.redaction.common.paths import TreePath
from iltero_schemas.redaction.common.policy import BUILT_IN_REDACTION_POLICY, RedactionPolicy, policy_from_document
from iltero_schemas.redaction.common.problems import redaction_problems
from iltero_schemas.redaction.common.value_change import OBSERVATION_SUBJECT
from iltero_schemas.redaction.iac.plan import redact_plan, redacted_plan_digest
from iltero_schemas.redaction.iac.sent_documents import document_reading
from iltero_schemas.redaction.iac.state import STATE_MARK_READERS, redact_state, redacted_state_digest
from iltero_schemas.vectors.evaluation_input_redaction_cases import (
    evaluation_input_redaction_cases,
    written_shown_settings,
)

PACKAGE = Path(__file__).resolve().parent.parent / "src" / "iltero_schemas"
VECTORS = PACKAGE / "vectors"
REDACTION_VECTORS = VECTORS / "redaction"
REDACTION_PROBLEM_VECTORS = VECTORS / "redaction_problems"
RAW_STATES = VECTORS / "raw_states"


def _dump(document: object) -> bytes:
    return json.dumps(document, indent=2, ensure_ascii=False).encode("utf-8") + b"\n"


def _redacted(
    case: dict[str, Any],
    tree: Any,
    marks: list[Mark],
    anchors: list[Any],
    *,
    subject: str = "vector",
    names: list[Any] | None = None,
    shown_settings: Mapping[TreePath, str] = NO_SHOWN_SETTINGS,
) -> dict[str, Any]:
    """What ``redact`` gives for a case: the redacted tree and its report's lists, or the refusal."""
    policy = policy_of(case)
    try:
        result = redact(
            tree,
            marks,
            policy,
            subject=subject,
            anchors=[tuple(anchor) for anchor in anchors],
            known_sensitive=case.get("known_sensitive", []),
            names=[tuple(name) for name in names or []],
            shown_settings=shown_settings,
        )
    except RedactionError as error:
        return {"refused": str(error)}
    report = result.report
    return {
        "redacted": result.tree,
        "report": {key: getattr(report, key) for key in ("redacted", "unknown", "exempted")},
    }


def policy_of(case: dict[str, Any]) -> RedactionPolicy:
    """The redaction policy a case writes out."""
    return policy_from_document(RedactionPolicyDocument.model_validate(case["policy"]))


def _marks(written: list[dict[str, Any]]) -> list[Mark]:
    return [Mark(tuple(mark["path"]), mark["reason"], mark["declared_sensitive"]) for mark in written]


def _written_marks(marks: list[Mark]) -> list[dict[str, Any]]:
    return [
        {"path": list(mark.path), "reason": mark.reason, "declared_sensitive": mark.declared_sensitive}
        for mark in marks
    ]


def state_of(case: dict[str, Any]) -> Any:
    """The state a case of ``redaction/iac/state_inputs.json`` names: written in the case, or a captured file of
    ``raw_states/iac``, whole or under one of its top-level keys (a refresh-only plan's ``prior_state``)."""
    if "state" in case:
        return case["state"]
    named = case["raw_state"]
    document = json.loads((RAW_STATES / "iac" / named["file"]).read_text(encoding="utf-8"))
    return document if named["under"] is None else document[named["under"]]


def state_cases() -> list[dict[str, Any]]:
    """For each state of ``redaction/iac/state_inputs.json``: its marks and anchors, the state as the case's policy
    leaves it, the bytes its digest is taken of and the digest, or why the state is refused."""
    cases: list[dict[str, Any]] = json.loads(
        (REDACTION_VECTORS / "iac" / "state_inputs.json").read_text(encoding="utf-8")
    )["cases"]
    for case in cases:
        tool, tree, policy = case["tool"], state_of(case), policy_of(case)
        try:
            marks, anchors, _names, _settings = STATE_MARK_READERS[tool](tree)
            kept = redact_state(tool, tree, policy).tree
        except (RedactionError, CanonicalizationError) as error:
            case["refused"] = str(error)
            continue
        case["marks"] = _written_marks(marks)
        case["anchors"] = [list(anchor) for anchor in anchors]
        case["kept_state"] = kept
        case["canonical"] = canonical_redacted_state_bytes(tool, kept).decode("utf-8")
        case["redacted_state_digest"] = redacted_state_digest(tool, tree, policy)
    return cases


def redaction_vectors() -> dict[Path, bytes]:
    """The built-in redaction policy, what ``redact`` gives for each case of ``redaction/inputs.json``, the marks,
    anchors and redacted plan for each plan of ``redaction/iac/plan_inputs.json``, and what ``redaction_problems`` finds
    in each document of ``redaction_problems/inputs.json`` and ``evaluation_input_redaction_problems`` in each
    evaluation input of ``evaluation_input_redaction/inputs.json``."""
    written_policy = {
        "document": BUILT_IN_REDACTION_POLICY.document().model_dump(mode="json"),
        "canonical": canonical_bytes(BUILT_IN_REDACTION_POLICY.as_dict()).decode("utf-8"),
        "digest": BUILT_IN_REDACTION_POLICY.digest,
    }
    cases = json.loads((REDACTION_VECTORS / "inputs.json").read_text(encoding="utf-8"))["cases"]
    for case in cases:
        case.update(_redacted(case, case["tree"], _marks(case["marks"]), case["anchors"]))
    plans = json.loads((REDACTION_VECTORS / "iac" / "plan_inputs.json").read_text(encoding="utf-8"))["cases"]
    for case in plans:
        try:
            # The plan as a record keeps it, every copy of a sensitive string hidden too; or why it is refused.
            kept = redact_plan(case["tool"], case["plan"], policy_of(case))
        except RedactionError as error:
            case["refused"] = str(error)
            continue
        marks, anchors, names, shown_settings = document_reading("redacted_plan", case["tool"], case["plan"])
        case["marks"] = _written_marks(marks)
        case["anchors"] = [list(anchor) for anchor in anchors]
        case["names"] = [list(name) for name in names]
        case["shown_settings"] = written_shown_settings(shown_settings)
        case.update(
            _redacted(case, case["plan"], marks, case["anchors"], names=case["names"], shown_settings=shown_settings)
        )
        if "refused" not in case:
            # Its digest in a run the tool opened.
            case["kept_plan"] = kept.tree
            case["redacted_plan_digest"] = redacted_plan_digest(case["tool"], case["plan"], policy_of(case))
    observed = json.loads((REDACTION_VECTORS / "iac" / "observation_inputs.json").read_text(encoding="utf-8"))["cases"]
    for case in observed:
        # What a plan stage observed, redacted as its record's report names it, value changes included.
        case.update(_redacted(case, case["tree"], _marks(case["marks"]), case["anchors"], subject=OBSERVATION_SUBJECT))
    problems = json.loads((REDACTION_PROBLEM_VECTORS / "inputs.json").read_text(encoding="utf-8"))["cases"]
    for case in problems:
        marks, anchors, names, shown_settings = document_reading(case["document_name"], case["tool"], case["document"])
        policy = policy_from_document(RedactionPolicyDocument.model_validate(case["policy"]))
        found = redaction_problems(
            policy, case["document"], marks=marks, anchors=anchors, names=names, shown_settings=shown_settings
        )
        case["problems"] = [
            {"path": list(problem.path), "at": problem.at, "rule": problem.rule} for problem in found.problems
        ]
        case["count"] = found.count
    return {
        REDACTION_VECTORS / "policy.json": _dump(written_policy),
        REDACTION_VECTORS / "cases.json": _dump({"cases": cases}),
        REDACTION_VECTORS / "iac" / "plan_cases.json": _dump({"cases": plans}),
        REDACTION_VECTORS / "iac" / "observation_cases.json": _dump({"cases": observed}),
        REDACTION_VECTORS / "iac" / "state_cases.json": _dump({"cases": state_cases()}),
        REDACTION_PROBLEM_VECTORS / "cases.json": _dump({"cases": problems}),
        VECTORS / "evaluation_input_redaction" / "cases.json": _dump({"cases": evaluation_input_redaction_cases()}),
    }
