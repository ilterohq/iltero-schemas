"""The cases of the redaction check of an evaluation input: what ``evaluation_input_redaction/cases.json`` gives for
each case ``inputs.json`` writes.

A case names a kept input by record vector and the index of the evaluation that read it (``vector`` and ``event``), the
values set in it (``set``, JSON Pointers) and a redaction policy (``policy``). ``cases.json`` adds the ``anchors``,
where the input's resource values start (every place ``evaluation_input_reading`` names, in its order, whether or not
the input holds a value there), the ``shown_settings``, whose value is shown although their name reads like a
credential's (``path`` and ``resource_type``), the ``git_names``, where it names a Git branch or tag, and what the check
finds: the ``problems`` (``path``, ``at`` and ``rule``) and their ``count``.
"""

from __future__ import annotations

import copy
import json
from collections.abc import Mapping
from typing import Any

from iltero_schemas.models.common.redaction import RedactionPolicyDocument
from iltero_schemas.redaction.common.git_names import evaluation_input_git_names
from iltero_schemas.redaction.common.paths import TreePath
from iltero_schemas.redaction.iac.evaluation_inputs import (
    evaluation_input_reading,
    evaluation_input_redaction_problems,
)
from iltero_schemas.vectors.kept_files import kept_files_by_digest
from iltero_schemas.vectors.paths import VECTORS
from iltero_schemas.vectors.plans import set_pointer

__all__ = ["evaluation_input_redaction_cases", "input_of_case", "written_shown_settings"]


def written_shown_settings(shown_settings: Mapping[TreePath, str]) -> list[dict[str, Any]]:
    """The settings a reading shows although their name reads like a credential's, as a case writes them out."""
    return [{"path": list(path), "resource_type": resource_type} for path, resource_type in shown_settings.items()]


def input_of_case(case: Mapping[str, Any]) -> dict[str, Any]:
    """The JSON of the kept input ``case`` names, with the values the case sets."""
    record = json.loads((VECTORS / "records" / case["vector"]).read_bytes())
    named = record["events"][case["event"]]["provenance"]["input_digest"]
    document: dict[str, Any] = json.loads(kept_files_by_digest(case["vector"].removesuffix(".json"))[named])
    for pointer, value in case["set"].items():
        set_pointer(document, pointer, copy.deepcopy(value))
    return document


def evaluation_input_redaction_cases() -> list[dict[str, Any]]:
    """The cases of ``evaluation_input_redaction``, each with its anchors, its Git names and what the check finds."""
    inputs = json.loads((VECTORS / "evaluation_input_redaction" / "inputs.json").read_text(encoding="utf-8"))
    cases = []
    for case in inputs["cases"]:
        document = input_of_case(case)
        reading = evaluation_input_reading(document)
        found = evaluation_input_redaction_problems(RedactionPolicyDocument.model_validate(case["policy"]), document)
        cases.append(
            {
                **case,
                "anchors": [list(anchor) for anchor in reading.anchors],
                "shown_settings": written_shown_settings(reading.shown_settings),
                "git_names": [list(place) for place in evaluation_input_git_names(document)],
                "problems": [{"path": list(each.path), "at": each.at, "rule": each.rule} for each in found.problems],
                "count": found.count,
            }
        )
    return cases
