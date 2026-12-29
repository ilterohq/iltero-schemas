"""Checking the evaluation inputs of an IaC change against the record's redaction policy.

An evaluation input is the AssuranceContext the policy evaluator read for one evaluation. The input of a plan check
holds the values of one resource, and of the resources related to it, as the plan has them. The pipeline redacts them
before it keeps the input. A redaction policy can name a project's own attribute paths, such as
``ingress[*].cidr_blocks``. Each is matched from where a resource's values start, so a check needs those places
(anchors). ``evaluation_input_reading`` gives them from the input alone, so every reader checks an input the same way.

An input does not carry the tool's own flags for sensitive values: neither the plan's, nor the state's for a check
settled after the deployment. A value the tool flagged that was left as it is, or a copy of one elsewhere, is not found
here unless a rule of the policy finds it. The rules judge the whole input, so the names the run gives itself, such as
its repository, are judged too. In the name of a Git branch or tag (``git_names.evaluation_input_git_names``), text such
as ``token=refresh`` is not read as a credential. When a rule still hides a branch or tag name, such as one holding
an access token, the input can no longer be read as an evaluation input, since the marker that replaces a hidden value
is not a valid name.
"""

from __future__ import annotations

from collections.abc import Mapping
from types import MappingProxyType
from typing import Any, Final

from iltero_schemas.models.common.redaction import RedactionPolicyDocument
from iltero_schemas.models.iac.tool_names import IacTool
from iltero_schemas.redaction.common.git_names import evaluation_input_git_names
from iltero_schemas.redaction.common.marks import Reading
from iltero_schemas.redaction.common.paths import TreePath
from iltero_schemas.redaction.common.policy import policy_from_document
from iltero_schemas.redaction.common.problems import RedactionProblems, redaction_problems
from iltero_schemas.redaction.common.shown_settings import shown_settings_in

__all__ = ["evaluation_input_reading", "evaluation_input_redaction_problems"]

# Where resource values start in what only the plan's tool says about a resource (``resource.tool_data``), by tool:
# for Terraform, the identity an import block names. The other fields are addresses, reasons, attribute names and the
# id an import block names, which no attribute path names.
_TOOL_DATA_ANCHORS: Final[Mapping[IacTool, tuple[TreePath, ...]]] = MappingProxyType(
    {"terraform": (("importing", "identity"),)}
)


def _values_of(prefix: TreePath) -> list[TreePath]:
    """Where the values of the resource at ``prefix`` start: before and after the change."""
    return [(*prefix, "before"), (*prefix, "after")]


def _shown_settings_of(resource: Mapping[str, Any], prefix: TreePath) -> dict[TreePath, str]:
    """The settings of the resource at ``prefix`` whose value is shown, before and after the change."""
    return {
        path: resource_type
        for side in ("before", "after")
        for path, resource_type in shown_settings_in(resource.get("type"), resource.get(side), (*prefix, side)).items()
    }


def evaluation_input_reading(document: Mapping[str, Any]) -> Reading:
    """Where resource values start in the evaluation input ``document`` (the anchors), read from the input itself. The
    marks and names are always empty, since an input carries none. The anchors are, in this order: ``resource.before``
    and ``resource.after``; the places in ``resource.tool_data`` where values start (for Terraform,
    ``importing.identity``); then ``before`` and ``after`` of each related resource whose values the input carries.
    Each is listed whether or not the input holds a value there. The settings are those of the resource and of each
    related one whose value is shown although their name reads like a credential's.
    ``document`` is the JSON of an evaluation input (``kept_input_reader.read_kept_input_document``). An input about no
    resource has no anchor."""
    resource = document.get("resource")
    if resource is None:
        return Reading([], [], [], {})
    anchors = _values_of(("resource",))
    shown_settings = _shown_settings_of(resource, ("resource",))
    anchors += [("resource", "tool_data", *path) for path in _TOOL_DATA_ANCHORS[resource["tool_data"]["tool"]]]
    for index, related in enumerate(resource["related"]):
        if related["resource"] is not None:
            place: TreePath = ("resource", "related", index, "resource")
            anchors += _values_of(place)
            shown_settings |= _shown_settings_of(related["resource"], place)
    return Reading([], anchors, [], shown_settings)


def evaluation_input_redaction_problems(
    policy: RedactionPolicyDocument, document: Mapping[str, Any]
) -> RedactionProblems:
    """What ``policy``, the redaction policy a record writes out (``CAR.redaction_policy``), would still hide in the
    evaluation input ``document``, the JSON of an input as ``kept_input_reader.read_kept_input_document`` gives it.
    Only the rules that read the document alone are applied again: an empty result does not show that the input holds no
    secret. The check reads every value of the input, so its cost grows with the input's size and the
    policy's paths. Raises ``RedactionError`` for a document that nests deeper than a check reads, which
    ``read_kept_input_document`` never gives.
    Call only with the policy of a record whose structure holds (``check_structure``).

    Inputs that share a field, such as the plan, need that field checked only once: checking ``{name: value}`` for each
    field at the top of an input finds together what checking the whole input finds, and the counts add up. Each call
    still lists only its own first problems. A smaller piece than such a field is not judged the same way."""
    reading = evaluation_input_reading(document)
    return redaction_problems(
        policy_from_document(policy),
        document,
        marks=reading.marks,
        anchors=reading.anchors,
        names=reading.names,
        shown_settings=reading.shown_settings,
        git_names=evaluation_input_git_names(document),
    )
