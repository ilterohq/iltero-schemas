"""The shape a Terraform or OpenTofu state must have before ``terraform.state_reading`` reads it."""

from __future__ import annotations

import re
from typing import Any

from iltero_schemas.redaction.common.apply import RedactionError
from iltero_schemas.redaction.common.paths import TreePath, dotted
from iltero_schemas.redaction.common.words import key_is_shaped_like_a_credential

__all__ = ["refuse_a_state_of_another_shape"]

# The keys a state holds at its top level and under its ``values``; ``checks`` holds check results, never read.
_STATE_KEYS = frozenset({"format_version", "terraform_version", "values", "checks"})
_STATE_VALUES_KEYS = frozenset({"root_module", "outputs"})
# An unknown key a refusal may name: letters, digits and ``_``, at most 64 characters.
_PLAIN_KEY = re.compile(r"[A-Za-z0-9_]{1,64}")


def _refuse_a_module_of_another_shape(root: Any) -> None:
    """Raise ``RedactionError`` unless the state's ``root_module`` has the shape the tool writes: an object whose
    ``resources`` is a list of objects, and whose ``child_modules`` is a list of modules of the same shape. Walked
    without recursion, so a deep tree of modules is read to its end."""
    pending: list[tuple[Any, TreePath]] = [(root, ("values", "root_module"))]
    while pending:
        module, prefix = pending.pop()
        where = dotted(prefix)
        if not isinstance(module, dict):
            raise RedactionError(f"the module at {where} of the state is an object")
        resources = module.get("resources", [])
        if not isinstance(resources, list) or not all(isinstance(resource, dict) for resource in resources):
            raise RedactionError(f"the resources of the module at {where} of the state are a list of objects")
        children = module.get("child_modules", [])
        if not isinstance(children, list):
            raise RedactionError(f"the child modules of the module at {where} of the state are a list")
        pending.extend((child, (*prefix, "child_modules", index)) for index, child in enumerate(children))


def _named(lead: str, key: str) -> str:
    """``; <lead> <key>`` to end a refusal that names an unknown key, when the key is a short plain identifier no rule
    would take for a credential; nothing otherwise, so a refusal never repeats a value-like key."""
    if _PLAIN_KEY.fullmatch(key) and not key_is_shaped_like_a_credential(key):
        return f"; {lead} {key}"
    return ""


def refuse_a_state_of_another_shape(document: Any) -> None:
    """Raise ``RedactionError`` unless ``document`` has the shape of a state ``terraform show -json`` prints. A state
    with no ``values``, or no ``terraform_version``, holds nothing and is read as empty."""
    if not isinstance(document, dict):
        raise RedactionError("a state is a JSON object")
    unknown = sorted(set(document) - _STATE_KEYS)
    if unknown:
        raise RedactionError(
            "a state holds no top-level key other than format_version, terraform_version, values and checks"
            + _named("it holds", unknown[0])
        )
    values = document.get("values", {})
    if not isinstance(values, dict):
        raise RedactionError("the values of a state are an object")
    unknown = sorted(set(values) - _STATE_VALUES_KEYS)
    if unknown:
        raise RedactionError(
            "the values of a state hold no key other than root_module and outputs" + _named("they hold", unknown[0])
        )
    outputs = values.get("outputs", {})
    if not isinstance(outputs, dict) or not all(isinstance(output, dict) for output in outputs.values()):
        raise RedactionError("the outputs of a state are an object of outputs, each an object")
    if not all(isinstance(output.get("sensitive"), bool) for output in outputs.values()):
        raise RedactionError("every output of a state says whether it is sensitive, true or false")
    if "root_module" in values:
        _refuse_a_module_of_another_shape(values["root_module"])
