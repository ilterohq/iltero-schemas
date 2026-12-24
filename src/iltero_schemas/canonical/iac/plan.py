"""A plan's digest, by a rule for each IaC tool.

Each rule drops what describes how the plan was rendered rather than what
it will change, and canonicalizes the rest. The rule over the redacted plan
also drops what changed outside the tool. A document that holds a plan
digest names the plan's tool, which picks the rule, and the rule's version
(``digest_version``).

Terraform: ``terraform show -json`` renders a saved plan. A few top-level
keys describe the rendering or the walk that produced it — when it was
rendered, by which Terraform, the state it started from, which attributes
the graph walk touched — and would make two renderings of the same change
differ. They are dropped; the rest is canonicalized (keys sorted, arrays
kept in Terraform's order). ``resource_drift`` holds the changes Terraform
found made outside it since the last apply. Two plans that differ only there
have different keyed digests and the same digest over the redacted plan.

Plan digests are keyed per run. In a run the server opened, a plan digest
is keyed with the run's digest key (``keyed_plan_digest``, versions from
``KEYED_PLAN_DIGEST_VERSIONS``): the Iltero CLI computes it from the plan it
evaluates and again from the plan the apply used, and no other program
recomputes it. In a run the tool opened, there is no key: a plan digest is
the digest of the plan as the record's redaction policy leaves it
(``redacted_plan_digest_of_kept``, versions from
``REDACTED_PLAN_DIGEST_VERSIONS``), which any reader recomputes from the
redacted plan the record keeps. Two plans that differ only in a hidden value, such as a root variable that feeds only
a provider's region or a provisioner, or only in the changes made outside the tool, have one such digest; a keyed
digest tells them apart. Each table gives its own
version values, so a tool and a version name one rule.
"""

from __future__ import annotations

from collections.abc import Mapping
from types import MappingProxyType
from typing import Any

from iltero_schemas.canonical.common.digest_versions import check_digest_version
from iltero_schemas.canonical.common.encoding import canonical_bytes, digest_of
from iltero_schemas.canonical.common.run_digest_key import (
    KEYED_PLAN_DIGEST_RULE,
    REDACTED_PLAN_DIGEST_RULE,
    RunDigestKey,
    keyed_digest,
)
from iltero_schemas.models.iac.tool_names import IacTool

__all__ = [
    "KEYED_PLAN_DIGEST_VERSIONS",
    "KEYED_PLAN_EXCLUDED_TOP_LEVEL_KEYS",
    "REDACTED_PLAN_DIGEST_VERSIONS",
    "REDACTED_PLAN_EXCLUDED_TOP_LEVEL_KEYS",
    "canonical_keyed_plan_bytes",
    "canonical_redacted_plan_bytes",
    "check_plan_digest_version",
    "keyed_plan_digest",
    "redacted_plan_digest_of_kept",
]

# The version of each tool's keyed rule; it moves when the bytes the rule produces change.
KEYED_PLAN_DIGEST_VERSIONS: Mapping[IacTool, str] = MappingProxyType({"terraform": "1"})
# The version of each tool's rule over the redacted plan; it moves too when the redaction rules change what they hide.
REDACTED_PLAN_DIGEST_VERSIONS: Mapping[IacTool, str] = MappingProxyType({"terraform": "redacted-1"})
# Removed at the top level only; a same-named key deeper in the plan is content.
KEYED_PLAN_EXCLUDED_TOP_LEVEL_KEYS: Mapping[IacTool, frozenset[str]] = MappingProxyType(
    {"terraform": frozenset({"timestamp", "terraform_version", "format_version", "prior_state", "relevant_attributes"})}
)
# The digest over the redacted plan also drops the changes made outside the tool, so it stays the digest that the
# records of runs the tool opened already hold.
REDACTED_PLAN_EXCLUDED_TOP_LEVEL_KEYS: Mapping[IacTool, frozenset[str]] = MappingProxyType(
    {"terraform": KEYED_PLAN_EXCLUDED_TOP_LEVEL_KEYS["terraform"] | {"resource_drift"}}
)


def check_plan_digest_version(tool: IacTool, version: str, plan_digest: str) -> None:
    """Raise ``ValueError`` unless ``version`` is the version of ``tool``'s rule that ``plan_digest`` is made under:
    the keyed rule for a keyed digest, the rule over the redacted plan for any other."""
    check_digest_version("plan", KEYED_PLAN_DIGEST_VERSIONS, REDACTED_PLAN_DIGEST_VERSIONS, tool, version, plan_digest)


def _without_excluded(
    excluded_keys: Mapping[IacTool, frozenset[str]], tool: IacTool, plan: dict[str, Any]
) -> dict[str, Any]:
    """``tool``'s plan without the top-level keys ``excluded_keys`` names for it; ``ValueError`` if it names none."""
    excluded = excluded_keys.get(tool)
    if excluded is None:
        raise ValueError("no plan digest rule for this tool")
    return {key: value for key, value in plan.items() if key not in excluded}


def canonical_keyed_plan_bytes(tool: IacTool, plan: dict[str, Any]) -> bytes:
    """``tool``'s plan as the keyed rule covers it, as RFC 8785 bytes; ``ValueError`` for a tool with no rule."""
    return canonical_bytes(_without_excluded(KEYED_PLAN_EXCLUDED_TOP_LEVEL_KEYS, tool, plan))


def canonical_redacted_plan_bytes(tool: IacTool, redacted_plan: dict[str, Any]) -> bytes:
    """``tool``'s redacted plan as the rule over the redacted plan covers it, as RFC 8785 bytes; ``ValueError`` for a
    tool with no rule."""
    return canonical_bytes(_without_excluded(REDACTED_PLAN_EXCLUDED_TOP_LEVEL_KEYS, tool, redacted_plan))


def keyed_plan_digest(tool: IacTool, plan: dict[str, Any], key: RunDigestKey) -> str:
    """``hmac-sha256:<hex>``: the plan's digest in a run the server opened, keyed with the run's digest key."""
    without = _without_excluded(KEYED_PLAN_EXCLUDED_TOP_LEVEL_KEYS, tool, plan)
    return keyed_digest(
        KEYED_PLAN_DIGEST_RULE, {"tool": tool, "digest_version": KEYED_PLAN_DIGEST_VERSIONS[tool], "plan": without}, key
    )


def redacted_plan_digest_of_kept(tool: IacTool, redacted_plan: dict[str, Any]) -> str:
    """``sha256:<hex>``: the plan's digest in a run the tool opened, from the plan as its record keeps it, redacted. It
    does not cover what redaction hides, so two plans that differ only there, such as a variable's value or a provider's
    region, have the same digest. Nor does it cover the changes made outside the tool."""
    without = _without_excluded(REDACTED_PLAN_EXCLUDED_TOP_LEVEL_KEYS, tool, redacted_plan)
    return digest_of(
        {
            "rule": REDACTED_PLAN_DIGEST_RULE,
            "tool": tool,
            "digest_version": REDACTED_PLAN_DIGEST_VERSIONS[tool],
            "plan": without,
        }
    )
