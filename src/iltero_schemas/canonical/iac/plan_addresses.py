"""The resource addresses a plan names, and their keyed digests.

An address is how the tool names one resource of a plan, such as ``module.app.aws_s3_bucket.logs["a"]``. The server
that opened a run compares the addresses a finished deployment reports with those of the plan it approved. It receives
keyed digests of the plan's addresses, so the list sends no address in plain text.

``addresses_named_in_plan`` reads the plan as the tool wrote it, never the copy a record keeps, where redaction can
replace an address. For Terraform it lists every managed resource named in ``resource_changes`` and in
``resource_drift``, each address and each ``previous_address`` once, sorted as text. Data sources are left out, and so
are the changes in ``deferred_changes``: this apply does not make them, so a deployment that reports one is not the
plan's. An absent section is empty; a refresh-only plan has no ``resource_changes``.

What the list does and does not say:

- The list is what the program that read the plan reports. The server cannot recompute it from the plan's digest, so a
  match is the pipeline's own word, not an independent check.
- An address names a resource in the configuration, not a particular cloud object. The object behind it can change, as
  in a replacement or an import.
- The list includes resources the plan leaves unchanged, and the old address of a moved resource. A match shows the
  deployment touched nothing the plan does not name, not that it changed only what the plan changes.
- A refresh-only plan names only what changed outside the tool.
- A deposed copy, the old object a replacement left behind, has the address of its current object.
- Terraform actions (``action`` blocks, run during an apply) are not resources and are not listed.
- A plan made with ``-target`` names only what it touches.
- The comparison is of exact text: a deployment must report each address spelled exactly as the plan spells it.
- The number of addresses is visible to whoever gets the digests.
- The server holds the run's key, so it can confirm a guessed address.
"""

from __future__ import annotations

from collections.abc import Callable, Mapping
from types import MappingProxyType
from typing import Any, Final

from iltero_schemas.canonical.common.run_digest_key import PLAN_ADDRESS_DIGEST_RULE, RunDigestKey, keyed_digest
from iltero_schemas.models.common.size_limits import ADDRESS_MAX_LENGTH, MAX_RESOURCES
from iltero_schemas.models.iac.tool_names import IacTool

__all__ = [
    "PLAN_ADDRESS_READERS",
    "addresses_named_in_plan",
    "keyed_addresses_named_in_plan",
    "keyed_plan_address_digest",
]

# The plan sections of Terraform that name the resources the plan changes or found changed outside the tool.
_TERRAFORM_SECTIONS: Final = ("resource_changes", "resource_drift")
_MANAGED: Final = "managed"
_DATA_SOURCE: Final = "data"
# Every Terraform plan this reader knows is of the first major version of the format.
_FORMAT_VERSION_PREFIX: Final = "1."


def _address_text(value: object, section: str, what: str) -> str:
    if not isinstance(value, str) or not value:
        raise ValueError(f"an entry of the plan's {section} has {what} that is not text")
    if len(value) > ADDRESS_MAX_LENGTH:
        raise ValueError(f"an entry of the plan's {section} has {what} longer than {ADDRESS_MAX_LENGTH} characters")
    return value


def _terraform_addresses(plan: Any) -> list[str]:
    if not isinstance(plan, dict):
        raise ValueError("a plan is a JSON object")
    version = plan.get("format_version")
    if not isinstance(version, str) or not version.startswith(_FORMAT_VERSION_PREFIX):
        raise ValueError(f"the plan's format version is not text starting with {_FORMAT_VERSION_PREFIX}")
    addresses: set[str] = set()
    for section in _TERRAFORM_SECTIONS:
        entries = plan.get(section, [])
        if not isinstance(entries, list):
            raise ValueError(f"the plan's {section} is not a list")
        for entry in entries:
            if not isinstance(entry, dict):
                raise ValueError(f"an entry of the plan's {section} is not an object")
            mode = entry.get("mode")
            if not isinstance(mode, str):
                raise ValueError(f"an entry of the plan's {section} has no mode as text")
            if mode == _DATA_SOURCE:
                continue
            if mode != _MANAGED:
                raise ValueError(f"an entry of the plan's {section} has a mode that is neither managed nor data")
            addresses.add(_address_text(entry.get("address"), section, "an address"))
            if "previous_address" in entry:
                addresses.add(_address_text(entry["previous_address"], section, "a previous address"))
            if len(addresses) > MAX_RESOURCES:
                raise ValueError(f"the plan names more than {MAX_RESOURCES} resource addresses")
    return sorted(addresses)


# The reader of each IaC tool's plan, as ``PLAN_MARK_READERS`` holds the reader of its marks.
PLAN_ADDRESS_READERS: Mapping[IacTool, Callable[[Any], list[str]]] = MappingProxyType(
    {"terraform": _terraform_addresses}
)


def addresses_named_in_plan(tool: IacTool, plan: Any) -> list[str]:
    """Every managed resource address that ``plan`` names, as ``tool`` wrote it, once each and sorted as text.

    Raises ``ValueError`` for a tool with no reader; a plan that is not an object; a Terraform plan whose format
    version is not text starting with ``1.``; a section that is not a list; an entry that is not an object; an entry
    whose mode is missing, not text or unknown; a managed entry whose address, or whose previous address when it has
    one, is empty, not text or longer than ``ADDRESS_MAX_LENGTH``; and a plan with more than ``MAX_RESOURCES``
    addresses, current and previous together. A message never quotes an address."""
    reader = PLAN_ADDRESS_READERS.get(tool)
    if reader is None:
        raise ValueError("no plan address reader for this tool")
    return reader(plan)


def keyed_plan_address_digest(tool: IacTool, address: str, key: RunDigestKey) -> str:
    """``hmac-sha256:<hex>``: the keyed digest of one resource ``address`` of a plan ``tool`` wrote."""
    return keyed_digest(PLAN_ADDRESS_DIGEST_RULE, {"tool": tool, "address": address}, key)


def keyed_addresses_named_in_plan(tool: IacTool, plan: Any, key: RunDigestKey) -> list[str]:
    """The keyed digest of every address ``addresses_named_in_plan`` lists, sorted as text after keying, so the order
    never shows where an address stands among the others."""
    return sorted(keyed_plan_address_digest(tool, address, key) for address in addresses_named_in_plan(tool, plan))
