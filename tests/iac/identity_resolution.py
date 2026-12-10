"""Building the resources of the identity resolution vectors at test time: no tracked line holds a cloud identifier, so
each case names its ARNs as parts, joined here, and the placeholder ``$account`` stands for the account AWS reserves
for documentation."""

from __future__ import annotations

import copy
import json
from typing import Any

from iltero_schemas.canonical import canonical_bytes, digest
from iltero_schemas.models.common.base import API_VERSION
from iltero_schemas.models.iac.applied_identities import AppliedIdentities
from iltero_schemas.models.iac.identity_resolution import AppliedDocument
from iltero_schemas.models.iac.resource_identities import KIND, ResourceIdentities
from tests.conftest import ACCOUNT, VECTORS, binding, identity_record

CASES = json.loads((VECTORS / "identity_resolution" / "cases.json").read_text(encoding="utf-8"))


def arn_of(parts: list[str]) -> str:
    """The ARN a case names by its parts."""
    return ":".join(ACCOUNT if part == "$account" else part for part in parts)


def identity_of(parts: list[str]) -> dict[str, str]:
    return {"provider": "aws", "scheme": "aws_arn", "value": arn_of(parts)}


def _bound(entry: dict[str, Any], unit: str) -> dict[str, Any]:
    found = binding(entry["address"], entry["resource_type"], unit)
    found["cloud"]["identifier"]["value"] = arn_of(entry["identifier_parts"])
    return found


def identities_document(case: dict[str, Any]) -> dict[str, Any]:
    """The resource identities document a case's applied document names, as a JSON value."""
    unit = case.get("content_unit", case["unit"])
    removals = [
        {**_bound(entry, unit), "removal": entry["removal"]}
        for entry in sorted(case["removed"], key=lambda entry: entry["address"])
    ]
    return {
        "apiVersion": API_VERSION,
        "kind": KIND,
        "metadata": {"generator": {"name": "iltero", "version": "0.1.0"}},
        "unit": unit,
        **identity_record(
            resolved=[_bound(entry, unit) for entry in sorted(case["resolved"], key=lambda entry: entry["address"])],
            unresolved=sorted(case["unresolved"], key=lambda entry: entry["address"]),
            removed=removals,
            tool_data={"tool": "terraform", "deposed_deleted": 0, "deposed_remaining": 0},
        ),
    }


def applied_documents(applied: list[dict[str, Any]]) -> list[AppliedDocument]:
    """Each applied identities document of a case, with the entry the server signs for it, sorted by unit."""
    found = []
    for case in sorted(applied, key=lambda each: each["unit"]):
        document = copy.deepcopy(identities_document(case))
        entry = AppliedIdentities(
            unit=case["unit"],
            digest=digest(canonical_bytes(document)),
            bound_by_run=case["bound_by_run"],
            bound_at=case["bound_at"],
            withheld_addresses=sorted(case["withheld_addresses"]),
            later_apply_without_a_document=None,
        )
        found.append(AppliedDocument(entry, ResourceIdentities.model_validate(document)))
    return found
