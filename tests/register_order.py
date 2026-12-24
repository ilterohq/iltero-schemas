"""The evidence register of a record as a test builds it: in order of its paths, as the contract requires."""

from __future__ import annotations

from typing import Any

from iltero_schemas.models.common.register_order import in_register_order


def list_register_in_order(document: dict[str, Any]) -> dict[str, Any]:
    """``document``, its evidence register listed in order of the UTF-8 bytes of its entries' paths, then names."""
    document["evidence_refs"] = in_register_order(document["evidence_refs"], lambda ref: (ref["path"], ref["ref_id"]))
    return document
