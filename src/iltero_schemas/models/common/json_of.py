"""A model, or a list of models, as the JSON a document holds it."""

from __future__ import annotations

from typing import Any

__all__ = ["json_of"]


def json_of(value: Any) -> Any:
    """``value`` as JSON writes it: a model by its aliases, a list item by item, anything else as it is."""
    if isinstance(value, list):
        return [json_of(item) for item in value]
    return value.model_dump(mode="json", by_alias=True) if hasattr(value, "model_dump") else value
