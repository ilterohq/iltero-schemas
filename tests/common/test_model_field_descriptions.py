"""Every field of every document model carries a plain description, because the published JSON Schemas show it."""

from __future__ import annotations

import importlib
import inspect
import pkgutil

import pytest
from pydantic import BaseModel

import iltero_schemas as package


def _models() -> list[type[BaseModel]]:
    """Every pydantic model class defined in the package."""
    found: dict[str, type[BaseModel]] = {}
    for info in pkgutil.walk_packages(package.__path__, "iltero_schemas."):
        module = importlib.import_module(info.name)
        for value in vars(module).values():
            if inspect.isclass(value) and issubclass(value, BaseModel) and value.__module__ == info.name:
                found[f"{value.__module__}.{value.__qualname__}"] = value
    return [found[name] for name in sorted(found)]


def test_models_are_found() -> None:
    assert len(_models()) > 100


@pytest.mark.parametrize("model", _models(), ids=lambda model: f"{model.__module__}.{model.__qualname__}")
def test_every_field_has_a_description(model: type[BaseModel]) -> None:
    missing = [name for name, field in model.model_fields.items() if not (field.description or "").strip()]
    assert not missing, f"{model.__module__}.{model.__qualname__} has fields without a description: {missing}"
