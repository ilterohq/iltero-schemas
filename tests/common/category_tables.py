"""Tables of resource categories an earlier release could have shipped, for the tests of documents written with one."""

from __future__ import annotations

from dataclasses import replace
from typing import Any

import pytest

from iltero_schemas.categories.common import shipped
from iltero_schemas.categories.common.shipped import EARLIER_CATEGORY_TABLES, SHIPPED_CATEGORY_TABLE


def ship_earlier_with(monkeypatch: pytest.MonkeyPatch, **parts: Any) -> str:
    """The digest of this release's table with ``parts`` in place of its own, listed for the test as a table an
    earlier release shipped."""
    table = replace(SHIPPED_CATEGORY_TABLE, **parts)
    monkeypatch.setattr(shipped, "EARLIER_CATEGORY_TABLES", {**EARLIER_CATEGORY_TABLES, table.digest(): table})
    return table.digest()


def ship_earlier(monkeypatch: pytest.MonkeyPatch, *without: str) -> str:
    """The digest of an earlier table that has none of the Terraform types ``without`` of AWS, as if nobody had
    reviewed them, and is otherwise this release's."""
    categories_of_types = SHIPPED_CATEGORY_TABLE.categories_of_types["terraform"]["aws"]
    uncategorized = SHIPPED_CATEGORY_TABLE.uncategorized_types["terraform"]["aws"]
    return ship_earlier_with(
        monkeypatch,
        categories_of_types={
            "terraform": {
                "aws": {name: category for name, category in categories_of_types.items() if name not in without}
            }
        },
        uncategorized_types={"terraform": {"aws": uncategorized - set(without)}},
    )
