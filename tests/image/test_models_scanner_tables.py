"""The tables with one entry per scanner of a container image: what each covers and how they agree."""

from __future__ import annotations

import json
from types import SimpleNamespace
from typing import Any

import pytest

from iltero_schemas.change_types.image.vulnerability_scan_problems import (
    BUILT_AFTER_THE_REPORT,
    NOT_IMPORTED,
    _BuildScanReader,
)
from iltero_schemas.models.image.scanner_reports.readers import IMAGE_SCANNER_REPORT_READERS
from iltero_schemas.models.image.scanner_rules.variants import IMAGE_SCANNER_RULES
from iltero_schemas.models.image.scanner_tools import IMAGE_SCANNER_TOOLS
from iltero_schemas.models.image.scanner_traits import IMAGE_SCANNER_TRAITS
from tests.conftest import VECTORS

KEPT = VECTORS / "scanner_reports" / "image" / "kept"


def _kept(name: str) -> Any:
    document = json.loads((KEPT / name).read_text(encoding="utf-8"))
    return IMAGE_SCANNER_REPORT_READERS[document["tool"]].read(document)


@pytest.mark.parametrize("table", [IMAGE_SCANNER_TRAITS, IMAGE_SCANNER_RULES], ids=["traits", "rules"])
def test_a_scanner_table_holds_exactly_the_image_scanners(table: Any) -> None:
    assert tuple(table) == IMAGE_SCANNER_TOOLS


@pytest.mark.parametrize("tool", IMAGE_SCANNER_TOOLS)
def test_a_report_names_its_database_exactly_when_the_scanners_traits_say_so(tool: str) -> None:
    rules = IMAGE_SCANNER_RULES[tool]
    names_it = IMAGE_SCANNER_TRAITS[tool].report_names_its_database
    assert (rules.database_of_report(_kept(f"alpine310_{tool}.json")) is not None) == names_it
    assert (rules.read_database_metadata is None) == names_it


def test_a_database_not_imported_and_built_after_the_report_lists_the_import_first() -> None:
    report = _kept("alpine310_grype.json")
    database = report.database.model_copy(update={"loaded_from": "download", "built": "2099-01-01T00:00:00Z"})
    reader: Any = SimpleNamespace(problems=[])
    _BuildScanReader._tracked_report_problems(reader, report.model_copy(update={"database": database}), "at")
    assert reader.problems == [("at", NOT_IMPORTED), ("at", BUILT_AFTER_THE_REPORT)]
