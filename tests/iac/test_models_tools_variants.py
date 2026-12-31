from __future__ import annotations

from types import SimpleNamespace

import pytest

from iltero_schemas.models.iac.tool_names import IAC_TOOLS
from iltero_schemas.models.iac.tools import variants


def test_a_tool_keyed_part_of_another_tool_than_its_document_names_is_refused() -> None:
    # Only Terraform's variants exist, so the parts here stand in for another tool's.
    variants.check_tool_data("terraform", [SimpleNamespace(tool="terraform")], "tool_data")
    with pytest.raises(ValueError, match="resource.tool_data is keyed by the tool terraform"):
        variants.check_tool_data("terraform", [SimpleNamespace(tool="pulumi")], "resource.tool_data")


def test_every_iac_tool_has_a_reader_of_the_resources_its_plan_acts_on() -> None:
    assert set(variants.PLANNED_RESOURCE_READERS) == set(IAC_TOOLS)
