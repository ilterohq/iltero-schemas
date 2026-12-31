"""A product is one scanner, infrastructure as code (IaC) tool or cloud provider. Shared modules of ``categories``,
``change_types``, ``models`` and ``scanners`` import no product's module: they read a table with one entry for each
product. Only imports are checked, not a comparison with a product's name."""

from __future__ import annotations

import ast
from pathlib import Path

import pytest

import iltero_schemas
from iltero_schemas.models.common.scanners import SCANNER_TOOLS
from iltero_schemas.models.iac.tool_names import IAC_TOOLS
from iltero_schemas.models.image.scanner_rules import variants

PACKAGE = Path(iltero_schemas.__file__).parent
# The layers whose shared modules serve every product.
LAYERS = ("categories", "change_types", "models", "scanners")
PROVIDERS = PACKAGE / "models" / "providers"
# The modules that hold the tables, which are the only ones to join the products' modules.
TABLES = frozenset(
    {
        "models.iac.scanner_reports.readers",
        "models.iac.tools.variants",
        "models.image.scanner_reports.readers",
        "models.image.scanner_reports.variants",
        "models.image.scanner_rules.variants",
        "models.providers.registry",
    }
)
# The names a shared module gives that a product's module defines.
PRODUCT_NAMES_IN_SHARED_MODULES = {
    "change_types.image.vulnerability_scan_problems": {
        "models.image.scanner_rules.grype": {"GRYPE_IMPORTED_DATABASE"},
        "models.image.scanner_rules.trivy": {"TRIVY_IGNORE_FILE"},
    },
    "models.iac.plan_relations": {"models.iac.tools.terraform_plan": {"plan_configures"}},
    "models.iac.scanner_addresses": {
        "models.iac.tools.terraform_plan": {"plan_resource_addresses", "split_address"},
    },
    "models.iac.scanner_verdicts": {"models.iac.tools.terraform_plan": {"plan_unknown_paths"}},
    "models.image.scan_outcome": {
        "models.image.scanner_rules.grype": {
            "END_OF_LIFE_ALERTS_SECTION",
            "END_OF_LIFE_ALERTS_SETTING",
            "END_OF_LIFE_PROVIDER",
        },
        "models.image.scanner_rules.trivy": {"TRIVY_JAVA_RESULT_TYPES", "TRIVY_NO_FAMILY", "found_java_packages"},
    },
}


def _name(path: Path) -> str:
    return ".".join(path.relative_to(PACKAGE).with_suffix("").parts)


def _is_of_one_product(path: Path) -> bool:
    """Whether the module at ``path`` is one product's: a cloud provider's, or named after a scanner or an IaC tool."""
    if path.parent == PROVIDERS:
        return path.stem not in ("__init__", "registry")
    return path.stem.split("_")[0] in {*SCANNER_TOOLS, *IAC_TOOLS}


MODULES = {_name(path): path for layer in LAYERS for path in sorted((PACKAGE / layer).rglob("*.py"))}
PRODUCT_MODULES = frozenset(name for name, path in MODULES.items() if _is_of_one_product(path))


def _imported_from_products(source: str) -> dict[str, set[str]]:
    """The product modules ``source`` imports, each with the names it takes from it; a module imported whole gives its
    own name."""
    found: dict[str, set[str]] = {}
    prefix = f"{PACKAGE.name}."
    for node in ast.walk(ast.parse(source)):
        if isinstance(node, ast.Import):
            pairs = [(alias.name, alias.name) for alias in node.names]
        elif isinstance(node, ast.ImportFrom) and node.module:
            pairs = [(node.module, alias.name) for alias in node.names]
            pairs += [(f"{node.module}.{alias.name}", alias.name) for alias in node.names]
        else:
            continue
        for module, name in pairs:
            if (short := module.removeprefix(prefix)) in PRODUCT_MODULES:
                found.setdefault(short, set()).add(name)
    return found


def test_no_shared_module_imports_one_products_module() -> None:
    shared = MODULES.keys() - PRODUCT_MODULES - TABLES
    imported = {name: _imported_from_products(MODULES[name].read_text(encoding="utf-8")) for name in sorted(shared)}
    assert {name: found for name, found in imported.items() if found} == PRODUCT_NAMES_IN_SHARED_MODULES


def test_every_table_module_joins_products_modules() -> None:
    for name in TABLES:
        assert _imported_from_products(MODULES[name].read_text(encoding="utf-8")), name


def test_the_table_of_scanner_rules_gives_no_products_name() -> None:
    assert variants.__all__ == ["IMAGE_SCANNER_RULES"]


def test_every_product_has_a_module_of_its_own() -> None:
    stems = {name.rpartition(".")[2].split("_")[0] for name in PRODUCT_MODULES}
    assert stems >= {*SCANNER_TOOLS, *IAC_TOOLS}


@pytest.mark.parametrize(
    "source",
    [
        "from iltero_schemas.models.providers.aws import Arn",
        "from iltero_schemas.models.providers import aws",
        "import iltero_schemas.models.providers.aws",
    ],
)
def test_each_way_to_import_a_products_module_is_seen(source: str) -> None:
    assert set(_imported_from_products(source)) == {"models.providers.aws"}
