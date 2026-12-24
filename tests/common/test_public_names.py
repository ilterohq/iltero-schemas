"""Public names: every module declares what it makes public, and each public function and class says what it is."""

from __future__ import annotations

import ast
from pathlib import Path

import pytest

from tests.conftest import ROOT

PACKAGE = ROOT / "src" / "iltero_schemas"
MODULES = sorted(PACKAGE.rglob("*.py"))
PLAIN_MODULES = [path for path in MODULES if path.name != "__init__.py"]


def _holds_only_a_docstring(path: Path) -> bool:
    """A package of one change type, or of what they share, holds a docstring only, so it has no names to list."""
    body = ast.parse(path.read_text(encoding="utf-8")).body
    return all(isinstance(node, ast.Expr) and isinstance(node.value, ast.Constant) for node in body)


DECLARING_MODULES = [path for path in MODULES if not _holds_only_a_docstring(path)]


def _names_imported_from_the_package(body: list[ast.stmt]) -> set[str]:
    """The names a module imports from another module of ``iltero_schemas``, which it may re-export."""
    names: set[str] = set()
    for node in body:
        if isinstance(node, ast.ImportFrom) and (node.module or "").split(".")[0] == "iltero_schemas":
            names |= {alias.asname or alias.name for alias in node.names}
    return names


def _relative(path: Path) -> str:
    return str(path.relative_to(PACKAGE))


def _declared_names(tree: ast.Module) -> list[str] | None:
    """The names ``__all__`` lists, or ``None`` when the module declares none."""
    for node in tree.body:
        if isinstance(node, ast.Assign) and any(isinstance(t, ast.Name) and t.id == "__all__" for t in node.targets):
            value = ast.literal_eval(node.value)
            assert isinstance(value, list)
            return [str(name) for name in value]
    return None


def _assigned_names(target: ast.expr) -> set[str]:
    if isinstance(target, ast.Name):
        return {target.id}
    if isinstance(target, ast.Tuple | ast.List):
        return {name for element in target.elts for name in _assigned_names(element)}
    return set()


def _defined_names(body: list[ast.stmt]) -> set[str]:
    """The top-level names a module defines itself: not imports, and nothing under ``TYPE_CHECKING``."""
    names: set[str] = set()
    for node in body:
        if isinstance(node, ast.FunctionDef | ast.AsyncFunctionDef | ast.ClassDef):
            names.add(node.name)
        elif isinstance(node, ast.Assign):
            for target in node.targets:
                names |= _assigned_names(target)
        elif isinstance(node, ast.AnnAssign):
            names |= _assigned_names(node.target)
        elif isinstance(node, ast.If) and "TYPE_CHECKING" not in ast.unparse(node.test):
            names |= _defined_names(node.body) | _defined_names(node.orelse)
        elif isinstance(node, ast.Try):
            handlers = [stmt for handler in node.handlers for stmt in handler.body]
            names |= _defined_names(node.body + node.orelse + node.finalbody + handlers)
    return {name for name in names if not name.startswith("_")}


@pytest.mark.parametrize("path", DECLARING_MODULES, ids=_relative)
def test_every_module_declares_the_names_it_makes_public(path: Path) -> None:
    assert _declared_names(ast.parse(path.read_text(encoding="utf-8"))) is not None, f"{_relative(path)} has no __all__"


@pytest.mark.parametrize("path", PLAIN_MODULES, ids=_relative)
def test_a_module_lists_the_names_it_defines_without_an_underscore_and_only_those_or_ones_it_imports_from_the_package(
    path: Path,
) -> None:
    tree = ast.parse(path.read_text(encoding="utf-8"))
    declared = _declared_names(tree)
    assert declared is not None
    defined = _defined_names(tree.body)
    assert declared == sorted(declared), f"{_relative(path)}: __all__ is not sorted"
    assert len(declared) == len(set(declared)), f"{_relative(path)}: __all__ names a name twice"
    assert defined <= set(declared), f"{_relative(path)}: __all__ leaves out {sorted(defined - set(declared))}"
    assert set(declared) - defined <= _names_imported_from_the_package(tree.body), (
        f"{_relative(path)}: __all__ lists names that are neither its own nor imported from the package"
    )


@pytest.mark.parametrize("path", MODULES, ids=_relative)
def test_every_public_function_and_class_has_a_docstring(path: Path) -> None:
    tree = ast.parse(path.read_text(encoding="utf-8"))
    declared = set(_declared_names(tree) or [])
    missing = [
        node.name
        for node in tree.body
        if isinstance(node, ast.FunctionDef | ast.AsyncFunctionDef | ast.ClassDef)
        and node.name in declared
        and not (ast.get_docstring(node) or "").strip()
    ]
    assert not missing, f"{_relative(path)}: no docstring on {missing}"
