"""The check that the installed wheel alone reproduces what a verifier reads: it refuses a source tree, every folder of
the vectors is checked, read through a checked folder or producer-only, and each check passes on the source tree. The
script runs against the built wheel only in CI."""

from __future__ import annotations

import importlib.util
import sys
from collections.abc import Callable
from pathlib import Path
from types import ModuleType

import pytest

from iltero_schemas.vectors.paths import VECTORS
from tests.conftest import ROOT

SCRIPT = ROOT / "scripts" / "check_wheel_verifies.py"


def _load() -> ModuleType:
    """The script, loaded as Python loads it; the folder it adds to the import path is taken off again."""
    before = list(sys.path)
    try:
        spec = importlib.util.spec_from_file_location("check_wheel_verifies", SCRIPT)
        assert spec is not None and spec.loader is not None
        module = importlib.util.module_from_spec(spec)
        sys.modules[spec.name] = module
        spec.loader.exec_module(module)
    finally:
        sys.path[:] = before
    return module


check = _load()
FOLDERS = {node.name for node in VECTORS.iterdir() if node.is_dir() and node.name != "__pycache__"}
CHECKED = {folder for folders, _ in check.CHECKS for folder in folders}


def test_loading_the_script_leaves_the_import_path_as_it_was() -> None:
    before = list(sys.path)
    _load()
    assert sys.path == before


def test_every_folder_of_the_vector_root_is_checked_read_through_or_producer_only() -> None:
    assert check.unlisted_folders(FOLDERS) == []


def test_every_folder_that_is_unlisted_is_named() -> None:
    assert check.unlisted_folders(FOLDERS | {"a_new_folder", "another_new_folder"}) == [
        "a_new_folder",
        "another_new_folder",
    ]


def test_a_listed_folder_exists_and_is_listed_once() -> None:
    listed = [*CHECKED, *check.READ_THROUGH, *check.PRODUCER_ONLY_FOLDERS]
    assert len(listed) == len(set(listed))
    assert set(listed) <= FOLDERS


def test_a_folder_read_through_names_a_folder_that_is_checked() -> None:
    assert set(check.READ_THROUGH.values()) <= CHECKED


def test_a_copy_of_the_contract_outside_the_installed_packages_is_refused(tmp_path: Path) -> None:
    installed = tmp_path / "site-packages"
    assert check.installed_copy_refusal(str(installed / "iltero_schemas" / "__init__.py"), str(installed)) is None
    refusal = check.installed_copy_refusal(str(tmp_path / "src" / "iltero_schemas" / "__init__.py"), str(installed))
    assert refusal == "the contract is not the installed wheel"


def test_the_check_run_from_the_source_tree_refuses(capsys: pytest.CaptureFixture[str]) -> None:
    assert check.main() == 1
    assert "the contract is not the installed wheel" in capsys.readouterr().err


def test_a_vector_the_wheel_does_not_reproduce_is_named_by_its_path() -> None:
    support = sys.modules["wheel_check_support"]
    with pytest.raises(support.NotReproducedError, match="does not reproduce run_lists/2026-08.json"):
        support.require(False, "run_lists/2026-08.json")
    support.require(True, "run_lists/2026-08.json")


def test_a_refusal_is_required_to_hold_a_message_and_to_be_the_one_the_case_names() -> None:
    support = sys.modules["wheel_check_support"]

    def refuse(_: object) -> None:
        raise ValueError("a rule")

    support.refused_with("a/case", "a rule", refuse, None)
    for message in ("", "another rule"):
        with pytest.raises(support.NotReproducedError):
            support.refused_with("a/case", message, refuse, None)


@pytest.mark.parametrize("function", [function for _, function in check.CHECKS], ids=lambda function: function.__name__)
def test_each_check_passes_on_the_source_tree(function: Callable[[], None]) -> None:
    function()
