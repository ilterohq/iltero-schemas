"""The paths a record cites: found wherever they sit in the record, and held together by rules about them all."""

from __future__ import annotations

import copy
import json
import typing
from typing import Any

import pytest
from pydantic import BaseModel, TypeAdapter, ValidationError

from iltero_schemas.models.common.archive_names import USTAR_NAME_BYTES
from iltero_schemas.models.common.car import CAR, SKIP_INTEGRITY_CHECKS
from iltero_schemas.models.common.fields import LONGEST_RUN_FOLDER_PATH, MemberPath
from iltero_schemas.models.common.member_paths import (
    MEMBER_PATH_CHECK,
    cited_paths,
    paths_differing_only_by_case,
)
from iltero_schemas.statement import record_path_fields
from tests.conftest import VECTORS, documents
from tests.register_order import list_register_in_order


def _record() -> dict[str, Any]:
    return copy.deepcopy(json.loads((VECTORS / "records" / "iac" / "local_run.json").read_text(encoding="utf-8")))


def _models_reached_from(model: type[BaseModel]) -> set[type[BaseModel]]:
    """Every model class reachable from the annotations of ``model``, through unions, lists, maps and Optional."""
    found: set[type[BaseModel]] = set()
    todo = [model]
    while todo:
        current = todo.pop()
        if current in found:
            continue
        found.add(current)
        for info in current.model_fields.values():
            todo += _models_in(info.annotation)
    return found


def _models_in(annotation: Any) -> list[type[BaseModel]]:
    if isinstance(annotation, type) and issubclass(annotation, BaseModel):
        return [annotation]
    return [model for argument in typing.get_args(annotation) for model in _models_in(argument)]


def _holds_the_check(annotation: Any) -> bool:
    """Whether the member path check is anywhere in ``annotation``, in the metadata of an ``Annotated`` too."""
    return annotation is MEMBER_PATH_CHECK or any(_holds_the_check(a) for a in typing.get_args(annotation))


def _is_a_nullable_member_path(annotation: Any) -> bool:
    """Whether ``annotation`` is a member path or null: the one union the walker reads, skipping the null."""
    arguments = typing.get_args(annotation)
    return (
        len(arguments) == 2
        and type(None) in arguments
        and any(argument is not type(None) and MEMBER_PATH_CHECK in typing.get_args(argument) for argument in arguments)
    )


def test_a_field_holds_a_member_path_only_as_exactly_a_member_path() -> None:
    """A path in a list, a map or a union other than with null is one the walker does not find: such a field must not
    exist."""
    for model in _models_reached_from(CAR):
        for name, info in model.model_fields.items():
            if MEMBER_PATH_CHECK in info.metadata:
                assert info.annotation is str, f"{model.__name__}.{name} is a member path that is not a plain string"
            elif not _is_a_nullable_member_path(info.annotation):
                assert not _holds_the_check(info.annotation), f"{model.__name__}.{name} nests a member path"


@pytest.mark.parametrize("path", documents("records"), ids=lambda path: path.name)
def test_the_paths_a_record_cites_are_the_path_fields_a_record_package_rewrites(path: Any) -> None:
    car = CAR.model_validate(json.loads(path.read_text(encoding="utf-8")), context={SKIP_INTEGRITY_CHECKS: True})
    assert set(cited_paths(car)) == set(record_path_fields(car).values())


def test_two_paths_differ_only_by_case_when_they_are_unequal_and_equal_once_folded() -> None:
    assert paths_differing_only_by_case(iter(["units/a/x", "units/a/X"]))
    assert not paths_differing_only_by_case(["units/a/x", "units/a/x", "units/a/y"])


def test_a_cited_path_is_checked_under_the_run_folder_it_will_be_kept_in() -> None:
    assert len(LONGEST_RUN_FOLDER_PATH) == len("runs/") + 36 + len("/")
    longest_after_the_start = "a" * USTAR_NAME_BYTES
    TypeAdapter(MemberPath).validate_python(f"units/root/{longest_after_the_start}")
    with pytest.raises(ValidationError, match="must fit a file name of an audit package"):
        TypeAdapter(MemberPath).validate_python(f"units/root/{longest_after_the_start}a")


def test_a_path_that_fits_alone_but_not_under_the_run_folder_is_refused() -> None:
    path = "units/root/" + "a" * 104 + "/events.json"
    document = _record()
    document["stages"]["plan"]["events"]["path"] = path
    with pytest.raises(ValidationError, match="must fit a file name of an audit package"):
        CAR.model_validate(document)


def test_a_record_that_cites_two_paths_differing_only_by_letter_case_is_refused() -> None:
    document = _record()
    document["evidence_refs"][2]["path"] = "units/root/plan/a.json"
    document["evidence_refs"][3]["path"] = "units/root/plan/A.json"
    list_register_in_order(document)
    with pytest.raises(ValidationError, match="a record cites two paths that differ only by letter case"):
        CAR.model_validate(document)


def test_a_record_that_cites_one_path_twice_is_not_refused_for_letter_case() -> None:
    CAR.model_validate(_record())


@pytest.mark.parametrize("skip_integrity_checks", [False, True], ids=["as_uploaded", "as_packaged"])
def test_a_record_that_cites_a_path_inside_another_cited_path_is_refused(skip_integrity_checks: bool) -> None:
    document = _record()
    document["evidence_refs"][2]["path"] = "units/root/plan/a"
    document["evidence_refs"][3]["path"] = "units/root/plan/A/b.json"
    list_register_in_order(document)
    context = {SKIP_INTEGRITY_CHECKS: True} if skip_integrity_checks else None
    with pytest.raises(ValidationError, match="a record cites a path that lies inside another path it cites"):
        CAR.model_validate(document, context=context)


@pytest.mark.parametrize(
    ("path", "message"),
    [
        ("run-statement.json", "a record cites only paths that start 'units/root/'"),
        ("units/other/plan/x.json", "a record cites only paths that start 'units/root/'"),
        ("units/Root/plan/x.json", "a record cites only paths that start 'units/root/'"),
        ("units/root/car.json", "a record cites nothing named 'car.json'"),
        ("units/root/CAR.json/x", "a record cites nothing named 'car.json'"),
        ("units/root/x.json", "a record cites only paths inside a folder of 'units/root/'"),
    ],
    ids=[
        "run_statement",
        "another_unit",
        "unit_in_another_case",
        "record_file",
        "record_file_in_capitals",
        "no_folder",
    ],
)
def test_a_record_as_uploaded_cites_only_files_in_a_folder_of_its_own_unit(path: str, message: str) -> None:
    document = _record()
    document["evidence_refs"][2]["path"] = path
    list_register_in_order(document)
    with pytest.raises(ValidationError, match=message):
        CAR.model_validate(document)
    CAR.model_validate(document, context={SKIP_INTEGRITY_CHECKS: True})
