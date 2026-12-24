"""The bounds that keep the names in a record, and in the files it cites, within what an audit package can hold."""

from __future__ import annotations

import copy
import json
import typing
from typing import Any

import pytest
from pydantic import TypeAdapter, ValidationError

from iltero_schemas.models.common.archive_names import USTAR_NAME_BYTES
from iltero_schemas.models.common.assertion import VERSION_MAX_LENGTH
from iltero_schemas.models.common.assertion_id import ASSERTION_ID_MAX_LENGTH, SEGMENT_MAX_LENGTH
from iltero_schemas.models.common.audit_package import ListedPath
from iltero_schemas.models.common.car import CAR
from iltero_schemas.models.common.fields import (
    LONGEST_RUN_FOLDER_PATH,
    AssertionId,
    MemberPath,
    UnitName,
    Version,
)
from iltero_schemas.models.common.run_end import StatementRun
from iltero_schemas.models.common.run_statement import UnitStatement
from iltero_schemas.models.common.run_statement_subjects import StatementSubject
from tests.conftest import VECTORS

# The extensions of the assertion files a record keeps, the longest first.
ASSERTION_FILE_EXTENSIONS = [".ast.json", ".rego", ".yaml"]
LONGEST_UNIT = "u" * 64
LONGEST_STAGE = "post_verify"
UUID = "0" * 8 + ("-" + "0" * 4) * 3 + "-" + "0" * 12
LONGEST_VERSION = "999999.999999.9999"
# An id of the longest length, in segments of at most the longest segment.
LONGEST_ID = "ILT.IAC.RESOURCE.AWS.RDS." + "X" * (ASSERTION_ID_MAX_LENGTH - len("ILT.IAC.RESOURCE.AWS.RDS."))


def _record() -> dict[str, Any]:
    return copy.deepcopy(json.loads((VECTORS / "records" / "iac" / "local_run.json").read_text(encoding="utf-8")))


def test_the_longest_assertion_id_and_version_fit_the_longest_assertion_file_name() -> None:
    assert len(LONGEST_ID) == ASSERTION_ID_MAX_LENGTH
    assert len(LONGEST_VERSION) == VERSION_MAX_LENGTH
    assert max(len(LONGEST_ID.split(".")[-1]), len(LONGEST_ID.split(".")[0])) <= SEGMENT_MAX_LENGTH
    TypeAdapter(AssertionId).validate_python(LONGEST_ID)
    TypeAdapter(Version).validate_python(LONGEST_VERSION)
    for extension in ASSERTION_FILE_EXTENSIONS:
        cited = f"units/{LONGEST_UNIT}/{LONGEST_STAGE}/assertions/{LONGEST_ID}@{LONGEST_VERSION}{extension}"
        assert len(cited.rsplit("/", 1)[1]) <= USTAR_NAME_BYTES
        TypeAdapter(MemberPath).validate_python(cited)
        TypeAdapter(ListedPath).validate_python(f"runs/{UUID}/{cited}")


def test_the_longest_assertion_file_name_is_exactly_a_ustar_name() -> None:
    name = f"{LONGEST_ID}@{LONGEST_VERSION}{ASSERTION_FILE_EXTENSIONS[0]}"
    assert len(name) == USTAR_NAME_BYTES


def test_the_longest_run_folder_path_is_a_run_folder_with_a_uuid() -> None:
    assert len(LONGEST_RUN_FOLDER_PATH) == len(f"runs/{UUID}/")
    assert LONGEST_RUN_FOLDER_PATH.startswith("runs/") and LONGEST_RUN_FOLDER_PATH.endswith("/")


@pytest.mark.parametrize(
    ("path", "message"),
    [
        ("units/root/plan/con.json", "must not hold a name Windows reserves for a device"),
        ("units/root/plan/NUL", "must not hold a name Windows reserves for a device"),
        ("units/lpt1.d/plan/events.json", "must not hold a name Windows reserves for a device"),
        ("units/root/plan/events.", "must not hold a name that ends in a dot"),
        ("units/root./plan/events.json", "must not hold a name that ends in a dot"),
        ("units/root/plan/" + "a" * (USTAR_NAME_BYTES + 1), "must fit a file name of an audit package"),
    ],
    ids=["device", "device_upper", "device_folder", "dot_end_file", "dot_end_folder", "name_too_long"],
)
def test_a_cited_path_an_audit_package_cannot_hold_is_refused(path: str, message: str) -> None:
    with pytest.raises(ValidationError, match=message):
        TypeAdapter(MemberPath).validate_python(path)


def test_a_unit_that_is_not_a_unit_name_is_refused_everywhere_a_record_names_it() -> None:
    document = _record()
    document["unit"] = document["subject"]["unit"] = "Payments"
    with pytest.raises(ValidationError, match="String should match pattern"):
        CAR.model_validate(document)
    document["unit"] = document["subject"]["unit"] = "con"
    with pytest.raises(ValidationError, match="a unit name is not a name Windows reserves for a device"):
        CAR.model_validate(document)


def test_a_run_statement_names_its_units_as_unit_names() -> None:
    unit_name_check = typing.get_args(UnitName)[-1]
    for model, field in ((UnitStatement, "unit"), (StatementSubject, "name")):
        assert unit_name_check in model.model_fields[field].metadata
    with pytest.raises(ValidationError, match="String should match pattern"):
        StatementSubject.model_validate({"name": "Payments", "digest": {"sha256": "0" * 64}})


def test_a_run_statement_names_the_units_of_its_run_as_unit_names() -> None:
    with pytest.raises(ValidationError, match="String should match pattern"):
        StatementRun.model_validate({"units": ["Payments"]})
    with pytest.raises(ValidationError, match="a unit name is not a name Windows reserves for a device"):
        StatementRun.model_validate({"units": ["con"]})
