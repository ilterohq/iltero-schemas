"""Every rule of the audit package statement is refused with its own sentence, and the sample package is read."""

from __future__ import annotations

import base64
import json
from typing import Any

import pytest
from pydantic import ValidationError

from iltero_schemas.models.common.archive_names import USTAR_NAME_BYTES, USTAR_PREFIX_BYTES
from iltero_schemas.models.common.audit_package import (
    AUDIT_PACKAGE_PREDICATE_TYPE,
    MAX_AUDIT_PACKAGE_FILES,
    MAX_AUDIT_PACKAGE_PATH_BYTES,
    MAX_AUDIT_PACKAGE_PERIOD_MONTHS,
    MAX_AUDIT_PACKAGE_UNPACKED_BYTES,
    STATEMENT_FILE_NAME,
    AuditPackageStatement,
)
from tests.conftest import VECTORS

STATEMENTS = VECTORS / "audit_packages" / "statements"
STATEMENT_NAMES = ["valid", "reissued_signing_key_revoked", "reissued_rebuilt"]


def _document(name: str = "valid") -> dict[str, Any]:
    envelope = json.loads((STATEMENTS / f"{name}.json").read_bytes())
    document: dict[str, Any] = json.loads(base64.b64decode(envelope["payload"]))
    return document


def _file(name: str, size: int = 1) -> dict[str, Any]:
    return {"name": name, "digest": {"sha256": "0" * 64}, "annotations": {"size": size}}


def _with_files(*names: str) -> dict[str, Any]:
    document = _document()
    document["subject"] = [_file(name) for name in names]
    return document


def _refusal(document: dict[str, Any]) -> str:
    with pytest.raises(ValidationError) as refused:
        AuditPackageStatement.model_validate(document)
    return str(refused.value)


def _predicate_with(**fields: Any) -> dict[str, Any]:
    document = _document()
    document["predicate"].update(fields)
    return document


@pytest.mark.parametrize("name", STATEMENT_NAMES)
def test_each_sample_statement_is_read(name: str) -> None:
    statement = AuditPackageStatement.model_validate(_document(name))
    assert statement.predicate_type == AUDIT_PACKAGE_PREDICATE_TYPE


def test_the_predicate_type_is_the_audit_package_one() -> None:
    assert AUDIT_PACKAGE_PREDICATE_TYPE == "https://iltero.com/statements/audit-package/v1"


def test_a_statement_of_another_predicate_type_is_refused() -> None:
    document = _document()
    document["predicateType"] = "https://iltero.com/statements/run-close/v1"
    assert "predicateType" in _refusal(document)


def test_a_statement_with_a_field_besides_the_predicates_is_refused() -> None:
    document = _document()
    document["predicate"]["extra"] = 1
    assert "extra" in _refusal(document)


def test_an_audit_packages_period_ends_after_it_starts() -> None:
    same = _predicate_with(period_end=_document()["predicate"]["period_start"])
    assert "an audit package's period ends after it starts" in _refusal(same)
    backwards = _predicate_with(period_end="2026-09-01T00:00:00Z")
    assert "an audit package's period ends after it starts" in _refusal(backwards)


def test_an_audit_packages_period_touches_at_most_the_most_calendar_months() -> None:
    assert MAX_AUDIT_PACKAGE_PERIOD_MONTHS == 120
    sentence = "an audit package's period touches at most 120 calendar months"
    # January 2016 to January 2026 touches 121 calendar months; February 2016 to January 2026 touches 120.
    too_long = _predicate_with(
        period_start="2016-01-01T00:00:00Z", period_end="2026-01-01T00:00:00Z", issued_at="2026-01-01T00:00:00Z"
    )
    assert sentence in _refusal(too_long)
    longest = _predicate_with(
        period_start="2016-02-01T00:00:00Z", period_end="2026-01-31T00:00:00Z", issued_at="2026-01-31T00:00:00Z"
    )
    AuditPackageStatement.model_validate(longest)


def test_an_audit_package_lists_each_file_once_sorted_by_path() -> None:
    sentence = "an audit package lists each file once, sorted by path"
    assert sentence in _refusal(_with_files("b", "a"))
    assert sentence in _refusal(_with_files("a", "a"))
    AuditPackageStatement.model_validate(_with_files("a", "b"))


def test_an_audit_package_lists_at_most_the_most_files() -> None:
    names = [f"f{number:06}" for number in range(MAX_AUDIT_PACKAGE_FILES)]
    AuditPackageStatement.model_validate(_with_files(*names))
    over = _with_files(*names, "g")
    assert f"an audit package lists at most {MAX_AUDIT_PACKAGE_FILES} files" in _refusal(over)


def test_an_audit_packages_files_come_to_at_most_the_most_bytes() -> None:
    document = _document()
    half = MAX_AUDIT_PACKAGE_UNPACKED_BYTES // 2
    document["subject"] = [_file("a", half), _file("b", half)]
    AuditPackageStatement.model_validate(document)
    document["subject"] = [_file("a", half), _file("b", half + 1)]
    assert f"an audit package's files come to at most {MAX_AUDIT_PACKAGE_UNPACKED_BYTES} bytes" in _refusal(document)


def test_a_file_larger_than_the_most_bytes_is_refused() -> None:
    document = _document()
    document["subject"] = [_file("a", MAX_AUDIT_PACKAGE_UNPACKED_BYTES + 1)]
    assert "size" in _refusal(document)


@pytest.mark.parametrize("path", ["/a", "a//b", "a/", "../a", "a/../b", "./a", "a/./b", "a b", "a\\b", "a:b", "é", ""])
def test_a_listed_path_is_a_relative_path_of_plain_names(path: str) -> None:
    refusal = _refusal(_with_files(path))
    assert "a listed path is a relative path of plain names, with no '..' and no leading '/'" in refusal or (
        path == "" and "at least 1 character" in refusal
    )


USTAR = (
    "a listed path is at most 100 bytes, or split at a '/' into at most 155 bytes before it and at most 100 after it"
)


def test_a_listed_path_fits_a_ustar_name() -> None:
    AuditPackageStatement.model_validate(_with_files("a" * USTAR_NAME_BYTES))
    AuditPackageStatement.model_validate(_with_files("p" * USTAR_PREFIX_BYTES + "/" + "n" * USTAR_NAME_BYTES))
    AuditPackageStatement.model_validate(_with_files("a/" + "b" * USTAR_NAME_BYTES))
    assert MAX_AUDIT_PACKAGE_PATH_BYTES == USTAR_PREFIX_BYTES + 1 + USTAR_NAME_BYTES


def test_a_listed_path_with_a_last_part_over_100_bytes_is_refused() -> None:
    assert USTAR in _refusal(_with_files("a/" + "b" * (USTAR_NAME_BYTES + 1)))
    assert USTAR in _refusal(_with_files("a" * (USTAR_NAME_BYTES + 1)))


def test_a_listed_path_with_a_prefix_over_155_bytes_is_refused() -> None:
    assert USTAR in _refusal(_with_files("p" * (USTAR_PREFIX_BYTES + 1) + "/n"))


def test_a_long_path_that_splits_at_another_folder_fits() -> None:
    AuditPackageStatement.model_validate(_with_files("p" * 120 + "/" + "q" * 30 + "/" + "n" * 90))


def test_a_listed_path_that_names_the_runs_folder_in_another_letter_case_is_refused() -> None:
    sentence = "a listed path names the runs folder in another letter case"
    assert sentence in _refusal(_with_files("Runs/a"))
    assert sentence in _refusal(_with_files("RUNS"))
    AuditPackageStatement.model_validate(_with_files("runs/a/b", "x/Runs"))


def test_a_listed_path_directly_inside_the_runs_folder_is_refused() -> None:
    sentence = (
        "a listed path inside the runs folder lies in a run's folder: after runs it names the run's id and a file"
    )
    assert sentence in _refusal(_with_files("runs/stray.json"))
    AuditPackageStatement.model_validate(_with_files("runs/a/stray.json"))


def test_an_audit_package_is_issued_after_its_period_ends() -> None:
    sentence = "an audit package is issued after its period ends"
    assert sentence in _refusal(_predicate_with(issued_at="2026-10-31T23:59:59Z"))
    AuditPackageStatement.model_validate(_predicate_with(issued_at=_document()["predicate"]["period_end"]))


@pytest.mark.parametrize(
    "path",
    [
        "con",
        "CON",
        "Con.txt",
        "a/nul",
        "a/AUX.tar.gz",
        "prn.json",
        "com1",
        "COM9.bin",
        "lpt1",
        "x/LPT9.txt",
        "a.",
        "a/b./c",
    ],
)
def test_a_listed_path_holds_no_name_windows_reserves_for_a_device_or_a_part_ending_in_a_dot(path: str) -> None:
    sentence = "a listed path holds a name Windows reserves for a device, or a part that ends in a dot"
    assert sentence in _refusal(_with_files(path))


@pytest.mark.parametrize("path", ["com10", "console", "a.con", "runs/a/aux1", "lpt"])
def test_a_name_that_only_looks_like_a_device_name_is_listed(path: str) -> None:
    AuditPackageStatement.model_validate(_with_files(path))


def test_two_listed_paths_that_differ_only_by_letter_case_are_refused() -> None:
    assert "two listed paths differ only by letter case" in _refusal(_with_files("Report.json", "report.json"))


def test_a_listed_path_is_not_the_folder_of_another_listed_path() -> None:
    sentence = "a listed path is the folder of another listed path"
    assert sentence in _refusal(_with_files("runs/a/b", "runs/a/b/c"))
    assert sentence in _refusal(_with_files("Dir", "dir/a/b"))
    AuditPackageStatement.model_validate(_with_files("dir", "dir-b", "dir.a"))


def test_an_audit_package_does_not_list_its_own_statement() -> None:
    sentence = "an audit package does not list its own statement"
    assert sentence in _refusal(_with_files(STATEMENT_FILE_NAME))
    assert sentence in _refusal(_with_files(STATEMENT_FILE_NAME.upper()))
    assert sentence in _refusal(_with_files(f"{STATEMENT_FILE_NAME}/a"))
    assert sentence in _refusal(_with_files(f"{STATEMENT_FILE_NAME.upper()}/a/b"))


def test_a_reissue_names_a_reason_of_an_audit_package() -> None:
    for reason in ("signing_key_revoked", "rebuilt"):
        document = _document("reissued_rebuilt")
        document["predicate"]["replaces"]["reason"] = reason
        AuditPackageStatement.model_validate(document)
    document = _document("reissued_rebuilt")
    document["predicate"]["replaces"]["reason"] = "content_corrected"
    assert "reason" in _refusal(document)


def test_the_sample_statements_replace_what_they_say() -> None:
    assert _document()["predicate"]["replaces"] is None
    reasons = {name: _document(name)["predicate"]["replaces"]["reason"] for name in STATEMENT_NAMES[1:]}
    assert reasons == {"reissued_signing_key_revoked": "signing_key_revoked", "reissued_rebuilt": "rebuilt"}


def test_a_listed_path_that_names_the_run_lists_folder_in_another_letter_case_is_refused() -> None:
    sentence = "a listed path names the run lists folder in another letter case"
    assert sentence in _refusal(_with_files("Run-Lists/2026-10.json"))
    assert sentence in _refusal(_with_files("RUN-LISTS"))
    AuditPackageStatement.model_validate(_with_files("run-lists/2026-10.json", "x/Run-Lists"))


@pytest.mark.parametrize(
    "path",
    [
        "run-lists/stray.json",
        "run-lists/2026-13.json",
        "run-lists/2026-10.txt",
        "run-lists/a/2026-10.json",
        "run-lists",
    ],
)
def test_a_listed_path_inside_the_run_lists_folder_names_a_month(path: str) -> None:
    sentence = "a listed path inside the run lists folder names a month: run-lists/YYYY-MM.json"
    assert sentence in _refusal(_with_files(path))


def test_a_listed_path_of_a_month_inside_the_run_lists_folder_is_read() -> None:
    AuditPackageStatement.model_validate(_with_files("run-lists/2026-10.json", "run-lists/2026-11.json"))
