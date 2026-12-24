"""An unsigned audit package: its statement is plain canonical JSON that no key signs, it lists only files under runs/
and run-lists/, no reader reads it as a signed package or the other way round, and every output says it is unsigned."""

from __future__ import annotations

import base64
import io
import json
from typing import Any

import pytest

from iltero_schemas.audit_package import (
    MAX_UNSIGNED_AUDIT_PACKAGE_PAYLOAD_BYTES,
    MAX_UNSIGNED_AUDIT_PACKAGE_PAYLOAD_OBJECTS,
    STATEMENT_FILE_NAME,
    UNSIGNED_STATEMENT_FILE_NAME,
    AuditPackageError,
    read_audit_package,
    read_audit_package_statement,
    read_unsigned_audit_package,
    read_unsigned_audit_package_statement,
    unsigned_audit_package_payload,
    unsigned_statement_payload,
)
from iltero_schemas.audit_package.envelope import largest_payload_bytes, largest_unsigned_payload_bytes
from iltero_schemas.audit_package.reasons import ARCHIVE_REFUSALS, NOT_AN_UNSIGNED_AUDIT_PACKAGE
from iltero_schemas.models.common.audit_package import (
    AUDIT_PACKAGE_PREDICATE_TYPE,
    MAX_AUDIT_PACKAGE_FILES,
    UNSIGNED_AUDIT_PACKAGE_PREDICATE_TYPE,
    AuditPackageDescription,
    AuditPackagePredicate,
    AuditPackageStatement,
    UnsignedAuditPackagePredicate,
    UnsignedAuditPackageStatement,
)
from iltero_schemas.vectors.audit_package_archive_writer import archive, gzipped, header
from iltero_schemas.vectors.vector_trust_sets import AUDIT_PACKAGE_TRUST_SETS, vector_trust_sets
from tests.conftest import VECTORS
from tests.server_runs import verify_es256

STATEMENT_CASES = json.loads((VECTORS / "unsigned_audit_package_statements" / "cases.json").read_text("utf-8"))
ARCHIVE_CASES = json.loads((VECTORS / "unsigned_audit_package_archives" / "cases.json").read_text("utf-8"))
KEYS = vector_trust_sets(AUDIT_PACKAGE_TRUST_SETS)["development"]
CURRENT = "an_unsigned_package_of_the_current_month"
PAST = "an_unsigned_package_of_a_past_period_with_every_month_checked"
LATER_LIST = "an_unsigned_package_of_the_current_month_with_the_later_run_list_given"
LEFT_OUT = "an_unsigned_package_with_a_run_left_out_and_the_later_run_list_given"
NOTHING = "an_unsigned_package_with_nothing_signed"
EVERY_REASON = "an_unsigned_package_whose_months_give_every_reason"
LIST_AFTER = "an_unsigned_package_holding_a_run_list_issued_after_it"
SIGNED_SAMPLE = "the_sample_package_with_its_cited_files_given"


SIGNED_PAYLOAD = base64.b64decode(
    json.loads((VECTORS / "audit_packages" / "statements" / "valid.json").read_bytes())["payload"]
)


def _payload(case: dict[str, Any]) -> bytes:
    """The payload of a statement case: its text, or its bytes in base64 when they are not UTF-8."""
    if "payload_base64" in case:
        return base64.b64decode(case["payload_base64"])
    payload: bytes = case["payload"].encode()
    return payload


def _case_archive(name: str) -> bytes:
    case = next(each for each in ARCHIVE_CASES if each["name"] == name)
    data: bytes = (VECTORS / case["archive_folder"] / case["archive"]).read_bytes()
    return data


def _valid_statement() -> UnsignedAuditPackageStatement:
    payload = next(each for each in STATEMENT_CASES if each["name"] == "a_valid_statement")["payload"]
    return read_unsigned_audit_package_statement(payload.encode()).statement


def test_an_unsigned_statement_is_read_from_exactly_its_canonical_json() -> None:
    statement = _valid_statement()
    built = unsigned_audit_package_payload(statement.subject, statement.predicate)
    assert built.payload == unsigned_statement_payload(statement)
    assert read_unsigned_audit_package_statement(built.payload).statement == statement
    assert read_unsigned_audit_package_statement(built.payload).digest == built.digest


def test_an_unsigned_predicate_has_the_shared_fields_and_no_replaces() -> None:
    shared = set(AuditPackageDescription.model_fields)
    assert set(UnsignedAuditPackagePredicate.model_fields) == shared
    assert set(AuditPackagePredicate.model_fields) == shared | {"replaces"}


def test_an_unsigned_statement_has_its_own_predicate_type_and_file_name() -> None:
    assert UNSIGNED_AUDIT_PACKAGE_PREDICATE_TYPE == "https://iltero.com/statements/unsigned-audit-package/v1"
    assert AUDIT_PACKAGE_PREDICATE_TYPE == "https://iltero.com/statements/audit-package/v1"
    assert UNSIGNED_STATEMENT_FILE_NAME == "unsigned-audit-package-statement.json"
    assert STATEMENT_FILE_NAME == "audit-package-statement.json"


@pytest.mark.parametrize("case", STATEMENT_CASES, ids=lambda case: case["name"])
def test_every_unsigned_statement_vector_gives_what_its_case_says(case: dict[str, Any]) -> None:
    try:
        read = read_unsigned_audit_package_statement(_payload(case))
    except AuditPackageError as error:
        assert case["refused"] == {"reason": error.reason, "message": str(error)}
        assert error.reason in NOT_AN_UNSIGNED_AUDIT_PACKAGE
    else:
        assert case["statement_digest"] == read.digest


@pytest.mark.parametrize(
    "path", ["server-file-1.json", STATEMENT_FILE_NAME, UNSIGNED_STATEMENT_FILE_NAME, "other/runs/a/b.json"]
)
def test_the_unsigned_builder_refuses_a_path_outside_runs_and_run_lists_and_either_statement_file(path: str) -> None:
    statement = _valid_statement()
    file = statement.subject[0].model_copy(update={"name": path})
    with pytest.raises(AuditPackageError) as refused:
        unsigned_audit_package_payload([file], statement.predicate)
    assert refused.value.reason == "path_outside_the_unsigned_package_layout"


def test_the_signed_statement_refuses_to_list_the_unsigned_statement_file() -> None:
    signed = json.loads(SIGNED_PAYLOAD)
    listed = {"name": UNSIGNED_STATEMENT_FILE_NAME, "digest": {"sha256": "0" * 64}, "annotations": {"size": 1}}
    signed["subject"] = [listed]
    with pytest.raises(ValueError, match="does not list its own statement"):
        AuditPackageStatement.model_validate(signed)


def test_the_size_of_an_unsigned_payload_is_checked_before_it_is_parsed() -> None:
    with pytest.raises(AuditPackageError) as refused:
        read_unsigned_audit_package_statement(b"x" * (MAX_UNSIGNED_AUDIT_PACKAGE_PAYLOAD_BYTES + 1))
    assert refused.value.reason == "too_large"


def test_the_count_of_objects_of_an_unsigned_payload_is_checked_before_it_is_parsed(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    def never_parsed(data: bytes, what: str) -> Any:
        raise AssertionError("the payload was parsed")

    monkeypatch.setattr("iltero_schemas.audit_package.unsigned.strict_json", never_parsed)
    for objects in (MAX_UNSIGNED_AUDIT_PACKAGE_PAYLOAD_OBJECTS + 1, MAX_UNSIGNED_AUDIT_PACKAGE_PAYLOAD_OBJECTS * 2):
        with pytest.raises(AuditPackageError) as refused:
            read_unsigned_audit_package_statement(b"{" * objects)
        assert refused.value.reason == "payload_not_an_unsigned_audit_package"


def test_the_most_objects_an_unsigned_payload_holds_are_three_for_each_listed_file_and_two_more() -> None:
    assert MAX_UNSIGNED_AUDIT_PACKAGE_PAYLOAD_OBJECTS == MAX_AUDIT_PACKAGE_FILES * 3 + 4
    statement = _valid_statement()
    assert unsigned_statement_payload(statement).count(b"{") == len(statement.subject) * 3 + 2


@pytest.mark.parametrize(
    "name",
    [
        "a_payload_with_a_byte_order_mark",
        "a_payload_that_names_a_key_twice",
        "a_payload_that_is_not_utf_8",
        "a_payload_with_a_lone_surrogate",
        "a_payload_nested_too_deep",
    ],
)
def test_a_payload_that_is_not_plain_strict_json_is_refused_as_not_an_unsigned_statement(name: str) -> None:
    case = next(each for each in STATEMENT_CASES if each["name"] == name)
    with pytest.raises(AuditPackageError) as refused:
        read_unsigned_audit_package_statement(_payload(case))
    assert refused.value.reason == "payload_not_an_unsigned_audit_package"


def test_the_unsigned_payload_cap_is_the_largest_unsigned_statement_and_smaller_than_the_signed_one() -> None:
    assert MAX_UNSIGNED_AUDIT_PACKAGE_PAYLOAD_BYTES == largest_unsigned_payload_bytes()
    assert largest_unsigned_payload_bytes() < largest_payload_bytes()


def test_a_signed_statement_is_not_an_unsigned_one_and_the_other_way_round() -> None:
    with pytest.raises(AuditPackageError):
        read_unsigned_audit_package_statement(SIGNED_PAYLOAD)
    with pytest.raises(AuditPackageError):
        read_audit_package_statement(unsigned_statement_payload(_valid_statement()))


@pytest.mark.parametrize("case", ARCHIVE_CASES, ids=lambda case: case["name"])
def test_every_unsigned_archive_vector_gives_what_its_case_says(case: dict[str, Any]) -> None:
    data = (VECTORS / case["archive_folder"] / case["archive"]).read_bytes()
    try:
        opened = (
            read_unsigned_audit_package(io.BytesIO(data))
            if case["reader"] == "unsigned"
            else read_audit_package(io.BytesIO(data), KEYS, verify_es256)
        )
        files = [{"path": file.path, "size": len(b"".join(file.chunks))} for file in opened.files()]
    except AuditPackageError as error:
        assert case["refused"] == {"reason": error.reason, "message": str(error)}
        assert error.reason in ARCHIVE_REFUSALS | NOT_AN_UNSIGNED_AUDIT_PACKAGE
        return
    assert (case["signed"], case["statement_digest"], case["files"]) == (
        opened.package.signed,
        opened.package.digest,
        files,
    )


def test_the_signed_reader_refuses_an_unsigned_archive_at_the_first_header_before_any_byte_of_it() -> None:
    only_a_header = gzipped(archive([header(UNSIGNED_STATEMENT_FILE_NAME, 1000)], ends=False))
    with pytest.raises(AuditPackageError) as refused:
        read_audit_package(io.BytesIO(only_a_header), KEYS, verify_es256)
    assert refused.value.reason == "package_not_signed"
    assert str(refused.value).startswith("the archive is an unsigned audit package, not a signed one")


def test_the_unsigned_reader_refuses_a_signed_archive_at_the_first_header_before_any_byte_of_it() -> None:
    only_a_header = gzipped(archive([header(STATEMENT_FILE_NAME, 1000)], ends=False))
    with pytest.raises(AuditPackageError) as refused:
        read_unsigned_audit_package(io.BytesIO(only_a_header))
    assert refused.value.reason == "package_is_signed"


def test_an_unsigned_statement_whose_period_touches_more_calendar_months_than_a_package_covers_is_refused() -> None:
    case = next(
        each for each in STATEMENT_CASES if each["name"] == "a_period_of_more_calendar_months_than_a_package_covers"
    )
    with pytest.raises(AuditPackageError) as refused:
        read_unsigned_audit_package_statement(case["payload"].encode())
    assert refused.value.reason == "payload_not_an_unsigned_audit_package"
