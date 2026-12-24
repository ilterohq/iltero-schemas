"""The audit package a reader read, of either kind: it is signed only when it was built from a statement whose signature
verified, a caller cannot set that, and each kind's source holds that kind's statement."""

from __future__ import annotations

import io
import json
from dataclasses import FrozenInstanceError, fields

import pytest

from iltero_schemas.audit_package import (
    AuditPackageError,
    ReadAuditPackage,
    read_audit_package,
    read_unsigned_audit_package,
    read_unsigned_audit_package_statement,
    server_files,
    unsigned_statement_payload,
)
from iltero_schemas.audit_package.unsigned import ReadUnsignedAuditPackageStatement
from iltero_schemas.audit_package.verify import VerifiedAuditPackageStatement
from iltero_schemas.models.common.audit_package import UnsignedAuditPackageStatement
from iltero_schemas.vectors.audit_package_run_inputs import sample_package_statement
from iltero_schemas.vectors.vector_trust_sets import AUDIT_PACKAGE_TRUST_SETS, vector_trust_sets
from tests.conftest import VECTORS
from tests.server_runs import verify_es256

KEYS = vector_trust_sets(AUDIT_PACKAGE_TRUST_SETS)["development"]
UNSIGNED_ARCHIVE = VECTORS / "unsigned_audit_package_archives" / "an_unsigned_package_of_the_current_month.tar.gz"
STATEMENT_CASES = json.loads((VECTORS / "unsigned_audit_package_statements" / "cases.json").read_text("utf-8"))


def _unsigned_statement() -> UnsignedAuditPackageStatement:
    payload = next(each for each in STATEMENT_CASES if each["name"] == "a_valid_statement")["payload"]
    return read_unsigned_audit_package_statement(payload.encode()).statement


def _unsigned_package() -> ReadAuditPackage:
    return read_unsigned_audit_package(io.BytesIO(UNSIGNED_ARCHIVE.read_bytes())).package


def test_a_package_is_signed_only_after_its_signature_was_checked() -> None:
    signed = (VECTORS / "audit_package_archives" / "a_package_with_its_files.tar.gz").read_bytes()
    assert read_audit_package(io.BytesIO(signed), KEYS, verify_es256).package.signed is True
    no_keys = vector_trust_sets(AUDIT_PACKAGE_TRUST_SETS)["audit_package_key_not_held"]
    with pytest.raises(AuditPackageError):
        read_audit_package(io.BytesIO(signed), no_keys, verify_es256)
    assert _unsigned_package().signed is False


def test_signed_is_derived_and_never_set_by_a_caller() -> None:
    package = _unsigned_package()
    assert "signed" not in {field.name for field in fields(ReadAuditPackage)}
    with pytest.raises(FrozenInstanceError):
        package.signed = True  # type: ignore[misc]


def test_a_package_is_read_only_from_a_verified_signed_statement_or_an_unsigned_one() -> None:
    with pytest.raises(TypeError):
        ReadAuditPackage(_unsigned_statement())  # type: ignore[arg-type]
    unsigned_read = read_unsigned_audit_package_statement(unsigned_statement_payload(_unsigned_statement()))
    assert isinstance(unsigned_read, ReadUnsignedAuditPackageStatement) and not ReadAuditPackage(unsigned_read).signed


def test_a_source_holds_the_statement_of_its_own_kind() -> None:
    signed = sample_package_statement()
    unsigned = read_unsigned_audit_package_statement(unsigned_statement_payload(_unsigned_statement()))
    wrong_signed = VerifiedAuditPackageStatement(
        _unsigned_statement(),  # type: ignore[arg-type]
        signed.payload,
        signed.digest,
        signed.key,
    )
    wrong_unsigned = ReadUnsignedAuditPackageStatement(
        signed.statement,  # type: ignore[arg-type]
        unsigned.payload,
        unsigned.digest,
    )
    for wrong in (wrong_signed, wrong_unsigned):
        with pytest.raises(TypeError):
            ReadAuditPackage(wrong)
    assert ReadAuditPackage(signed).signed is True


def test_the_files_the_server_added_are_for_a_signed_package_only() -> None:
    with pytest.raises(RuntimeError):
        server_files(_unsigned_package().verified)
