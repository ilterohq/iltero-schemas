"""A replacement is one shape for every kind of statement, read with the reasons of the kind that names it."""

from __future__ import annotations

import pytest
from pydantic import ValidationError

from iltero_schemas.models.common.audit_package import AuditPackageReissueReason
from iltero_schemas.models.common.replacement import Replacement
from iltero_schemas.models.common.run_statement import RunStatementReissueReason

REPLACED = {"digest": "sha256:" + "1" * 64, "key_id": "dev-key", "reason": "signing_key_revoked"}


def test_a_run_statements_replacement_takes_the_one_reason_of_a_run_statement() -> None:
    assert Replacement[RunStatementReissueReason].model_validate(REPLACED).reason == "signing_key_revoked"
    with pytest.raises(ValidationError):
        Replacement[RunStatementReissueReason].model_validate({**REPLACED, "reason": "rebuilt"})


@pytest.mark.parametrize("reason", ["signing_key_revoked", "rebuilt"])
def test_an_audit_packages_replacement_takes_the_reasons_of_an_audit_package(reason: str) -> None:
    assert Replacement[AuditPackageReissueReason].model_validate({**REPLACED, "reason": reason}).reason == reason


def test_an_audit_packages_replacement_refuses_a_reason_of_neither_kind() -> None:
    with pytest.raises(ValidationError):
        Replacement[AuditPackageReissueReason].model_validate({**REPLACED, "reason": "content_corrected"})


@pytest.mark.parametrize("field", ["digest", "key_id", "reason"])
def test_a_replacement_names_its_digest_key_and_reason(field: str) -> None:
    document = {key: value for key, value in REPLACED.items() if key != field}
    with pytest.raises(ValidationError):
        Replacement[AuditPackageReissueReason].model_validate(document)


def test_a_replacement_holds_no_other_field() -> None:
    with pytest.raises(ValidationError):
        Replacement[AuditPackageReissueReason].model_validate({**REPLACED, "at": "2026-11-27T12:00:00Z"})
