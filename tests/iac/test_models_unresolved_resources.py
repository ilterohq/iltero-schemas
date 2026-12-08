"""The unresolved resources document of a run, and the applied identities entries a statement signs."""

from __future__ import annotations

from typing import Any

import pytest
from pydantic import ValidationError

from iltero_schemas.canonical import canonical_bytes, digest
from iltero_schemas.models.common.base import API_VERSION
from iltero_schemas.models.iac.unresolved_resources import EMPTY_READING_DIGEST, KIND, UnresolvedResources
from tests.conftest import ARNS

RUN = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa"


def _resource(kind: str, reason: str = "not_in_any_applied_identities_served") -> dict[str, Any]:
    identity = {"provider": "aws", "scheme": "aws_arn", "value": ARNS[kind]}
    return {"identity": identity, "resolution": {"outcome": "unresolved", "reason": reason}}


def _document(*resources: dict[str, Any]) -> dict[str, Any]:
    return {
        "apiVersion": API_VERSION,
        "kind": KIND,
        "run": RUN,
        "read_at": "2026-11-26T00:30:00.000Z",
        "reading_digest": "sha256:" + "d" * 64,
        "resources": list(resources),
    }


def test_a_document_lists_each_unresolved_resource_once_sorted_by_identity() -> None:
    found = UnresolvedResources.model_validate(_document(_resource("iam_role"), _resource("s3_bucket")))
    assert [resource.resolution.reason for resource in found.resources] == ["not_in_any_applied_identities_served"] * 2
    for resources in ((_resource("s3_bucket"), _resource("iam_role")), (_resource("iam_role"), _resource("iam_role"))):
        with pytest.raises(ValidationError, match="sorted by provider, scheme and value, each once"):
            UnresolvedResources.model_validate(_document(*resources))


def test_an_unresolved_resource_names_one_of_the_reasons_and_never_a_binding() -> None:
    with pytest.raises(ValidationError):
        UnresolvedResources.model_validate(_document(_resource("iam_role", "no_such_reason")))
    matched = _resource("iam_role")
    matched["resolution"] = {
        "outcome": "matched_by_identifier",
        "tool": "terraform",
        "unit": "root",
        "address": "aws_iam_role.deployer",
        "bound_by_run": RUN,
        "bound_at": "2026-11-25T10:00:00.000Z",
    }
    with pytest.raises(ValidationError):
        UnresolvedResources.model_validate(_document(matched))


def test_a_document_reads_strictly() -> None:
    for change in (
        {"extra": 1},
        {"run": "not a run"},
        {"kind": "ResourceIdentities"},
        {"read_at": "yesterday"},
        {"reading_digest": "d"},
    ):
        with pytest.raises(ValidationError):
            UnresolvedResources.model_validate({**_document(), **change})


def _empty(**changes: Any) -> dict[str, Any]:
    return {**_document(), "read_at": None, "reading_digest": EMPTY_READING_DIGEST, **changes}


def test_the_document_of_an_empty_reading_names_no_time_and_no_resource() -> None:
    found = UnresolvedResources.model_validate(_empty())
    assert (found.read_at, found.resources) == (None, [])


def test_a_document_with_no_time_of_a_reading_with_findings_is_refused() -> None:
    with pytest.raises(ValidationError, match="names the time of its reading, unless the reading is empty"):
        UnresolvedResources.model_validate({**_document(), "read_at": None})


def test_a_document_of_an_empty_reading_with_a_time_is_refused() -> None:
    with pytest.raises(ValidationError, match="names the time of its reading, unless the reading is empty"):
        UnresolvedResources.model_validate(_empty(read_at="2026-11-26T00:30:00.000Z"))


def test_a_document_of_an_empty_reading_that_lists_a_resource_is_refused() -> None:
    with pytest.raises(ValidationError, match="names no time and lists no resource"):
        UnresolvedResources.model_validate(_empty(resources=[_resource("iam_role")]))


def test_the_empty_reading_digest_is_pinned() -> None:
    assert EMPTY_READING_DIGEST == "sha256:4f53cda18c2baa0c0354bb5f9a3ecbe5ed12ab4d8e11ba873c2f11161202b945"
    assert digest(canonical_bytes([])) == EMPTY_READING_DIGEST
