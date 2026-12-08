"""The rules a run statement follows for the cloud a runtime check read: expected accounts and applied identities
documents only for a run that reads the cloud, documents recorded before the run opened, and the unresolved
resources digest."""

from __future__ import annotations

import copy
from typing import Any

import pytest
from pydantic import ValidationError

from iltero_schemas.models.common.run_statement import RunClosePredicate
from iltero_schemas.models.common.runtime_settings import check_unresolved_resources_digest
from tests.statements import statement_document, statement_parts

RUNTIME = "iac/tracked_run_runtime_check.json"
CHANGE = "iac/tracked_run_deployed.json"
NO_ACCOUNTS = {"provider": "aws", "accounts": []}
OTHER = "sha256:" + "9" * 64


def _predicate(name: str, **changes: object) -> RunClosePredicate:
    subjects, predicate = statement_parts(name)
    predicate = copy.deepcopy(predicate)
    for path, value in changes.items():
        target: Any = predicate
        *parents, last = path.split("/")
        for part in parents:
            target = target[int(part) if part.isdigit() else part]
        target[int(last) if last.isdigit() else last] = value
    return RunClosePredicate.model_validate(statement_document(subjects, predicate)["predicate"])


def test_a_runtime_check_names_its_expected_accounts_and_applied_identities() -> None:
    assert _predicate(RUNTIME).settings.applied_identities
    assert _predicate(RUNTIME, **{"settings/expected_cloud_accounts": [NO_ACCOUNTS]}).settings.expected_cloud_accounts


def test_a_run_that_reads_no_cloud_names_neither() -> None:
    with pytest.raises(ValidationError, match="run reads no cloud"):
        _predicate(CHANGE, **{"settings/expected_cloud_accounts": [NO_ACCOUNTS]})


def test_an_applied_identities_document_recorded_after_the_run_opened_is_refused() -> None:
    with pytest.raises(ValidationError, match="each was recorded no later than the run opened"):
        _predicate(RUNTIME, **{"settings/applied_identities/0/bound_at": "2026-12-04T21:01:00.000Z"})


def test_one_recorded_when_the_run_opened_is_accepted() -> None:
    assert _predicate(RUNTIME, **{"settings/applied_identities/0/bound_at": "2026-12-04T21:00:00Z"})


@pytest.mark.parametrize(
    ("activity", "digest", "accepted", "holds"),
    [
        ("iac_runtime_check", OTHER, True, True),
        ("iac_runtime_check", None, True, False),
        ("iac_runtime_check", OTHER, False, False),
        ("iac_runtime_check", None, False, True),
        ("iac_change", OTHER, True, False),
        ("iac_change", None, True, True),
    ],
)
def test_the_unresolved_resources_digest_is_named_exactly_when_a_runtime_check_accepted_a_record(
    activity: str, digest: str | None, accepted: bool, holds: bool
) -> None:
    if holds:
        check_unresolved_resources_digest(activity, digest, accepted=accepted)  # type: ignore[arg-type]
    else:
        with pytest.raises(ValueError, match="exactly when the run reads the cloud"):
            check_unresolved_resources_digest(activity, digest, accepted=accepted)  # type: ignore[arg-type]
