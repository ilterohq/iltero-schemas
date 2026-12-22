"""What a run statement says of what the server held for a stage: its CI job, its reply and its served parts."""

from __future__ import annotations

from typing import Any

import pytest
from pydantic import ValidationError

from iltero_schemas.models.common.run_statement_server_parts import ServedPartDigests, ServerReply, VerifiedCiJob
from iltero_schemas.statement import verify_run_statement
from iltero_schemas.vectors.vector_run_statements import tracked_records
from iltero_schemas.vectors.vector_trust_sets import RUN_STATEMENT_TRUST_SETS, vector_trust_sets
from tests.conftest import VECTORS
from tests.server_runs import verify_es256

TRUST_SETS = vector_trust_sets(RUN_STATEMENT_TRUST_SETS)
DIGEST = "sha256:" + "a" * 64


def test_a_server_reply_names_its_digest_and_the_time_it_was_issued() -> None:
    reply = ServerReply.model_validate({"digest": DIGEST, "issued_at": "2026-01-01T00:00:00Z"})
    assert reply.digest == DIGEST


def test_a_server_reply_holds_no_other_field() -> None:
    with pytest.raises(ValidationError):
        ServerReply.model_validate({"digest": DIGEST, "issued_at": "2026-01-01T00:00:00Z", "other": 1})


def test_a_served_part_the_server_did_not_serve_is_null() -> None:
    parts = ServedPartDigests.model_validate(
        {
            "approvals": None,
            "commit_review": None,
            "served_exceptions": DIGEST,
            "apply_job_details": None,
            "evaluations": None,
            "attestation_outcome": None,
        }
    )
    assert parts.served_exceptions == DIGEST


def test_every_served_part_is_stated() -> None:
    with pytest.raises(ValidationError):
        ServedPartDigests.model_validate({"approvals": None})


def _vector_job() -> dict[str, Any]:
    name = tracked_records()[0]
    verified = verify_run_statement(
        (VECTORS / "run_statements" / name).read_bytes(), TRUST_SETS["development"], verify_es256
    )
    return verified.statement.predicate.units[0].stages[0].ci_job.model_dump(mode="json")


def test_a_ci_job_of_a_vector_statement_is_read_back_whole() -> None:
    job = _vector_job()
    assert VerifiedCiJob.model_validate(job).model_dump(mode="json") == job


def test_a_ci_job_whose_attempt_was_started_by_an_account_of_another_ci_system_is_refused() -> None:
    other = {"outcome": "named", "account": {"provider": "gitlab", "id": "1", "account_kind": "user"}}
    with pytest.raises(ValidationError):
        VerifiedCiJob.model_validate({**_vector_job(), "attempt_started_by": other})
