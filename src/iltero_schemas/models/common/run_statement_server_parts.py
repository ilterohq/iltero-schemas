"""What a run statement says of what the server held for a stage: the CI job it verified, the reply it issued and the
digests of the parts it served."""

from __future__ import annotations

from pydantic import model_validator

from iltero_schemas.models.common.accounts import CiStarter, check_starter_provider
from iltero_schemas.models.common.base import StrictModel
from iltero_schemas.models.common.fields import Digest, Identifier, Timestamp
from iltero_schemas.models.common.server_held_parts import VerifiedSource

__all__ = ["ServedPartDigests", "ServerReply", "VerifiedCiJob"]


class VerifiedCiJob(VerifiedSource):
    """The CI job the server verified held a stage's token: the CI run, repository, commit and pipeline definitions the
    CI system's identity named, and the job. ``ci_job_id`` is null when the CI system's identity names no job, as some
    CI instances send none; a job never named is never called verified. It also holds the server's
    admission of the job's definition by a protected tag, which is the server's decision, not something the identity
    named.

    ``attempt_started_by`` is who started the CI run's attempt, as the server read the CI system. Every stage of one
    attempt names one starter, or says the server could not read it. It is never compared with an evaluation input's
    verified source; a verifier compares it with the approvals the record keeps (``statement.approval_differences``). A
    named starter is an account of the CI system's namespace (``models.common.accounts``)."""

    ci_job_id: Identifier | None
    attempt_started_by: CiStarter

    @model_validator(mode="after")
    def _starter_in_the_ci_systems_namespace(self) -> VerifiedCiJob:
        check_starter_provider(self.ci_provider, self.attempt_started_by, "a CI job names who started its attempt")
        return self


class ServerReply(StrictModel):
    """A reply the server issued a stage, by its digest, and when it issued it (which one is the stage's:
    ``StageStatement``)."""

    digest: Digest
    issued_at: Timestamp


class ServedPartDigests(StrictModel):
    """The digest of each part the server served a stage that a record keeps a copy of, in the canonical form the
    record keeps it (``statement.served_part_digest``); null for a part the server did not serve the stage.

    An empty list of served exceptions is served: at the stage its activity applies served exceptions at,
    ``served_exceptions`` is the digest of the whole served exceptions document, and null at every other stage."""

    approvals: Digest | None
    commit_review: Digest | None
    served_exceptions: Digest | None
    apply_job_details: Digest | None
