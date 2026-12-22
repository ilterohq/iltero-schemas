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
    verified source; a verifier compares it with the approvals the record keeps. A named starter is an account of the CI
    system's namespace."""

    ci_job_id: Identifier | None
    """The identifier the continuous integration (CI) system gave the job that held the stage's token; null when the
    CI system's identity names no job."""
    attempt_started_by: CiStarter
    """Who started the CI run's attempt, as the server read the CI system, or the reason the server holds no account
    for the starter."""

    @model_validator(mode="after")
    def _starter_in_the_ci_systems_namespace(self) -> VerifiedCiJob:
        check_starter_provider(self.ci_provider, self.attempt_started_by, "a CI job names who started its attempt")
        return self


class ServerReply(StrictModel):
    """A reply the server issued a stage, by its digest, and when it issued it (the run statement's stage says which one
    is the stage's)."""

    digest: Digest
    """The digest of the reply the server issued to the stage."""
    issued_at: Timestamp
    """The time at which the server issued the reply, by the server's own clock."""


class ServedPartDigests(StrictModel):
    """The digest of each part the server served a stage that a record, or the evaluation inputs it keeps, hold a copy
    of, in the canonical form they keep it; null for a part the server did not serve the stage.

    An empty list of served exceptions is served: at the stage its activity applies served exceptions at,
    ``served_exceptions`` is the digest of the whole served exceptions document, and null at every other stage."""

    approvals: Digest | None
    """The digest of the canonical JSON of the list of approvals the server served the stage, the list the stage's
    record keeps a copy of; null when the server served the stage no approvals part."""
    commit_review: Digest | None
    """The digest of the canonical JSON of the commit review the server served the stage, the review the stage's
    record keeps a copy of; null when the server served the stage no commit review."""
    served_exceptions: Digest | None
    """The digest of the whole served exceptions document, at the stage that applies served exceptions, even when the
    document lists none; null at every other stage."""
    apply_job_details: Digest | None
    """The digest of the canonical JSON of the apply job's details the server served the stage: the details of the CI
    job that applies the change; null when the server served the stage no such details."""
    evaluations: Digest | None
    """The digest of the canonical JSON of the list of earlier evaluations the server served the stage, as the stage's
    evaluation inputs carry it; null when the server served the stage no evaluations, or could not supply them. An
    empty list the server served is signed as the digest of the canonical JSON ``[]``, never as null. A record keeps
    no copy of it: a verifier compares it with the evaluation inputs the record keeps."""
    attestation_outcome: Digest | None
    """The digest of the canonical JSON of the server's answer about the build's attestation, as the stage's evaluation
    inputs carry it; null when the server served the stage no answer. A record keeps no copy of it: a verifier compares
    it with the evaluation inputs the record keeps."""
