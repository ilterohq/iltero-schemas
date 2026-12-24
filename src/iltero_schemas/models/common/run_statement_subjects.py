"""The accepted records a run statement lists, and the assertions the server excluded from the run."""

from __future__ import annotations

from typing import Literal

from pydantic import model_validator

from iltero_schemas.models.common.base import StrictModel
from iltero_schemas.models.common.fields import (
    OUTSIDE_THE_ACTIVITY,
    AssertionId,
    Digest,
    OutsideTheActivity,
    Timestamp,
    UnitName,
)
from iltero_schemas.models.common.in_toto import SubjectDigest

__all__ = ["ExcludedAssertion", "ExclusionReason", "StatementSubject"]

# Why the server excluded an assertion from a run: the environment's policy excluded it (the policy's own words stay in
# the policy, which ``RunSettings.policy_digest`` covers), or the run's activity does not evaluate it
# (``change_types.assertions_outside_the_activity``).
ExclusionReason = Literal["excluded_by_policy", OutsideTheActivity]


class StatementSubject(StrictModel):
    """One accepted record: its unit, and the sha256 digest of the record file."""

    name: UnitName
    """The name of the unit the accepted record is about."""
    digest: SubjectDigest
    """The SHA-256 digest of the record's canonical JSON, as in-toto writes a digest: the hexadecimal digits under the
    key ``sha256``."""

    @property
    def record_digest(self) -> str:
        """The digest in the form every record digest takes, ``sha256:<hex>``."""
        return f"sha256:{self.digest.sha256}"


class ExcludedAssertion(StrictModel):
    """An assertion the server excluded from the run: its id, why, the digest of the reason the environment's policy
    gives in its own words (the digest of the text written as a
    canonical JSON string; null when it gives none), and until when (null for
    no end). An assertion outside the activity has neither a reason text nor an end. An assertion that is both outside
    the activity and excluded by the policy is listed once, as outside the activity."""

    id: AssertionId
    """The id of the assertion the server excluded from the run."""
    reason: ExclusionReason
    """Why the server excluded the assertion: ``excluded_by_policy``, the environment's policy excluded it;
    ``outside_the_activity``, the run's activity does not evaluate it."""
    reason_text_digest: Digest | None
    """The digest of the reason the environment's policy gives in its own words, taken over the text as a JSON string;
    null when the policy gives none, and always null for an assertion outside the activity."""
    ends_at: Timestamp | None
    """Until when the policy excludes the assertion; null for no end, and always null for an assertion outside the
    activity."""

    @model_validator(mode="after")
    def _outside_the_activity_has_no_policy_words(self) -> ExcludedAssertion:
        if self.reason == OUTSIDE_THE_ACTIVITY and (self.reason_text_digest is not None or self.ends_at is not None):
            raise ValueError(
                "an assertion excluded because it is outside the run's activity has no reason text and no end date"
            )
        return self
