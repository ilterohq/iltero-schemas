"""How a run ended, as its statement says: the run itself, why the server ended it, and, when the server ended it
without its pipeline's close or on a reading of the pipeline, how the CI run's latest attempt stood.

``ending_reason`` is a closed list, one sentence each, and each reason belongs to one ending: a closed run names a
closed reason, an abandoned run an abandoned one. ``latest_attempt_as_read`` is the server's reading of the CI system,
never the pipeline's word; a verifier checks only that it is consistent with the statement, not what the CI system
answered, and not the reason a reading names for holding none.
"""

from __future__ import annotations

from collections.abc import Sequence
from typing import Annotated, Final, Literal

from pydantic import Field, model_validator

from iltero_schemas.canonical.common.encoding import INT_MAX
from iltero_schemas.models.common.accounts import CiStarter, check_starter_provider
from iltero_schemas.models.common.base import StrictModel, sorted_unique
from iltero_schemas.models.common.change_type import ActivityName
from iltero_schemas.models.common.fields import EnvironmentKey, Timestamp, UnitName, Uuid, nanoseconds_between
from iltero_schemas.models.common.replacement import ServerName
from iltero_schemas.models.common.server_held_parts import CiRunSource
from iltero_schemas.models.common.units_file import MAX_UNITS

__all__ = [
    "AttemptState",
    "ENDING_OF_REASON",
    "LatestAttemptAsRead",
    "NOT_READ",
    "NotReadBecause",
    "REASONS_WITH_A_READING",
    "RUN_ENDING_REASON_SENTENCES",
    "RunEnding",
    "RunEndingReason",
    "StatementRun",
    "check_ending_and_reading",
    "check_ending_and_reason",
    "check_latest_attempt_as_read",
    "check_one_ci_run",
    "check_one_starter_per_attempt",
    "check_run_starter",
]

# How a run ended: closed by its pipeline (or by the server after it read that the pipeline succeeded), or abandoned
# before every stage it expects reported.
RunEnding = Literal["closed", "abandoned"]
RunEndingReason = Literal[
    "completed",
    "pipeline_succeeded",
    "idle",
    "too_old",
    "bundle_key_revoked",
    "attempt_superseded",
    "environment_became_production",
]
# Each reason with the sentence that says it, and the ending it belongs to.
RUN_ENDING_REASON_SENTENCES: Final[dict[RunEndingReason, str]] = {
    "completed": "Its pipeline closed the run.",
    "pipeline_succeeded": "The server closed the run after it read that the latest attempt of its CI run succeeded.",
    "idle": "No token was requested within the server's idle limit.",
    "too_old": "The run was older than the server's age limit.",
    "bundle_key_revoked": "The key that signed the run's checks is no longer trusted.",
    "attempt_superseded": "A later attempt of its CI run opened a new run of the same stack.",
    "environment_became_production": (
        "The run's environment became production after the run opened, and the run had not run its pre-deploy stage "
        "or had no approval for the stage that changes the environment."
    ),
}
ENDING_OF_REASON: Final[dict[RunEndingReason, RunEnding]] = {
    "completed": "closed",
    "pipeline_succeeded": "closed",
    "idle": "abandoned",
    "too_old": "abandoned",
    "bundle_key_revoked": "abandoned",
    "attempt_superseded": "abandoned",
    "environment_became_production": "abandoned",
}
# The reasons whose run statement holds the server's reading of the latest attempt. A run abandoned because a later
# attempt opened a new run, or closed by its pipeline, holds none.
REASONS_WITH_A_READING: Final[frozenset[RunEndingReason]] = frozenset(
    {"idle", "too_old", "bundle_key_revoked", "environment_became_production", "pipeline_succeeded"}
)
AttemptState = Literal["not_finished", "succeeded", "failed", "cancelled", "ended_otherwise", "not_read"]
# The state of a reading in which the server read nothing: it names no attempt and no time.
NOT_READ: Final[AttemptState] = "not_read"
# Why the server holds no reading. Each reading names the one reason that applies.
NotReadBecause = Literal[
    # The server ended the run without asking the CI system how the latest attempt stood.
    "ci_system_not_asked",
    # The server asked the CI system how the latest attempt stood and got no answer it could use: no answer, an
    # answer it could not read, or an answer about an earlier attempt than one the run had already issued a token to.
    "ci_system_gave_no_usable_answer",
    # The repository's connection to the organization had ended, so the server could not ask. A reading whose
    # connection had ended always names this reason.
    "repository_connection_ended",
    # The server read the latest attempt before it issued the run's last token, so it did not keep that reading; this
    # reason applies even when that reading was itself about an earlier attempt.
    "token_issued_after_reading",
]


class LatestAttemptAsRead(StrictModel):
    """How the latest attempt of its CI run stood when the server read it from the CI system as it ended
    the run: its state and, when the server read it, the attempt's number and the server's time when it read it. The
    server's reading, never the pipeline's word. A ``not_read`` reading names no attempt and no time, and names why the
    server read nothing (``not_read_because``); any other reading names no such reason."""

    state: AttemptState
    """How the server read the latest attempt of the CI run: ``not_finished``, ``succeeded``, ``failed``, ``cancelled``,
    ``ended_otherwise``, or ``not_read`` when the server read nothing."""
    not_read_because: NotReadBecause | None
    """Why the server read nothing: ``ci_system_not_asked``, ``ci_system_gave_no_usable_answer``,
    ``repository_connection_ended`` or ``token_issued_after_reading``; null exactly when the server made a reading."""
    attempt: Annotated[int, Field(ge=1, le=INT_MAX)] | None
    """The number of the CI run's attempt the server read, at least 1; null exactly when the server read nothing."""
    read_at: Timestamp | None
    """When the server read the attempt, by the server's clock; null exactly when the server read nothing."""

    @model_validator(mode="after")
    def _read_exactly_when_it_names_an_attempt(self) -> LatestAttemptAsRead:
        read = self.state != NOT_READ
        if (self.attempt is not None) != read or (self.read_at is not None) != read:
            raise ValueError("a reading names its attempt and the time it was read exactly when the server read it")
        if (self.not_read_because is not None) != (self.state == NOT_READ):
            raise ValueError("a reading names why it was not read exactly when the server did not read it")
        return self


class StatementRun(StrictModel):
    """The run that ended: its id, the server that opened it (by its host name, as its keys name it), the organization
    it belongs to (by its id, as the server states it), its activity, its environment key (null for a change for no
    environment, such as a build) and whether that environment is production, as the server served it when the run
    opened (null exactly when it names no environment), its units, when it opened and ended by the server's clock, how
    it ended and why, and how the CI run's latest attempt stood when the server read it
    (``latest_attempt_as_read``).

    ``run_started_by`` is who started the CI run, as the identity token the server read names it (the server holds the
    token's actor): null exactly when the statement lists no stage, so no token was read. It is an account of the run's
    CI system's namespace. A verifier compares it with the approvals the record keeps.

    ``latest_attempt_as_read`` is null exactly when the reason is ``completed`` or ``attempt_superseded``; for
    ``pipeline_succeeded`` its state is ``succeeded``. Its time is no earlier than the run opened and no later than it
    ended.

    ``units`` is every unit the server accepted or served for the run: the units of a units file the run declared,
    whether or not a token named one, and each unit named by a token, a record the server kept (accepted or
    conflicting), a check result it kept, a resource identities document it kept, or a server reply it served. A unit
    that only a refusal names is never one of the run's units. A declared unit no token named has every stage the run
    expects under ``stages_never_accepted``. A runtime check's run names every unit current when it opened, whether or
    not a document or a token names it, and every unit it was served an applied identities document for; its settings
    say whether a units file decided the current units (the settings' ``current_units_record_digest``: the record's
    digest, or null when none did, so only units with a document, or a token, a record or a result the server kept, are
    known). The current units are those the project's units file listed in that accepted record of a change run; the
    server does not confirm that the project has no others. A run, however it ended, may hold no unit: its statement
    then lists each expected stage as never accepted, with no unit.
    """

    id: Uuid
    """The id of the run that ended."""
    server: ServerName
    """The host name of the server that opened the run, as its signing keys name it."""
    organization_id: Uuid
    """The id of the organization the run belongs to, as the server states it."""
    activity: ActivityName
    """The run's activity: ``iac_change``, ``iac_runtime_check``, ``image_build``, ``image_deploy`` or
    ``external_image_scan``."""
    environment: EnvironmentKey | None
    """The key of the environment the run is for; null for a run for no environment, such as an image build."""
    production: bool | None
    """Whether the environment is production, as the server served it when the run opened; null exactly when the run
    names no environment."""
    units: Annotated[list[UnitName], Field(max_length=MAX_UNITS)]
    """Every unit the server accepted or served for the run, sorted, each once."""
    opened_at: Timestamp
    """When the run opened, by the server's clock."""
    ended_at: Timestamp
    """When the run ended, by the server's clock."""
    ending: RunEnding
    """How the run ended: ``closed`` or ``abandoned``."""
    ending_reason: RunEndingReason
    """Why the run ended, such as ``completed`` or ``idle``; each reason belongs to one ending, so a closed run names a
    reason for closing and an abandoned run a reason for abandoning."""
    run_started_by: CiStarter | None
    """Who started the CI run, as the CI identity token the server read names them; null exactly when the statement
    lists no stage, so no token was read."""
    latest_attempt_as_read: LatestAttemptAsRead | None
    """How the latest attempt of the CI run stood when the server read it as it ended the run; null exactly when the
    run ended for ``completed`` or ``attempt_superseded``, the reasons that rest on no reading."""

    @model_validator(mode="after")
    def _consistent(self) -> StatementRun:
        if not sorted_unique(self.units):
            raise ValueError("a run statement names the run's units sorted, each once")
        if nanoseconds_between(self.opened_at, self.ended_at) < 0:
            raise ValueError("a run ends no earlier than it opened")
        if (self.production is None) != (self.environment is None):
            raise ValueError("a run names whether its environment is production exactly when it names an environment")
        check_ending_and_reading(self.ending, self.ending_reason, self.latest_attempt_as_read)
        reading = self.latest_attempt_as_read
        if reading is None:
            return self
        if reading.read_at is not None and not (
            nanoseconds_between(self.opened_at, reading.read_at) >= 0
            and nanoseconds_between(reading.read_at, self.ended_at) >= 0
        ):
            raise ValueError(
                "the server read the latest attempt no earlier than the run opened and no later than it ended"
            )
        return self


def check_ending_and_reason(ending: RunEnding, reason: RunEndingReason) -> None:
    """Raise ``ValueError`` unless ``reason`` belongs to ``ending``. A run statement, a verification report and a run
    list each state both, and each is read by a consumer as external input."""
    if ENDING_OF_REASON[reason] != ending:
        raise ValueError("a closed run names a reason for closing and an abandoned run a reason for abandoning")


def check_ending_and_reading(ending: RunEnding, reason: RunEndingReason, reading: LatestAttemptAsRead | None) -> None:
    """Raise ``ValueError`` unless ``reason`` belongs to ``ending``, ``reading`` is present exactly for the reasons that
    rest on it, and a run the server closed because its pipeline succeeded holds a reading that it succeeded. A run
    statement and a verification report both state the three, and each is read by a consumer as external input."""
    check_ending_and_reason(ending, reason)
    if (reading is not None) != (reason in REASONS_WITH_A_READING):
        raise ValueError(
            "a run statement holds the server's reading of the latest attempt exactly when the run ended for a "
            "reason that rests on it"
        )
    if reason == "pipeline_succeeded" and reading is not None and reading.state != "succeeded":
        raise ValueError("a run the server closed because its pipeline succeeded holds a reading that it succeeded")


def check_one_ci_run(jobs: Sequence[CiRunSource]) -> None:
    """Raise ``ValueError`` unless every stage's CI job names the same CI system, instance, repository and CI run: one
    run is one CI run."""
    if len({(job.ci_provider, job.ci_instance, job.repository_id, job.ci_run_id) for job in jobs}) > 1:
        raise ValueError("every stage of a run names the same CI run: one run is one CI run")


def check_one_starter_per_attempt(jobs: Sequence[tuple[CiRunSource, CiStarter]]) -> None:
    """Raise ``ValueError`` unless the stages of one attempt of the CI run, each with the starter it names, give one
    answer. A stage that says the server could not read the starter (``could_not_read``) gives none: another stage of
    the same attempt may name it."""
    answers: dict[int, CiStarter] = {}
    for job, starter in jobs:
        if starter.outcome == "could_not_read":
            continue
        if answers.setdefault(job.ci_run_attempt, starter) != starter:
            raise ValueError(
                "the stages of one attempt of a CI run name one starter for it, or say the server could not read it"
            )


def check_run_starter(run: StatementRun, jobs: Sequence[CiRunSource]) -> None:
    """Raise ``ValueError`` unless ``run`` names who started it exactly when the statement lists a stage, and a named
    starter is an account of the namespace of the run's CI system (that of the stages' jobs)."""
    if (run.run_started_by is not None) != bool(jobs):
        raise ValueError("a run statement names who started the run exactly when it lists a stage")
    if run.run_started_by is not None:
        check_starter_provider(jobs[0].ci_provider, run.run_started_by, "a run statement names who started the run")


def check_latest_attempt_as_read(
    run: StatementRun, jobs: Sequence[CiRunSource], tokens_issued_at: Sequence[str]
) -> None:
    """Raise ``ValueError`` unless the reading of ``run`` agrees with its stages: it names a CI run, so a run with no
    stage holds only a ``not_read`` reading, for any reason; its attempt is no lower than the highest attempt of any
    stage's job; and it was read no earlier than any token was issued (``tokens_issued_at``, one per stage)."""
    reading = run.latest_attempt_as_read
    if reading is None:
        return
    if reading.read_at is None or reading.attempt is None:
        return
    if not jobs:
        raise ValueError("a statement with no stage names no CI run, so the server read no attempt of it")
    if reading.attempt < max(job.ci_run_attempt for job in jobs):
        raise ValueError("the attempt the server read is no lower than the highest attempt any stage's job names")
    if any(nanoseconds_between(issued, reading.read_at) < 0 for issued in tokens_issued_at):
        raise ValueError("the server read the latest attempt no earlier than it issued any stage's token")
