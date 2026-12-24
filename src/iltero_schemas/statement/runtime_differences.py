"""How a record of a runtime check differs from the run statement it is read with, for ``differences.compare_record``.

The statement signs what the server held the run to: the cloud accounts the environment expects readings to cover, the
applied identities documents it served and, once a record was accepted, the digest of the run's one document of the
resources that resolve to no unit. A record that names other documents or bindings, covers an account the statement
does not expect, keeps another document of unresolved resources, or says it read the cloud more than a scan may take
(``RUNTIME_SCAN_ALLOWANCE_SECONDS``) before the runtime stage's token was issued, or after the run ended, differs. A
record whose reading is empty names no time, so neither bound applies to its reading. The drift check's two readings
are held to the same window, each with a reason of its own: the first no earlier than the allowance before the token,
the second no later than the allowance for the runner's clock after the run ended; a record with no drift check has
no readings to hold.
"""

from __future__ import annotations

from typing import TYPE_CHECKING, Final

from iltero_schemas.change_types.iac.runtime_check import IacRuntimeCheck
from iltero_schemas.models.common.cloud_accounts import accounts_not_expected
from iltero_schemas.models.common.fields import (
    NANOSECONDS_PER_SECOND,
    RUNNER_CLOCK_ALLOWANCE_SECONDS,
    nanoseconds_between,
)
from iltero_schemas.statement.reasons import (
    ANOTHER_APPLIED_IDENTITIES,
    ANOTHER_CLOUD_ACCOUNT,
    ANOTHER_UNRESOLVED_RESOURCES,
    DRIFT_READING_MADE_AFTER_THE_RUN_ENDED,
    DRIFT_READING_MADE_TOO_LONG_BEFORE_THE_TOKEN,
    READING_MADE_AFTER_THE_RUN_ENDED,
    READING_MADE_TOO_LONG_BEFORE_THE_TOKEN,
)

__all__ = ["RUNTIME_SCAN_ALLOWANCE_SECONDS", "runtime_differences"]

# How long before a runtime stage's token was issued its reading may have been made: the longest a scan and the job that
# runs it may take.
RUNTIME_SCAN_ALLOWANCE_SECONDS: Final = 6 * 60 * 60

if TYPE_CHECKING:
    from iltero_schemas.models.common.car import CAR
    from iltero_schemas.models.common.run_statement import RunClosePredicate


def runtime_differences(car: CAR, predicate: RunClosePredicate) -> list[tuple[str, str]]:
    """The (code, sentence) of each way ``car``, a record of a runtime check, differs from ``predicate``, in this order:
    other applied identities documents, or other bindings of them, than the ones the settings name; a cloud account
    the reading covered that the settings do not expect; another document of unresolved resources than the one the
    statement signs; a reading made more than ``RUNTIME_SCAN_ALLOWANCE_SECONDS`` before the runtime stage's token was
    issued, then one made after the run ended (allowing for the runner's clock); then the same two for the first and the
    second reading of its drift check, with reasons of their own. A record of any other activity differs in none."""
    body = car.change
    if not isinstance(body, IacRuntimeCheck):
        return []
    settings = predicate.settings
    found: list[tuple[str, str]] = []
    if body.applied_identities != settings.applied_identities:
        found.append(
            (
                ANOTHER_APPLIED_IDENTITIES,
                "the applied identities documents the record was resolved against, with when each was recorded and "
                "which addresses were withheld, are not those of the run's settings",
            )
        )
    if accounts_not_expected(settings.expected_cloud_accounts, body.reading_covers):
        found.append(
            (
                ANOTHER_CLOUD_ACCOUNT,
                "the reading covered a cloud account the run's settings do not expect for its environment",
            )
        )
    if body.unresolved_resources_digest != predicate.unresolved_resources_digest:
        found.append(
            (
                ANOTHER_UNRESOLVED_RESOURCES,
                "the record's document of the resources that resolve to no unit is not the one the run statement signs",
            )
        )
    unit = next((listed for listed in predicate.units if listed.unit == car.unit), None)
    signed = next((stage for stage in unit.stages if stage.stage == "runtime"), None) if unit is not None else None
    if signed is None:
        return found
    scan_allowance = RUNTIME_SCAN_ALLOWANCE_SECONDS * NANOSECONDS_PER_SECOND
    clock_allowance = RUNNER_CLOCK_ALLOWANCE_SECONDS * NANOSECONDS_PER_SECOND
    if body.read_at is not None and nanoseconds_between(body.read_at, signed.token_issued_at) > scan_allowance:
        found.append(
            (
                READING_MADE_TOO_LONG_BEFORE_THE_TOKEN,
                f"the reading was made more than {RUNTIME_SCAN_ALLOWANCE_SECONDS} seconds before the runtime stage's "
                "token was issued, longer than a scan may take",
            )
        )
    if body.read_at is not None and nanoseconds_between(predicate.run.ended_at, body.read_at) > clock_allowance:
        found.append(
            (
                READING_MADE_AFTER_THE_RUN_ENDED,
                "the reading was made after the run ended, allowing "
                f"{RUNNER_CLOCK_ALLOWANCE_SECONDS} seconds for the runner's clock",
            )
        )
    check = body.drift_check
    if check is None:
        return found
    if nanoseconds_between(check.first_reading_at, signed.token_issued_at) > scan_allowance:
        found.append(
            (
                DRIFT_READING_MADE_TOO_LONG_BEFORE_THE_TOKEN,
                f"the drift check's first reading was made more than {RUNTIME_SCAN_ALLOWANCE_SECONDS} seconds before "
                "the runtime stage's token was issued",
            )
        )
    if nanoseconds_between(predicate.run.ended_at, check.second_reading_at) > clock_allowance:
        found.append(
            (
                DRIFT_READING_MADE_AFTER_THE_RUN_ENDED,
                "the drift check's second reading was made after the run ended, allowing "
                f"{RUNNER_CLOCK_ALLOWANCE_SECONDS} seconds for the runner's clock",
            )
        )
    return found
