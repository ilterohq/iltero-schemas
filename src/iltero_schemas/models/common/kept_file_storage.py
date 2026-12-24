"""Where a run's kept files are stored, whether the server could show that storage keeps files, and what the run's
settings say to do when it could not.

An organization connects the storage its runs' kept files go to. The server checks it, which this contract calls
attesting it: the check shows that, when the run opened, the storage this run's kept files go to kept files where
they cannot be deleted before the retention period ends. It does not show this run's files were written there, and it
does not show they are genuine: a copy of a kept file can still be checked against the digest its signed record names. A
run statement states the storage's state as the server froze it when the run opened, and the setting, from the
environment's policy (the build policy for a run of no environment), that decided whether a run is refused or opens when
the storage is not attested or no storage is connected.
"""

from __future__ import annotations

from collections.abc import Set as AbstractSet
from typing import Final, Literal

from pydantic import model_validator

from iltero_schemas.models.common.base import StrictModel
from iltero_schemas.models.common.fields import Identifier, Timestamp
from iltero_schemas.models.common.setting_sources import SettingSource, names_its_policy_version

__all__ = [
    "ATTESTED",
    "KEPT_FILE_STORAGE_PROBLEM_ORDER",
    "KeptFileStorage",
    "KeptFileStorageProblem",
    "KeptFileStorageSetting",
    "KeptFileStorageState",
    "NEVER_ATTESTED",
    "NOT_ATTESTED",
    "NO_STORAGE",
    "RUN_OPENED",
    "RUN_REFUSED",
    "WhenKeptFileStorageIsNotAttested",
    "first_kept_file_storage_problem",
]

# What a run's settings say to do when the storage of the run's kept files is not attested or no storage is connected:
# ``run_refused``, the server refuses to open the run; ``run_opened``, the run opens, and nothing shows that the storage
# for its kept files keeps files where they cannot be deleted before the retention period ends.
WhenKeptFileStorageIsNotAttested = Literal["run_refused", "run_opened"]
# The state of the storage when the run opened: ``attested``, the server checked it and the check still holds;
# ``not_attested``, an organization connected it but the check does not hold (``KeptFileStorageProblem`` says why);
# ``no_storage``, the organization had connected none.
KeptFileStorageState = Literal["attested", "not_attested", "no_storage"]
# Why a storage that was connected is not attested: ``storage_switched_off``, the organization turned it off;
# ``never_attested``, the server never checked it; ``last_attestation_failed``, its latest check failed;
# ``last_attestation_too_old``, its latest check is older than the server allows; ``checked_with_older_checks``, its
# latest check ran fewer checks than the server runs now; ``lock_period_too_short``, files in it can be deleted sooner
# than the shortest retention the server requires.
KeptFileStorageProblem = Literal[
    "storage_switched_off",
    "never_attested",
    "last_attestation_failed",
    "last_attestation_too_old",
    "checked_with_older_checks",
    "lock_period_too_short",
]
# The problem a storage is given when more than one applies, in the order the server names them: the one that decides
# the most first. A storage switched off is not checked at all; one never checked has nothing to look at; a failed
# check and a lock period that is too short each show the storage cannot be relied on; a check that ran fewer checks
# than the server runs now, or that is too old, shows only that the check must be made again.
KEPT_FILE_STORAGE_PROBLEM_ORDER: Final[tuple[KeptFileStorageProblem, ...]] = (
    "storage_switched_off",
    "never_attested",
    "last_attestation_failed",
    "lock_period_too_short",
    "checked_with_older_checks",
    "last_attestation_too_old",
)
RUN_REFUSED: Final = "run_refused"
RUN_OPENED: Final = "run_opened"
ATTESTED: Final = "attested"
NOT_ATTESTED: Final = "not_attested"
NO_STORAGE: Final = "no_storage"
NEVER_ATTESTED: Final = "never_attested"
_STORAGE_SWITCHED_OFF: Final = "storage_switched_off"


def first_kept_file_storage_problem(applying: AbstractSet[str]) -> KeptFileStorageProblem:
    """The problem a storage is given when each of ``applying`` applies to it: the first of
    ``KEPT_FILE_STORAGE_PROBLEM_ORDER``. Raise ``ValueError`` for a name that is no problem, or when none applies."""
    for problem in sorted(applying - set(KEPT_FILE_STORAGE_PROBLEM_ORDER)):
        raise ValueError(f"{problem} is not a problem a storage that is not attested is given")
    for problem in KEPT_FILE_STORAGE_PROBLEM_ORDER:
        if problem in applying:
            return problem
    raise ValueError("no problem applies to the storage, so it is not given one")


class KeptFileStorageSetting(StrictModel):
    """What the server does when a run's kept file storage is not attested or no storage is connected, and where that
    choice came from: the server's default, its build policy or the environment's policy (``server_default``,
    ``build_policy`` or ``environment_policy``). A run in no environment, which includes an image build and a scan of an
    external image, takes it from the build policy or from the server's default. ``policy_version`` is the id of the
    policy version that set it, named exactly when a policy set it."""

    value: WhenKeptFileStorageIsNotAttested
    """``run_refused``, the server refuses to open a run whose storage is not attested or when no storage is connected;
    ``run_opened``, it opens the run, and nothing shows that the storage for the run's kept files keeps files where
    they cannot be deleted before the retention period ends. An iac_change run's scanner results are counted from the
    bytes the pipeline sends either way."""
    source: SettingSource
    """Where the choice came from: ``server_default``, ``build_policy`` or ``environment_policy``."""
    policy_version: Identifier | None
    """The id of the policy version that set the choice; null when the server's default set it."""

    @model_validator(mode="after")
    def _names_its_policy(self) -> KeptFileStorageSetting:
        if not names_its_policy_version(self.source, self.policy_version):
            raise ValueError(
                "the setting for a run whose kept file storage is not attested or has no storage connected names its "
                "policy version exactly when a policy set it, not the server's default"
            )
        return self


class KeptFileStorage(StrictModel):
    """The state of the storage of the run's kept files when the run opened, as the server froze it; the problem when it
    was not attested; and the server's latest check of it, with when the server made it."""

    state: KeptFileStorageState
    """``attested``, ``not_attested`` or ``no_storage``."""
    problem: KeptFileStorageProblem | None
    """Why the storage is not attested; set exactly when the state is ``not_attested``."""
    latest_check_id: Identifier | None
    """The id of the server's latest check of the storage. Null when no storage is connected or the server never
    checked the one that is. A storage switched off names it when the server had checked it, and leaves it null when it
    had not. In every other state it is named."""
    latest_check_at: Timestamp | None
    """When the server made that check, by the server's clock; null exactly when ``latest_check_id`` is, and never
    later than the time the run opened."""

    @model_validator(mode="after")
    def _consistent(self) -> KeptFileStorage:
        if (self.problem is not None) != (self.state == NOT_ATTESTED):
            raise ValueError("a run's kept file storage names its problem exactly when the storage is not attested")
        if (self.latest_check_id is None) != (self.latest_check_at is None):
            raise ValueError("a run's kept file storage names its latest check and when it was made, or neither")
        never_checked = self.state == NO_STORAGE or self.problem == NEVER_ATTESTED
        may_be_unchecked = never_checked or self.problem == _STORAGE_SWITCHED_OFF
        if (self.latest_check_id is not None and never_checked) or (
            self.latest_check_id is None and not may_be_unchecked
        ):
            raise ValueError(
                "a run's kept file storage names its latest check exactly when the server checked a storage, though "
                "one that was switched off may name none"
            )
        return self
