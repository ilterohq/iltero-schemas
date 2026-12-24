"""The storage of the kept files of a conformance vector's run, and what its settings say to do when that storage is not
attested or no storage is connected, as the vector run statements state them."""

from __future__ import annotations

from typing import Any, Final

__all__ = [
    "STORAGE_LATEST_CHECK_AT",
    "STORAGE_LATEST_CHECK_ID",
    "attested_kept_file_storage",
    "storage_setting",
]

# The server's latest check of the storage of the conformance vectors' runs, which every run's storage was attested by.
STORAGE_LATEST_CHECK_ID: Final = "storage-attestation-7"
STORAGE_LATEST_CHECK_AT: Final = "2026-01-02T03:04:05.000Z"


def attested_kept_file_storage() -> dict[str, Any]:
    """The state of the kept file storage a vector run statement states: attested, by the check above."""
    return {
        "state": "attested",
        "problem": None,
        "latest_check_id": STORAGE_LATEST_CHECK_ID,
        "latest_check_at": STORAGE_LATEST_CHECK_AT,
    }


def storage_setting(in_an_environment: bool, policy_version: str) -> dict[str, Any]:
    """What the environment's policy at ``policy_version`` says to do when a run's kept file storage is not attested or
    no storage is connected: refuse the run. A run in no environment is held to the build policy, which lets the run
    open with its kept files not proven."""
    if not in_an_environment:
        return {"value": "run_opened", "source": "build_policy", "policy_version": policy_version}
    return {"value": "run_refused", "source": "environment_policy", "policy_version": policy_version}
