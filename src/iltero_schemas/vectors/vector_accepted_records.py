"""The entry of an accepted record in a vector run statement that is no record of the vectors."""

from __future__ import annotations

from typing import Any, Final

from iltero_schemas.models.common.accepted_record import PolicyResultsDecidedAgain, ScannerResultsCounted

__all__ = ["CONTRACT_VERSION", "stand_in_record"]

# The contract version every stand-in accepted record names.
CONTRACT_VERSION: Final = "0.1.0"


def stand_in_record(
    digest: str, *, counts: bool, decided_again: PolicyResultsDecidedAgain, scanner_results: ScannerResultsCounted
) -> dict[str, Any]:
    """The entry of an accepted record of a stage of a statement that is no record of the vectors: ``digest``, whether
    it ``counts``, the stand-in contract version and what the server says of its policy results and its scanner
    results."""
    return {
        "digest": digest,
        "counts": counts,
        "contract_version": CONTRACT_VERSION,
        "policy_results_decided_again": decided_again,
        "scanner_results_counted": scanner_results,
    }
