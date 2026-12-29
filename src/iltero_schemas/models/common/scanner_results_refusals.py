"""Why a server refuses a record whose scanner results it could not count, and the one reason it states for each."""

from __future__ import annotations

from collections.abc import Mapping
from collections.abc import Set as AbstractSet
from types import MappingProxyType
from typing import Final

from iltero_schemas.models.common.change_type import IAC_CHANGE_ACTIVITY, IMAGE_BUILD_ACTIVITY, IMAGE_DEPLOY_ACTIVITY

__all__ = [
    "KEPT_FILE_DIFFERS_FROM_THE_RECORD",
    "KEPT_FILE_HOLDS_A_HIDDEN_VALUE",
    "KEPT_FILE_MISSING_OR_UNREADABLE",
    "NO_KEPT_FILES_FOR_SCANNER_RESULTS",
    "SCANNER_RESULTS_DIFFER_FROM_THE_SERVER",
    "SCANNER_RESULTS_REFUSALS",
    "SCANNER_RESULTS_REFUSAL_ORDER",
    "SCANNER_RESULTS_REFUSAL_PLACES",
    "SERVED_EXCEPTIONS_DIFFER_FROM_THE_SERVER",
    "SERVER_COULD_NOT_CHECK_KEPT_FILES",
    "first_scanner_results_refusal",
]

# Why a server refuses a record whose scanner results it could not count, as it states in ``gaps.refused_records``. A
# record is refused for these reasons only at the stage whose kept files the server checks, which may hold a scanner's
# report (``SCANNER_RESULTS_REFUSAL_PLACES``). An ``iac_change`` record may be refused at plan for any of them: the
# server works its scanner results out from the kept files with the contract's ``scanner_evidence_problems``. An
# ``image_build`` record may be refused at plan because of a kept file it was sent with, and an ``image_deploy`` record
# at pre-deploy because the server could not check the kept files. A refused upload is never read as a record, so it is
# never refused for these reasons. A record is refused for exactly one reason, the first of this order that applies
# (``first_scanner_results_refusal``), as ``PolicyResultsDecidedAgain`` is stated by the first that applies of its own
# order. A hidden value comes second, so a value the redaction policy says must be hidden is always the reason given:
# 1. ``no_kept_files_for_scanner_results``: the record states results a scanner decided at the stage, and lists no kept
#    files.
# 2. ``kept_file_holds_a_hidden_value``: a kept file holds a value the redaction policy says must be hidden.
# 3. ``kept_file_differs_from_the_record``: the bytes of a kept file are not the ones the record names.
# 4. ``kept_file_missing_or_unreadable``: a kept file was not sent, was over its size limit, or could not be read as the
#    contract requires.
# 5. ``server_could_not_check_kept_files``: the server's check failed for a reason of its own.
# 6. ``scanner_results_differ_from_the_server``: the scanner results the server works out from the kept files differ
#    from the record's.
# 7. ``served_exceptions_differ_from_the_server``: the exceptions the kept files hold differ from those the server
#    served.
NO_KEPT_FILES_FOR_SCANNER_RESULTS: Final = "no_kept_files_for_scanner_results"
KEPT_FILE_DIFFERS_FROM_THE_RECORD: Final = "kept_file_differs_from_the_record"
KEPT_FILE_MISSING_OR_UNREADABLE: Final = "kept_file_missing_or_unreadable"
SERVER_COULD_NOT_CHECK_KEPT_FILES: Final = "server_could_not_check_kept_files"
SCANNER_RESULTS_DIFFER_FROM_THE_SERVER: Final = "scanner_results_differ_from_the_server"
SERVED_EXCEPTIONS_DIFFER_FROM_THE_SERVER: Final = "served_exceptions_differ_from_the_server"
KEPT_FILE_HOLDS_A_HIDDEN_VALUE: Final = "kept_file_holds_a_hidden_value"
SCANNER_RESULTS_REFUSAL_ORDER: Final = (
    NO_KEPT_FILES_FOR_SCANNER_RESULTS,
    KEPT_FILE_HOLDS_A_HIDDEN_VALUE,
    KEPT_FILE_DIFFERS_FROM_THE_RECORD,
    KEPT_FILE_MISSING_OR_UNREADABLE,
    SERVER_COULD_NOT_CHECK_KEPT_FILES,
    SCANNER_RESULTS_DIFFER_FROM_THE_SERVER,
    SERVED_EXCEPTIONS_DIFFER_FROM_THE_SERVER,
)
SCANNER_RESULTS_REFUSALS: Final = frozenset(SCANNER_RESULTS_REFUSAL_ORDER)
# For each activity whose records a server may refuse for these reasons: the one stage it refuses them at, and which of
# the reasons it may give there.
SCANNER_RESULTS_REFUSAL_PLACES: Final[Mapping[str, tuple[str, frozenset[str]]]] = MappingProxyType(
    {
        IAC_CHANGE_ACTIVITY: ("plan", SCANNER_RESULTS_REFUSALS),
        IMAGE_BUILD_ACTIVITY: (
            "plan",
            frozenset(
                {KEPT_FILE_HOLDS_A_HIDDEN_VALUE, KEPT_FILE_DIFFERS_FROM_THE_RECORD, KEPT_FILE_MISSING_OR_UNREADABLE}
            ),
        ),
        IMAGE_DEPLOY_ACTIVITY: ("pre_deploy", frozenset({SERVER_COULD_NOT_CHECK_KEPT_FILES})),
    }
)


def first_scanner_results_refusal(applying: AbstractSet[str]) -> str:
    """The one reason a record is refused for among ``applying``, the reasons of ``SCANNER_RESULTS_REFUSALS`` that apply
    to it: the first in ``SCANNER_RESULTS_REFUSAL_ORDER``. ``ValueError`` when no reason applies or one is not a reason
    for refusing a record whose scanner results could not be counted."""
    unknown = applying - SCANNER_RESULTS_REFUSALS
    if unknown:
        raise ValueError(
            f"{sorted(unknown)[0]} is not a reason for refusing a record whose scanner results could not be counted"
        )
    for reason in SCANNER_RESULTS_REFUSAL_ORDER:
        if reason in applying:
            return reason
    raise ValueError("no reason applies to the record, so it is not refused for its scanner results")
