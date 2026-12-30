"""A record the server accepted at a stage, as a run statement names it."""

from __future__ import annotations

from collections.abc import Iterable
from typing import Final, Literal

from iltero_schemas.models.common.base import StrictModel
from iltero_schemas.models.common.change_type import IAC_CHANGE_ACTIVITY, ActivityName
from iltero_schemas.models.common.fields import Digest, Identifier

__all__ = [
    "AcceptedRecord",
    "NOT_COUNTED_FOR_THIS_ACTIVITY",
    "PolicyResultsDecidedAgain",
    "ScannerResultsCounted",
    "check_scanner_results_counted",
]

# What the server says of the policy results of a record it accepted. ``same_results``: it decided again every
# evaluation of every stage the record holds that ``evaluation_batches.is_decided_again`` selects, and got the same
# results, or ``pass`` or ``not_applicable`` where the record states that the evaluator's process failed
# (``policy_result_differences``): over the inputs the record keeps, after it checked each part it served against the
# one the input carries (an infrastructure record), or over the inputs it worked out again from the record and the parts
# it served (an image record, whose parts only the pipeline vouches for are named in the report).
# ``no_result_to_decide_again``: the record holds no such evaluation. ``server_could_not_evaluate``: a fault of the
# server outside the evaluation, such as an evaluator that could not be started, left an evaluation undecided, and it
# found no difference in the others. A server never states it when its evaluator started and failed, since an input of
# the record can cause that: it tries again or refuses the record.
# ``not_decided_again``: the server did not decide the record's policy results again; only the pipeline vouches for
# them.
# A record has one value over all its stages. When its stages would give different values, the weakest claim is
# stated: ``not_decided_again`` before ``server_could_not_evaluate``, and that before ``same_results``.
# ``server_could_not_evaluate`` ranks below ``same_results`` because an evaluation was left undecided, and above
# ``not_decided_again`` because it still says the other evaluations were decided again and did not differ.
# ``no_result_to_decide_again`` is stated only when no stage holds a result to decide again.
PolicyResultsDecidedAgain = Literal[
    "same_results", "no_result_to_decide_again", "server_could_not_evaluate", "not_decided_again"
]

# What the server says of the scanner results of a record it accepted: the results the record states that a scanner's
# report decided. ``counted``: the server counted them from the kept files the record cites, and they are the record's.
# ``no_scanner_results``: the record holds no result a scanner decided, so there was nothing to count.
# ``not_counted_for_this_activity``: the record is not of an ``iac_change`` run, and the server counts the scanner
# results of those records only, so the scanner results are the pipeline's word. The server counts the results of a run
# that opened with its storage not attested or with no storage connected too: it counts them from the bytes the pipeline
# sends. A record the server refused because it could not count them is not an accepted record, so it carries no value.
ScannerResultsCounted = Literal["counted", "no_scanner_results", "not_counted_for_this_activity"]
NOT_COUNTED_FOR_THIS_ACTIVITY: Final = "not_counted_for_this_activity"


class AcceptedRecord(StrictModel):
    """A record the server accepted at a stage: its digest, whether it is the one that counts, the version of the
    contract the server had installed when it accepted it, whose rules the record passed, whether it decided the
    record's policy results again, and whether it counted the record's scanner results."""

    digest: Digest
    """The digest of the record the server accepted."""
    counts: bool
    """Whether this is the record that counts at its stage; of the records a stage accepted, exactly one counts."""
    contract_version: Identifier
    """The version of the contract package the server had installed when it accepted the record."""
    policy_results_decided_again: PolicyResultsDecidedAgain
    """What the server found when it decided the record's policy results again. ``same_results``: it found no
    difference. Where the record states that the evaluator's process failed, a pass or not-applicable answer counts as
    no difference; that evaluation stays an error in the record, and the statement does not count such evaluations.
    ``no_result_to_decide_again``: the record holds no result the server decides again. ``server_could_not_evaluate``: a
    server fault outside the evaluation left a result undecided, and the others did not differ. ``not_decided_again``:
    the server did not decide the record's policy results again. One value covers every stage of the record; when the
    stages would give different values, the weakest is stated (see the comment on ``PolicyResultsDecidedAgain``)."""
    scanner_results_counted: ScannerResultsCounted
    """What the server found when it counted the record's scanner results: ``counted``, ``no_scanner_results``, or
    ``not_counted_for_this_activity`` for a record of any run but an ``iac_change`` run, whose scanner results the
    server does not count. A run that opened with its storage not attested or with no storage connected has its scanner
    results counted from the bytes the pipeline sends."""


def check_scanner_results_counted(activity: ActivityName, accepted: Iterable[AcceptedRecord]) -> None:
    """Raise ``ValueError`` unless each of ``accepted``, the records a run of ``activity`` accepted, says the server
    counted its scanner results (``counted`` or ``no_scanner_results``) exactly when the run is an ``iac_change``
    run."""
    is_counted = activity == IAC_CHANGE_ACTIVITY
    if any((record.scanner_results_counted != NOT_COUNTED_FOR_THIS_ACTIVITY) != is_counted for record in accepted):
        raise ValueError(
            f"a record of an {activity} run says the server counted its scanner results exactly when the run is an "
            "iac_change run: the server counts the scanner results of those records only"
        )
