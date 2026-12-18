"""A record the server accepted at a stage, as a run statement names it."""

from __future__ import annotations

from typing import Literal

from iltero_schemas.models.common.base import StrictModel
from iltero_schemas.models.common.fields import Digest, Identifier

__all__ = ["AcceptedRecord", "PolicyResultsDecidedAgain"]

# What the server says of the policy results of a record it accepted. ``same_results``: it decided again every
# evaluation of every stage the record holds that ``evaluation_batches.is_decided_again`` selects, over the inputs the
# record keeps after it checked each part it served against the one the input carries, and got the same results.
# ``no_result_to_decide_again``: the record holds no such evaluation. ``server_could_not_evaluate``: a fault of the
# server that does not depend on the record left an evaluation undecided, and it found no difference in the others.
PolicyResultsDecidedAgain = Literal["same_results", "no_result_to_decide_again", "server_could_not_evaluate"]


class AcceptedRecord(StrictModel):
    """A record the server accepted at a stage: its digest, whether it is the one that counts, the version of the
    contract the server had installed when it accepted it, whose rules the record passed, and whether it decided the
    record's policy results again (``PolicyResultsDecidedAgain``)."""

    digest: Digest
    counts: bool
    contract_version: Identifier
    policy_results_decided_again: PolicyResultsDecidedAgain
