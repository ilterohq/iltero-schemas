"""A record the server accepted at a stage, as a run statement names it."""

from __future__ import annotations

from typing import Literal

from iltero_schemas.models.common.base import StrictModel
from iltero_schemas.models.common.fields import Digest, Identifier

__all__ = ["AcceptedRecord", "PolicyResultsDecidedAgain"]

# What the server says of the policy results of a record it accepted. ``same_results``: it decided again every
# evaluation of every stage the record holds that ``evaluation_batches.is_decided_again`` selects, and got the same
# results: over the inputs the record keeps, after it checked each part it served against the one the input carries
# (an infrastructure record), or over the inputs it worked out again from the record and the parts it served (an image
# record, whose parts only the pipeline vouches for are named in the report).
# ``no_result_to_decide_again``: the record holds no such evaluation. ``server_could_not_evaluate``: a fault of the
# server that does not depend on the record left an evaluation undecided, and it found no difference in the others.
# ``not_decided_again``: the server did not decide the record's policy results again; only the pipeline vouches for
# them.
PolicyResultsDecidedAgain = Literal[
    "same_results", "no_result_to_decide_again", "server_could_not_evaluate", "not_decided_again"
]


class AcceptedRecord(StrictModel):
    """A record the server accepted at a stage: its digest, whether it is the one that counts, the version of the
    contract the server had installed when it accepted it, whose rules the record passed, and whether it decided the
    record's policy results again."""

    digest: Digest
    """The digest of the record the server accepted."""
    counts: bool
    """Whether this is the record that counts at its stage; of the records a stage accepted, exactly one counts."""
    contract_version: Identifier
    """The version of the contract package the server had installed when it accepted the record."""
    policy_results_decided_again: PolicyResultsDecidedAgain
    """What the server found when it decided the record's policy results again: ``same_results``;
    ``no_result_to_decide_again``, the record holds no result it decides again; or ``server_could_not_evaluate``, a
    server fault left a result undecided and the others did not differ; or ``not_decided_again``, the server did not
    decide the record's policy results again."""
