"""The run lists of the conformance vectors, and where they are.

They are signed with the keys ``vector_signing_keys`` names, and the trust sets the run list cases name are defined in
``run_lists/trust_sets.json`` (``vector_trust_sets.RUN_LIST_TRUST_SETS``).

The sample chain is one run list for each month from ``CHAIN_MONTHS[0]``, the month the development server began
keeping run lists for the vector organization, under ``run_lists/<YYYY-MM>.json``, each the envelope the server signed.
The first month's list has a run that opened before the month; a run spans three months; the month after the run of
``iac/tracked_run_post_verify.json`` ended names more runs than a run list names and so lists none; and the last month
had no run. ``reissued_signing_key_revoked.json`` is the run list of ``REISSUED_MONTH`` that the successor key signed
for the first key once it is revoked.
"""

from __future__ import annotations

from typing import Final

from iltero_schemas.vectors.paths import VECTORS

__all__ = [
    "BEFORE_THE_REVOCATION",
    "CHAIN_MONTHS",
    "REISSUED_AT",
    "REISSUED_MONTH",
    "RUN_LISTS",
    "TOO_MANY_RUNS_MONTH",
]

# When the re-issued run list was issued, after the first key was revoked; and a time before it was.
REISSUED_AT: Final = "2027-01-12T00:00:00Z"
BEFORE_THE_REVOCATION: Final = "2027-01-05T00:00:00Z"
RUN_LISTS = VECTORS / "run_lists"
# The months of the sample chain, each as ``YYYY-MM``, in order.
CHAIN_MONTHS: Final = ("2026-08", "2026-09", "2026-10", "2026-11", "2026-12", "2027-01")
# The month whose run list is re-issued, and the month that holds more runs than a run list names.
REISSUED_MONTH: Final = "2026-10"
TOO_MANY_RUNS_MONTH: Final = "2026-11"
