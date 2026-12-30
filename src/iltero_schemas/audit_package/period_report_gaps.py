"""The kinds of gap a period report lists, in the order a display shows them, and the trust level the population table
gives a record that no verification report covers."""

from __future__ import annotations

from typing import Final

__all__ = ["NOT_ASSIGNED", "PERIOD_REPORT_GAPS"]

# The gaps a period report counts, in display order: runs a run list names that the package lacks a statement or a
# copy of, runs the package holds that no run list names, months and runs that were not checked, records that were not
# checked, records that failed a check, that the server could not check or whose signing key the reader does not hold,
# units with no accepted record, and the problems of the run lists no other gap lists.
PERIOD_REPORT_GAPS: Final[tuple[str, ...]] = (
    "runs_listed_without_a_statement",
    "runs_listed_not_in_package",
    "runs_in_package_not_listed",
    "months_not_checked",
    "runs_open_after_the_period",
    "runs_with_problems",
    "records_not_checked",
    "records_with_a_problem",
    "units_without_an_accepted_record",
    "run_list_problems",
)
# What the population table gives a record as its trust level when no verification report gave it one.
NOT_ASSIGNED: Final = "not_assigned"
