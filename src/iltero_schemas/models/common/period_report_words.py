"""The sentences a reader prints for a period report: the counts of an audit package's records and the gaps found."""

from __future__ import annotations

from iltero_schemas.models.common.base import StrictModel
from iltero_schemas.models.common.display_text import Text, Word

__all__ = ["PeriodReportWords"]


class PeriodReportWords(StrictModel):
    """The sentences a reader prints for a period report.

    ``heading``: the report's first line, with the placeholders ``period_start``, ``period_end`` and ``server``;
    ``unsigned_heading``: the same for an unsigned audit package. ``nothing_signed``: printed when the report rests on
    no run statement that verified and no run list that verified.
    ``summary``: how many runs and records the package holds and how many records were read, with ``runs``,
    ``records_in_package`` and ``records_read``. ``not_assigned``: the word for a record no verification report gave a
    trust level. ``gaps``: one sentence for each kind of gap, by key,
    each with ``count``. ``no_gaps``: when none was found. ``exceptions_used`` and ``project_exceptions_files``: how
    many of each the package's records used, with ``count``. ``does_not_show``: what the report does not show, one
    sentence each.
    """

    heading: Text
    """The sentence that opens the report, with the placeholders ``{period_start}``, ``{period_end}`` and
    ``{server}``."""
    unsigned_heading: Text
    """The sentence that opens the report of an unsigned audit package, with the placeholders ``{period_start}``,
    ``{period_end}`` and ``{server}``."""
    nothing_signed: Text
    """The sentence printed for an unsigned package when no run statement of the package verified and no run list
    verified for any month of the period."""
    summary: Text
    """The sentence saying how many runs and records the package holds and how many of the records were read, with
    ``{runs}``, ``{records_in_package}`` and ``{records_read}``."""
    not_assigned: Word
    """The word for a record that no verification report gave a trust level, and the sentence that says what it
    means."""
    gaps: dict[str, Text]
    """The sentence for each kind of gap, by key, such as ``months_not_checked``, with the placeholder
    ``{count}``."""
    no_gaps: Text
    """The sentence printed when the report found none of its gaps."""
    exceptions_used: Text
    """The sentence saying how many exceptions the server served that records of the package used, with
    ``{count}``."""
    project_exceptions_files: Text
    """The sentence saying how many project exceptions files records of the package used, with ``{count}``."""
    does_not_show: list[Text]
    """The sentences saying what the report does not show, one each, printed after it."""
