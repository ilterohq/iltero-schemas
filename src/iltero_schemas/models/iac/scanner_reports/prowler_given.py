"""Reading the Prowler report the pipeline gave: within its limits, as strict JSON, and never the empty list.

The limits are checked before anything is parsed. The empty list is not a report: when the scanner wrote no report the
pipeline says so as an empty reading, and the record keeps that (``unresolved_resources.EMPTY_READING_DIGEST``).
"""

from __future__ import annotations

from iltero_schemas.models.common.sent_documents import SentDocumentError, read_json_within
from iltero_schemas.models.iac.scanner_reports.common import ReportError

__all__ = ["MAX_GIVEN_BYTES", "MAX_GIVEN_VALUES", "read_given_prowler_report"]

# The largest report a reader reads, in bytes, checked before anything is parsed.
MAX_GIVEN_BYTES = 256 * 1024 * 1024
# The most JSON values a report may hold, counted from its bytes before anything is parsed. A finding Prowler wrote for
# an RDS instance measured 132 KB and 4,477 values (almost all of it the instance's parameter group); a finding of a
# resource with no such data measured 5.6 KB and 217 values. Parsing costs memory by the value, not by the byte:
# measured on one machine (Python 3.13, macOS), the peak size of the process, input included, was 707 MiB for five
# million values in objects with distinct keys and 916 MiB for five million short strings, and 1.1 GiB for the largest
# report the byte cap allows when it is one string with a character outside the Basic Multilingual Plane.
MAX_GIVEN_VALUES = 5_000_000


def read_given_prowler_report(data: bytes) -> object:
    """The JSON of a Prowler report the pipeline gave, read only if it is at most ``MAX_GIVEN_BYTES`` and
    ``MAX_GIVEN_VALUES`` and strict JSON with nothing after it; all of that is checked before anything is parsed. A
    report that holds no finding, the empty list, is refused: the pipeline says so as an empty reading."""
    try:
        document: object = read_json_within(data, max_bytes=MAX_GIVEN_BYTES, max_values=MAX_GIVEN_VALUES)
    except SentDocumentError as error:
        raise ReportError(f"the prowler report cannot be read: {error}") from None
    if document == []:
        raise ReportError(
            "the prowler report holds no finding: a scan that wrote no report is given as an empty reading, not as a "
            "file"
        )
    return document
