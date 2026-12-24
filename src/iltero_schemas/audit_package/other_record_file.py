"""A file held in an audit package or given beside it for an accepted record of a unit: whether it is that record.

Both ``runs.run_problems`` (for the files of a package's other-records folders) and ``unit_records_given`` (for
the files of the package and the ones given beside it) read a file this way, so one file is judged the same wherever it
comes from.
"""

from __future__ import annotations

from typing import Final

from pydantic import ValidationError

from iltero_schemas.audit_package.reasons import (
    OTHER_RECORD_FAILS_ITS_INTEGRITY_CHECKS,
    OTHER_RECORD_IS_ANOTHER_RECORD,
    OTHER_RECORD_NOT_A_RECORD,
    OTHER_RECORD_TOO_LARGE,
)
from iltero_schemas.canonical.common.encoding import canonical_bytes
from iltero_schemas.canonical.common.encoding import digest as bytes_digest
from iltero_schemas.models.common.car import CAR, SKIP_INTEGRITY_CHECKS
from iltero_schemas.models.common.sent_documents import RECORD_LIMITS, read_json_within
from iltero_schemas.verifier.unit_records import record_digest_of

__all__ = ["MAX_OTHER_RECORD_BYTES", "record_in", "why_not_that_record"]

# The most bytes of a file held or given for an accepted record: the most a record may hold when a stage sends it. A
# larger file is never read as a record.
MAX_OTHER_RECORD_BYTES: Final = RECORD_LIMITS.max_bytes


def record_in(data: bytes, digest: str) -> CAR | str:
    """The record the file ``data``, held for the record ``digest``, holds, or the code of
    ``reasons.OTHER_RECORD_PROBLEMS`` that says why it is not that record. Each caller words the problem itself."""
    if len(data) > MAX_OTHER_RECORD_BYTES:
        return OTHER_RECORD_TOO_LARGE
    try:
        document = read_json_within(data, max_bytes=MAX_OTHER_RECORD_BYTES, max_values=RECORD_LIMITS.max_values)
        if canonical_bytes(document) != data:
            raise ValueError  # not in the canonical form: not a record
        try:
            car = CAR.model_validate(document)
        except ValidationError:
            CAR.model_validate(document, context={SKIP_INTEGRITY_CHECKS: True})
            return OTHER_RECORD_FAILS_ITS_INTEGRITY_CHECKS
    except ValueError:
        return OTHER_RECORD_NOT_A_RECORD
    if bytes_digest(data) != digest or record_digest_of(car) != digest:
        return OTHER_RECORD_IS_ANOTHER_RECORD
    return car


def why_not_that_record(code: str) -> str:
    """The reason ``code``, one of ``reasons.OTHER_RECORD_PROBLEMS``, as a sentence fragment that completes "it is not
    that record because". Both messages that say why a file is not its record are built on it."""
    if code == OTHER_RECORD_TOO_LARGE:
        return f"it is larger than {MAX_OTHER_RECORD_BYTES} bytes, the most a reader reads as a record"
    if code == OTHER_RECORD_NOT_A_RECORD:
        return "it cannot be read as a record"
    if code == OTHER_RECORD_FAILS_ITS_INTEGRITY_CHECKS:
        return "it holds a record that breaks one of a record's own integrity checks"
    return "it holds a different record from the one its digest names"
