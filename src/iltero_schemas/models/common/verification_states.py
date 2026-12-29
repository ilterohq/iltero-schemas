"""The states of a verification report's results, and the results more than one part of the report names."""

from __future__ import annotations

from typing import Literal

__all__ = [
    "BUNDLE_SIGNATURE_CHECKED",
    "COULD_NOT_DECIDE",
    "INTEGRITY_FAILED",
    "LATER_RECORD_HOLDS_THE_LATER_STAGES",
    "NOT_GIVEN_RESULTS",
    "REFUSED_BY_SERVER",
    "RUNTIME_FILES_NOT_GIVEN",
    "RUN_STATEMENT",
    "Result",
    "SERVED_PART_DIFFERS",
    "SIGNING_KEY_NOT_HELD",
    "VerificationState",
    "first_problem_detail",
]

# verified: the verifier checked the property, a signature it checked covers the values it rests on, and it holds.
# failed: it checked it and it does not hold. could_not_decide: it looked and could not decide. not_assessed: it did
# not assess the property for this record, for example because the step it reads is pending or out of scope.
# not_performed: the record shows that the step the property is about did not happen. claimed_by_record: the only
# evidence is the record's own claim.
VerificationState = Literal[
    "verified",
    "failed",
    "could_not_decide",
    "not_assessed",
    "not_performed",
    "claimed_by_record",
]
# A property result: its state and its reason (None when there is none to name).
Result = tuple[VerificationState, str | None]
# The result of a property a run statement that verified covers, and shows to hold.
RUN_STATEMENT: tuple[VerificationState, str] = ("verified", "run_statement")
# The result of the bundle signature when every stage that names the server's bundle kept its tarball, and the tarball
# read back under a key of the reader's trust set, its signature verified. It is the one verified result that rests on
# a signature other than the run statement's.
BUNDLE_SIGNATURE_CHECKED: tuple[VerificationState, str] = ("verified", "bundle_signature_checked")
# The result of a property whose served part a stage kept a copy of that is not the one the run statement signs.
SERVED_PART_DIFFERS: tuple[VerificationState, str] = ("failed", "served_part_differs")
# The result of the stages a record does not hold that a later record holds: the run statement names the record as one
# a later record replaced.
LATER_RECORD_HOLDS_THE_LATER_STAGES: tuple[VerificationState, str] = (
    "not_assessed",
    "later_record_holds_the_later_stages",
)
# The integrity of a record the run statement lists as one the server refused.
REFUSED_BY_SERVER: tuple[VerificationState, str] = ("failed", "refused_by_server")
# A record whose integrity is not established: its integrity failed on the files it cites, and the verifier could not
# decide any other property, since a record that does not hold together says nothing a verifier can take about itself.
INTEGRITY_FAILED: tuple[VerificationState, str] = ("failed", "file_digests")
COULD_NOT_DECIDE: tuple[VerificationState, str] = ("could_not_decide", "integrity_failed")
# A record some of whose runtime files (evaluation or resolution files) are not given, whose given files and statement
# (if any) show no problem: the verifier could not decide any property, since a file not given may be one that would
# have shown a problem. It is the result of every property, the integrity property included.
RUNTIME_FILES_NOT_GIVEN: tuple[VerificationState, str] = ("could_not_decide", "runtime_files_not_given")
# A record a stage of which kept a served bundle signed with a key the reader's signing keys file does not list, or for
# which the reader was given no such file, when nothing else is wrong: the signature could not be checked, so no
# property is decided. A key the file lists as revoked is a failure instead.
SIGNING_KEY_NOT_HELD: tuple[VerificationState, str] = ("could_not_decide", "signing_key_not_held")
# The results of a record that is undecided because the reader was not given something, by their reason.
NOT_GIVEN_RESULTS = {result[1]: result for result in (RUNTIME_FILES_NOT_GIVEN, SIGNING_KEY_NOT_HELD)}


def first_problem_detail(problems: list[tuple[str, str]]) -> str:
    """A result's detail for ``problems``, as (where, what) pairs: the first problem, where and what, and how many more
    there are."""
    where, what = problems[0]
    count = len(problems) - 1
    more = "" if count == 0 else f" (and {count} more problem{'s' if count > 1 else ''})"
    return f"{where} {what}{more}"
