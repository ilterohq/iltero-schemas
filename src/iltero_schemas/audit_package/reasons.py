"""Why an audit package statement or its archive is refused, as one reason code per refusal.

The refusals of a statement fall in two groups. ``NOT_AN_AUDIT_PACKAGE``: the bytes are not an audit package statement:
not an envelope as this contract writes one, or a payload that is not the canonical JSON of an audit package statement.
``AUDIT_PACKAGE_DOES_NOT_HOLD``: the bytes are a signed envelope that cannot be relied on: it carries more or fewer
than one signature, its key is not trusted, of another purpose, revoked or of another server than the package names, its
signature does not verify, or it says it was issued before its key's status began or after its key was retired. A
package re-issued for a revoked key is also refused when the key it replaces is not a key of the trust set for audit
packages of the same server, was retired or revoked before the package's period ended, is not revoked, is its
own key, or was revoked after the re-issue. The key's purpose, trust and revocation and the signature are found before
the payload is read. A signature carries no trusted time, so the checks of the key's dates are ones of consistency
only.

``ARCHIVE_REFUSALS`` are the ways the archive that holds an audit package is refused while it is read
(``archive.read_audit_package``): it is not a gzip stream, is cut short or is larger than an archive can be, a file
header is not a POSIX ustar header, it holds something other than plain files, it holds a file the statement does not
list, a path twice, a file in another size or with other bytes than listed, data after its end, or it lacks a listed
file. A statement that fails its own checks is refused with the reasons above.

``REISSUE_DIFFERENCES`` are the ways a re-issued audit package is not a re-issue of the package it replaces
(``reissue.audit_package_reissue_differences``).

``RUN_PROBLEMS`` are the ways a run's folder in a package that was read whole does not hold with the package's
statement (``runs.run_problems``); ``CITED_FILE_PROBLEMS`` are the ways a file a record cites is not the file the record
names (``cited_files.cited_file_problems``).
"""

from __future__ import annotations

from typing import Final

# The envelope's refusals keep their codes; they are defined with the envelope and re-exported here.
from iltero_schemas.signing.envelope import ANOTHER_PAYLOAD_TYPE as ANOTHER_PAYLOAD_TYPE
from iltero_schemas.signing.envelope import NOT_AN_ENVELOPE as NOT_AN_ENVELOPE
from iltero_schemas.signing.envelope import NOT_EXACTLY_ONE_SIGNATURE as NOT_EXACTLY_ONE_SIGNATURE
from iltero_schemas.signing.envelope import NOT_JSON as NOT_JSON
from iltero_schemas.signing.envelope import PAYLOAD_NOT_BASE64 as PAYLOAD_NOT_BASE64
from iltero_schemas.signing.envelope import PAYLOAD_NOT_CANONICAL as PAYLOAD_NOT_CANONICAL
from iltero_schemas.signing.envelope import SIGNATURE_INVALID as SIGNATURE_INVALID
from iltero_schemas.signing.envelope import TOO_LARGE as TOO_LARGE
from iltero_schemas.signing.envelope import EnvelopeError
from iltero_schemas.signing.replaced_key import REISSUED_BEFORE_THE_REVOCATION as REISSUED_BEFORE_THE_REVOCATION
from iltero_schemas.signing.replaced_key import REISSUED_BY_THE_REPLACED_KEY as REISSUED_BY_THE_REPLACED_KEY
from iltero_schemas.signing.replaced_key import REPLACED_KEY_NOT_REVOKED as REPLACED_KEY_NOT_REVOKED
from iltero_schemas.signing.replaced_key import REPLACED_KEY_NOT_TRUSTED as REPLACED_KEY_NOT_TRUSTED
from iltero_schemas.signing.replaced_key import REPLACED_KEY_OF_ANOTHER_PURPOSE as REPLACED_KEY_OF_ANOTHER_PURPOSE
from iltero_schemas.signing.replaced_key import REPLACED_KEY_OF_ANOTHER_SERVER as REPLACED_KEY_OF_ANOTHER_SERVER

# The key's refusals mean the same for an audit package as for a run statement and keep their codes.
from iltero_schemas.statement.reasons import KEY_NOT_TRUSTED as KEY_NOT_TRUSTED
from iltero_schemas.statement.reasons import KEY_OF_ANOTHER_PURPOSE as KEY_OF_ANOTHER_PURPOSE
from iltero_schemas.statement.reasons import KEY_OF_ANOTHER_SERVER as KEY_OF_ANOTHER_SERVER
from iltero_schemas.statement.reasons import KEY_REVOKED as KEY_REVOKED
from iltero_schemas.statement.reasons import PREDICATE_DIFFERS as PREDICATE_DIFFERS
from iltero_schemas.statement.reasons import REPLACED_DIGEST_DIFFERS as REPLACED_DIGEST_DIFFERS
from iltero_schemas.statement.reasons import REPLACED_KEY_DIFFERS as REPLACED_KEY_DIFFERS
from iltero_schemas.statement.reasons import SUBJECTS_DIFFER as SUBJECTS_DIFFER

__all__ = [
    "ACCEPTED_RECORD_NOT_PACKAGED",
    "ARCHIVE_ENDS_EARLY",
    "ARCHIVE_NOT_GZIP",
    "ARCHIVE_REFUSALS",
    "ARCHIVE_TOO_LARGE",
    "ARCHIVE_UNPACKS_TOO_LARGE",
    "AUDIT_PACKAGE_DOES_NOT_HOLD",
    "AuditPackageError",
    "CITED_FILE_DIFFERS",
    "CITED_FILE_PROBLEMS",
    "DATA_AFTER_THE_END",
    "FILE_CITED_BY_NO_RECORD",
    "FILE_DIGEST_DIFFERS",
    "FILE_NOT_LISTED",
    "FILE_SIZE_DIFFERS",
    "FIRST_FILE_NOT_THE_STATEMENT",
    "GIVEN_FILE_DIFFERS",
    "HEADER_CHECKSUM_WRONG",
    "HEADER_NOT_USTAR",
    "HEADER_UNREADABLE",
    "KEY_NOT_VALID_AT_THE_ISSUE",
    "LISTED_FILE_MISSING",
    "NOT_AN_AUDIT_PACKAGE",
    "NOT_A_PLAIN_FILE",
    "NOT_ISSUED_AFTER_THE_PACKAGE_IT_REPLACES",
    "PADDING_NOT_ZERO",
    "PATH_TWICE",
    "PAYLOAD_NOT_AN_AUDIT_PACKAGE",
    "RECORD_NOT_LISTED_AS_ACCEPTED",
    "RECORD_NOT_READ",
    "REISSUE_DIFFERENCES",
    "REPLACED_KEY_RETIRED_BEFORE_THE_PERIOD_ENDED",
    "RUN_CHECK_DID_NOT_FINISH",
    "RUN_ENDED_OUTSIDE_THE_PERIOD",
    "RUN_FOLDER_NOT_NAMED_BY_THE_RUN",
    "RUN_OF_ANOTHER_ORGANIZATION",
    "RUN_OF_ANOTHER_SERVER",
    "RUN_PROBLEMS",
    "RUN_STATEMENT_MISSING",
    "STATEMENT_FILE_TOO_LARGE",
    "UNIT_FOLDER_NOT_NAMED_BY_ITS_UNIT",
]

PAYLOAD_NOT_AN_AUDIT_PACKAGE: Final = "payload_not_an_audit_package"
NOT_AN_AUDIT_PACKAGE: Final = frozenset(
    {
        TOO_LARGE,
        NOT_JSON,
        NOT_AN_ENVELOPE,
        ANOTHER_PAYLOAD_TYPE,
        PAYLOAD_NOT_BASE64,
        PAYLOAD_NOT_AN_AUDIT_PACKAGE,
        PAYLOAD_NOT_CANONICAL,
    }
)

# The package says it was issued before its key's status began or after its key was retired.
KEY_NOT_VALID_AT_THE_ISSUE: Final = "key_not_valid_at_the_issue"
# The key of the package a re-issue replaces was retired or revoked before the replaced package's period ended, so it
# cannot have signed it.
REPLACED_KEY_RETIRED_BEFORE_THE_PERIOD_ENDED: Final = "replaced_key_retired_before_the_period_ended"
AUDIT_PACKAGE_DOES_NOT_HOLD: Final = frozenset(
    {
        NOT_EXACTLY_ONE_SIGNATURE,
        KEY_NOT_TRUSTED,
        KEY_OF_ANOTHER_PURPOSE,
        KEY_REVOKED,
        SIGNATURE_INVALID,
        KEY_OF_ANOTHER_SERVER,
        KEY_NOT_VALID_AT_THE_ISSUE,
        REISSUED_BY_THE_REPLACED_KEY,
        REPLACED_KEY_NOT_TRUSTED,
        REPLACED_KEY_OF_ANOTHER_PURPOSE,
        REPLACED_KEY_OF_ANOTHER_SERVER,
        REPLACED_KEY_RETIRED_BEFORE_THE_PERIOD_ENDED,
        REPLACED_KEY_NOT_REVOKED,
        REISSUED_BEFORE_THE_REVOCATION,
    }
)

# How a re-issued audit package differs from the one it replaces: the package given is not the one it names by digest,
# or was signed with another key than it names; a field of its predicate that a re-issue keeps differs; its files
# differ in a re-issue for a revoked key; or it is not issued after the package it replaces.
NOT_ISSUED_AFTER_THE_PACKAGE_IT_REPLACES: Final = "not_issued_after_the_package_it_replaces"
REISSUE_DIFFERENCES: Final = frozenset(
    {
        REPLACED_DIGEST_DIFFERS,
        REPLACED_KEY_DIFFERS,
        PREDICATE_DIFFERS,
        SUBJECTS_DIFFER,
        NOT_ISSUED_AFTER_THE_PACKAGE_IT_REPLACES,
    }
)

# The archive that holds the package: gzip data that is not gzip or is corrupt, and a stream that ends early.
ARCHIVE_NOT_GZIP: Final = "archive_not_gzip"
ARCHIVE_ENDS_EARLY: Final = "archive_ends_early"
ARCHIVE_TOO_LARGE: Final = "archive_too_large"
# A file header that is not a POSIX ustar header: its checksum is wrong, its magic and version are not ustar's, or its
# size or name cannot be read.
HEADER_CHECKSUM_WRONG: Final = "header_checksum_wrong"
HEADER_NOT_USTAR: Final = "header_not_ustar"
HEADER_UNREADABLE: Final = "header_unreadable"
# What the archive holds against the statement.
FIRST_FILE_NOT_THE_STATEMENT: Final = "first_file_not_the_statement"
STATEMENT_FILE_TOO_LARGE: Final = "statement_file_too_large"
NOT_A_PLAIN_FILE: Final = "not_a_plain_file"
FILE_NOT_LISTED: Final = "file_not_listed"
PATH_TWICE: Final = "path_twice"
FILE_SIZE_DIFFERS: Final = "file_size_differs"
FILE_DIGEST_DIFFERS: Final = "file_digest_differs"
LISTED_FILE_MISSING: Final = "listed_file_missing"
# What the archive holds beyond its files.
PADDING_NOT_ZERO: Final = "padding_not_zero"
DATA_AFTER_THE_END: Final = "data_after_the_end"
ARCHIVE_UNPACKS_TOO_LARGE: Final = "archive_unpacks_too_large"
ARCHIVE_REFUSALS: Final = frozenset(
    {
        ARCHIVE_NOT_GZIP,
        ARCHIVE_ENDS_EARLY,
        ARCHIVE_TOO_LARGE,
        HEADER_CHECKSUM_WRONG,
        HEADER_NOT_USTAR,
        HEADER_UNREADABLE,
        FIRST_FILE_NOT_THE_STATEMENT,
        STATEMENT_FILE_TOO_LARGE,
        NOT_A_PLAIN_FILE,
        FILE_NOT_LISTED,
        PATH_TWICE,
        FILE_SIZE_DIFFERS,
        FILE_DIGEST_DIFFERS,
        LISTED_FILE_MISSING,
        PADDING_NOT_ZERO,
        DATA_AFTER_THE_END,
        ARCHIVE_UNPACKS_TOO_LARGE,
    }
)

# How a run's folder does not hold with the package: it has no run statement, is not named by its statement's run id, or
# its run ended outside the package's period or was opened by another server than the package's; a unit folder is not
# named by the unit of the record it holds, holds a record that could not be read, or holds a record the statement does
# not list as accepted for that unit; the statement names a record for a unit that the folder does not hold; or a file
# in the folder is cited by no record of the run.
RUN_STATEMENT_MISSING: Final = "run_statement_missing"
RUN_FOLDER_NOT_NAMED_BY_THE_RUN: Final = "run_folder_not_named_by_the_run"
RUN_ENDED_OUTSIDE_THE_PERIOD: Final = "run_ended_outside_the_period"
RUN_OF_ANOTHER_SERVER: Final = "run_of_another_server"
RUN_OF_ANOTHER_ORGANIZATION: Final = "run_of_another_organization"
UNIT_FOLDER_NOT_NAMED_BY_ITS_UNIT: Final = "unit_folder_not_named_by_its_unit"
ACCEPTED_RECORD_NOT_PACKAGED: Final = "accepted_record_not_packaged"
RECORD_NOT_LISTED_AS_ACCEPTED: Final = "record_not_listed_as_accepted"
RECORD_NOT_READ: Final = "record_not_read"
FILE_CITED_BY_NO_RECORD: Final = "file_cited_by_no_record"
# The reader could not finish checking the run's records. A reader gives this reason itself: ``runs.run_problems`` never
# returns it.
RUN_CHECK_DID_NOT_FINISH: Final = "run_check_did_not_finish"
RUN_PROBLEMS: Final = frozenset(
    {
        RUN_STATEMENT_MISSING,
        RUN_FOLDER_NOT_NAMED_BY_THE_RUN,
        RUN_ENDED_OUTSIDE_THE_PERIOD,
        RUN_OF_ANOTHER_SERVER,
        RUN_OF_ANOTHER_ORGANIZATION,
        UNIT_FOLDER_NOT_NAMED_BY_ITS_UNIT,
        ACCEPTED_RECORD_NOT_PACKAGED,
        RECORD_NOT_LISTED_AS_ACCEPTED,
        RECORD_NOT_READ,
        FILE_CITED_BY_NO_RECORD,
        RUN_CHECK_DID_NOT_FINISH,
    }
)

# A file the package holds that a record cites is not the file the record names: its digest or its size differs.
CITED_FILE_DIFFERS: Final = "cited_file_differs"
# A file given beside the package, because the package lacks it, is not the file the record names.
GIVEN_FILE_DIFFERS: Final = "given_file_differs"
CITED_FILE_PROBLEMS: Final = frozenset({CITED_FILE_DIFFERS, GIVEN_FILE_DIFFERS})


class AuditPackageError(EnvelopeError):
    """An audit package statement or its archive refused: ``reason`` is its code, of ``NOT_AN_AUDIT_PACKAGE``,
    ``AUDIT_PACKAGE_DOES_NOT_HOLD`` or ``ARCHIVE_REFUSALS``, and the message says why in a sentence."""
